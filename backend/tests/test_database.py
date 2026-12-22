#dhanu

import sqlite3

import pytest

from backend.database import db


@pytest.fixture
def database(tmp_path, monkeypatch):
    """Use an isolated temporary database for each test."""
    test_path = tmp_path / "sentinel_test.db"

    monkeypatch.setenv("DATABASE_PATH", str(test_path))

    db.initialize_database()

    yield test_path


def sample_event():
    return {
        "source": "PROMPT",
        "classification": "SUSPICIOUS",
        "risk_score": 65,
        "decision": "REVIEW",
        "findings": [
            {
                "category": "PROMPT_INJECTION",
                "severity": "MEDIUM",
                "description": "Suspicious instruction detected"
            }
        ],
        "request_id": "req_001"
    }


def test_database_initialization(database):
    connection = db.get_connection()

    try:
        tables = {
            row["name"]
            for row in connection.execute(
                """
                SELECT name FROM sqlite_master
                WHERE type IN ('table', 'view')
                """
            )
        }

        assert "security_events" in tables
        assert "knowledge_chunks" in tables
        assert "knowledge_chunks_fts" in tables
    finally:
        connection.close()


def test_initialization_is_idempotent(database):
    db.initialize_database()
    db.initialize_database()

    connection = db.get_connection()

    try:
        count = connection.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()[0]

        assert count == 0
    finally:
        connection.close()


def test_save_and_retrieve_security_event(database):
    event_id = db.save_security_event(sample_event())

    events = db.get_security_events()

    assert event_id == 1
    assert len(events) == 1
    assert events[0]["source"] == "PROMPT"
    assert events[0]["risk_score"] == 65
    assert events[0]["findings"][0]["category"] == "PROMPT_INJECTION"
    assert events[0]["request_id"] == "req_001"


def test_events_return_newest_first(database):
    first = sample_event()
    second = sample_event()
    second["source"] = "DOCUMENT"

    db.save_security_event(first)
    db.save_security_event(second)

    events = db.get_security_events()

    assert events[0]["source"] == "DOCUMENT"
    assert events[1]["source"] == "PROMPT"


def test_limit_is_respected(database):
    for _ in range(3):
        db.save_security_event(sample_event())

    assert len(db.get_security_events(limit=2)) == 2


@pytest.mark.parametrize("invalid_limit", [0, -1, True, 1.5, "10"])
def test_invalid_limit(invalid_limit, database):
    with pytest.raises(ValueError):
        db.get_security_events(invalid_limit)


@pytest.mark.parametrize("invalid_score", [-1, 101, True, 65.5, "65"])
def test_invalid_risk_score(invalid_score, database):
    event = sample_event()
    event["risk_score"] = invalid_score

    with pytest.raises(ValueError):
        db.save_security_event(event)


def test_invalid_source(database):
    event = sample_event()
    event["source"] = "UNKNOWN"

    with pytest.raises(ValueError):
        db.save_security_event(event)


def test_invalid_findings(database):
    event = sample_event()
    event["findings"] = "not a list"

    with pytest.raises(ValueError):
        db.save_security_event(event)


def test_parameterized_event_values(database):
    event = sample_event()
    event["request_id"] = "req_001'; DROP TABLE security_events; --"

    db.save_security_event(event)

    events = db.get_security_events()

    assert len(events) == 1
    assert events[0]["request_id"] == event["request_id"]


def test_fts_insert_trigger(database):
    connection = db.get_connection()

    try:
        connection.execute(
            """
            INSERT INTO knowledge_chunks (id, content, source)
            VALUES (?, ?, ?)
            """,
            (1, "Sentinel security architecture", "manual.txt")
        )
        connection.commit()

        rows = connection.execute(
            """
            SELECT rowid
            FROM knowledge_chunks_fts
            WHERE knowledge_chunks_fts MATCH ?
            """,
            ("architecture",)
        ).fetchall()

        assert len(rows) == 1
        assert rows[0]["rowid"] == 1
    finally:
        connection.close()


def test_fts_update_trigger(database):
    connection = db.get_connection()

    try:
        connection.execute(
            """
            INSERT INTO knowledge_chunks (id, content, source)
            VALUES (?, ?, ?)
            """,
            (1, "Old security content", "old.txt")
        )

        connection.execute(
            """
            UPDATE knowledge_chunks
            SET content = ?, source = ?
            WHERE id = ?
            """,
            ("Updated retrieval content", "new.txt", 1)
        )
        connection.commit()

        old_results = connection.execute(
            """
            SELECT rowid FROM knowledge_chunks_fts
            WHERE knowledge_chunks_fts MATCH ?
            """,
            ("security",)
        ).fetchall()

        new_results = connection.execute(
            """
            SELECT rowid FROM knowledge_chunks_fts
            WHERE knowledge_chunks_fts MATCH ?
            """,
            ("retrieval",)
        ).fetchall()

        assert old_results == []
        assert len(new_results) == 1
    finally:
        connection.close()


def test_fts_delete_trigger(database):
    connection = db.get_connection()

    try:
        connection.execute(
            """
            INSERT INTO knowledge_chunks (id, content, source)
            VALUES (?, ?, ?)
            """,
            (1, "Temporary searchable content", "temp.txt")
        )

        connection.execute(
            "DELETE FROM knowledge_chunks WHERE id = ?",
            (1,)
        )
        connection.commit()

        results = connection.execute(
            """
            SELECT rowid FROM knowledge_chunks_fts
            WHERE knowledge_chunks_fts MATCH ?
            """,
            ("searchable",)
        ).fetchall()

        assert results == []
    finally:
        connection.close()


def test_security_events_are_separate_from_chunks(database):
    db.save_security_event(sample_event())

    connection = db.get_connection()

    try:
        event_count = connection.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()[0]

        chunk_count = connection.execute(
            "SELECT COUNT(*) FROM knowledge_chunks"
        ).fetchone()[0]

        assert event_count == 1
        assert chunk_count == 0
    finally:
        connection.close()

def test_fts_initializes_existing_knowledge_chunks(tmp_path, monkeypatch):
    test_path = tmp_path / "existing_chunks.db"
    monkeypatch.setenv("DATABASE_PATH", str(test_path))

    # Create the original table and insert data before FTS initialization.
    connection = db.get_connection()

    try:
        connection.execute("""
            CREATE TABLE knowledge_chunks (
                id INTEGER PRIMARY KEY,
                content TEXT NOT NULL,
                source TEXT NOT NULL
            )
        """)

        connection.executemany(
            """
            INSERT INTO knowledge_chunks (id, content, source)
            VALUES (?, ?, ?)
            """,
            [
                (1, "Existing Sentinel security documentation", "old.txt"),
                (2, "Existing database retrieval documentation", "old.txt"),
            ],
        )
        connection.commit()
    finally:
        connection.close()

    # Initialize FTS after the chunks already exist.
    db.initialize_database()

    connection = db.get_connection()

    try:
        results = connection.execute("""
            SELECT rowid
            FROM knowledge_chunks_fts
            WHERE knowledge_chunks_fts MATCH ?
        """, ("security",)).fetchall()

        assert len(results) == 1
        assert results[0]["rowid"] == 1
    finally:
        connection.close()

@pytest.mark.parametrize(
    "classification",
    ["SAFE", "SUSPICIOUS", "MALICIOUS"]
)
def test_valid_classifications_are_accepted(database, classification):
    event = sample_event()
    event["classification"] = classification

    event_id = db.save_security_event(event)

    assert event_id > 0


@pytest.mark.parametrize(
    "decision",
    ["ALLOW", "REVIEW", "BLOCK"]
)
def test_valid_decisions_are_accepted(database, decision):
    event = sample_event()
    event["decision"] = decision

    event_id = db.save_security_event(event)

    assert event_id > 0


@pytest.mark.parametrize(
    "classification",
    ["UNKNOWN", "safe", "", " ", None, 123, True]
)
def test_invalid_classifications_are_rejected(database, classification):
    event = sample_event()
    event["classification"] = classification

    with pytest.raises(ValueError):
        db.save_security_event(event)


@pytest.mark.parametrize(
    "decision",
    ["UNKNOWN", "allow", "", " ", None, 123, True]
)
def test_invalid_decisions_are_rejected(database, decision):
    event = sample_event()
    event["decision"] = decision

    with pytest.raises(ValueError):
        db.save_security_event(event)
