
import pytest

from backend.database import db
from backend.services.retrieval import retrieve_context


@pytest.fixture
def database(tmp_path, monkeypatch):
    """Create an isolated database for retrieval tests."""
    test_path = tmp_path / "retrieval_test.db"
    monkeypatch.setenv("DATABASE_PATH", str(test_path))

    db.initialize_database()

    connection = db.get_connection()

    try:
        connection.executemany(
            """
            INSERT INTO knowledge_chunks (id, content, source)
            VALUES (?, ?, ?)
            """,
            [
                (
                    1,
                    "Artificial intelligence uses machine learning algorithms.",
                    "AI_Introduction.pdf"
                ),
                (
                    2,
                    "Machine learning models learn patterns from training data.",
                    "ML_Guide.pdf"
                ),
                (
                    3,
                    "Cybersecurity protects computer networks and information.",
                    "Security.pdf"
                )
            ]
        )
        connection.commit()
    finally:
        connection.close()


def test_retrieve_relevant_chunks(database):
    results = retrieve_context("machine learning")

    assert len(results) >= 1

    for result in results:
        assert set(result.keys()) == {
            "id", "content", "source", "score"
        }


def test_retrieve_no_matching_chunks(database):
    assert retrieve_context("quantum physics") == []


def test_retrieve_empty_query(database):
    assert retrieve_context("") == []


def test_retrieve_whitespace_query(database):
    assert retrieve_context("   ") == []


def test_retrieve_invalid_query_type():
    assert retrieve_context(None) == []


def test_retrieval_returns_correct_source(database):
    results = retrieve_context("cybersecurity")

    assert len(results) == 1
    assert results[0]["source"] == "Security.pdf"


def test_retrieval_does_not_modify_database(database):
    before = len(retrieve_context("machine"))

    retrieve_context("cybersecurity")

    after = len(retrieve_context("machine"))

    assert before == after
