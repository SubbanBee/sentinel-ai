#dhanu
"""
Sentinel AI database module.

Responsibilities:
- Security event storage
- Shared SQLite connection management
- Knowledge chunk storage schema
- FTS5 external-content synchronization

Document ingestion owns writing knowledge chunks.
Retrieval modules should only read/search knowledge chunks.
"""

import json
import logging
import os
import re
import sqlite3
import uuid

from datetime import datetime, timezone
from pathlib import Path


logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ALLOWED_SOURCES = {"PROMPT", "DOCUMENT", "CHAT"}

ALLOWED_CLASSIFICATIONS = {"SAFE", "SUSPICIOUS", "MALICIOUS"}
ALLOWED_DECISIONS = {"ALLOW", "REVIEW", "BLOCK"}
ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


def _rebuild_fts5_index(connection: sqlite3.Connection) -> None:
    """Rebuild the external-content FTS5 index from its source table."""
    connection.execute("""
        INSERT INTO knowledge_chunks_fts(knowledge_chunks_fts)
        VALUES ('rebuild')
    """)


def _check_fts5_integrity(connection: sqlite3.Connection) -> None:
    """Verify FTS5 index consistency against the external content table."""
    connection.execute("""
        INSERT INTO knowledge_chunks_fts(knowledge_chunks_fts, rank)
        VALUES ('integrity-check', 1)
    """)


def _is_fts5_integrity_error(error: sqlite3.DatabaseError) -> bool:
    """Identify FTS5 external-content inconsistency errors only."""
    error_code = getattr(error, "sqlite_errorcode", None)
    return error_code in {
        getattr(sqlite3, "SQLITE_CORRUPT", 11),
        getattr(sqlite3, "SQLITE_CORRUPT_VTAB", 267),
    }



def _database_path() -> Path:
    """Return configured database path, relative to project root if needed."""
    configured_path = os.getenv("DATABASE_PATH")

    if configured_path:
        path = Path(configured_path)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path

    return PROJECT_ROOT / "backend" / "data" / "sentinel.db"


def get_connection() -> sqlite3.Connection:
    """
    Create and return a new SQLite connection.

    Each caller owns its connection and must close it.
    """
    database_path = _database_path()
    database_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(
        str(database_path),
        timeout=10
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def initialize_database() -> None:
    """
    Initialize security event and retrieval database tables.

    Safe to call multiple times.
    """
    connection = get_connection()

    try:
        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    source TEXT NOT NULL
                        CHECK(source IN ('PROMPT', 'DOCUMENT', 'CHAT')),
                    classification TEXT NOT NULL,
                    risk_score INTEGER NOT NULL
                        CHECK(risk_score BETWEEN 0 AND 100),
                    decision TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    request_id TEXT
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS knowledge_chunks (
                    id INTEGER PRIMARY KEY,
                    content TEXT NOT NULL,
                    source TEXT NOT NULL
                )
            """)

            fts_index_exists = connection.execute(
                """
                SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'knowledge_chunks_fts'
                """
            ).fetchone() is not None

            connection.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_chunks_fts
                USING fts5(
                    content,
                    source,
                    content='knowledge_chunks',
                    content_rowid='id'
                )
            """)

            # Synchronize newly inserted knowledge chunks.
            connection.execute("""
                CREATE TRIGGER IF NOT EXISTS knowledge_chunks_ai
                AFTER INSERT ON knowledge_chunks
                BEGIN
                    INSERT INTO knowledge_chunks_fts(
                        rowid, content, source
                    )
                    VALUES (
                        new.id, new.content, new.source
                    );
                END
            """)

            # Remove old indexed content before an update.
            connection.execute("""
                CREATE TRIGGER IF NOT EXISTS knowledge_chunks_ad
                AFTER DELETE ON knowledge_chunks
                BEGIN
                    INSERT INTO knowledge_chunks_fts(
                        knowledge_chunks_fts,
                        rowid,
                        content,
                        source
                    )
                    VALUES (
                        'delete',
                        old.id,
                        old.content,
                        old.source
                    );
                END
            """)

            # Replace old indexed content after an update.
            connection.execute("""
                CREATE TRIGGER IF NOT EXISTS knowledge_chunks_au
                AFTER UPDATE ON knowledge_chunks
                BEGIN
                    INSERT INTO knowledge_chunks_fts(
                        knowledge_chunks_fts,
                        rowid,
                        content,
                        source
                    )
                    VALUES (
                        'delete',
                        old.id,
                        old.content,
                        old.source
                    );

                    INSERT INTO knowledge_chunks_fts(
                        rowid, content, source
                    )
                    VALUES (
                        new.id, new.content, new.source
                    );
                END
            """)

            # Build the index when the FTS5 table is first created.
            if not fts_index_exists:
                _rebuild_fts5_index(connection)

            # Verify existing indexes and recover only from FTS5 inconsistency.
            try:
                _check_fts5_integrity(connection)
            except sqlite3.DatabaseError as error:
                if not _is_fts5_integrity_error(error):
                    raise

                logger.warning(
                    "FTS5 index inconsistency detected; rebuilding the index."
                )
                _rebuild_fts5_index(connection)

                # A failure here must propagate; do not silently accept recovery.
                _check_fts5_integrity(connection)

    except sqlite3.Error:
        logger.exception("Database initialization failed")
        raise

    finally:
        connection.close()


def save_security_event(event: dict) -> int:
    """
    Validate and save one security event.

    Only safe security metadata is stored. Raw user content and PII
    are never persisted in findings.
    """
    if not isinstance(event, dict):
        raise ValueError("event must be a dictionary")

    source = event.get("source")
    classification = event.get("classification")
    risk_score = event.get("risk_score")
    decision = event.get("decision")
    findings = event.get("findings", [])
    request_id = event.get("request_id")

    # Validate source
    if not isinstance(source, str) or source not in ALLOWED_SOURCES:
        raise ValueError("Invalid event source")

    # Strict classification allowlist
    if (
        not isinstance(classification, str)
        or classification not in ALLOWED_CLASSIFICATIONS
    ):
        raise ValueError("Invalid event classification")

    # Strict decision allowlist
    if (
        not isinstance(decision, str)
        or decision not in ALLOWED_DECISIONS
    ):
        raise ValueError("Invalid event decision")

    # Validate risk score
    if (
        isinstance(risk_score, bool)
        or not isinstance(risk_score, int)
        or not 0 <= risk_score <= 100
    ):
        raise ValueError("risk_score must be an integer between 0 and 100")

    # Validate findings structure
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")

    if not all(isinstance(item, dict) for item in findings):
        raise ValueError("Each finding must be a dictionary")

    # Database-level findings sanitization
    sanitized_findings = []

    for finding in findings:
        safe_finding = {}

        for key in ("category", "type"):
            value = finding.get(key)

            if (
                isinstance(value, str)
                and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value)
            ):
                safe_finding[key] = value.upper()

        severity = finding.get("severity")

        if isinstance(severity, str):
            severity = severity.upper()

            if severity in ALLOWED_SEVERITIES:
                safe_finding["severity"] = severity

        if safe_finding:
            sanitized_findings.append(safe_finding)

    # Generate request ID when missing
    if request_id is None:
        request_id = str(uuid.uuid4())
    elif not isinstance(request_id, str):
        raise ValueError("request_id must be a string or None")

    findings_json = json.dumps(
        sanitized_findings,
        ensure_ascii=False
    )

    created_at = (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )

    connection = get_connection()

    try:
        with connection:
            cursor = connection.execute(
                """
                INSERT INTO security_events (
                    created_at,
                    source,
                    classification,
                    risk_score,
                    decision,
                    findings_json,
                    request_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    source,
                    classification,
                    risk_score,
                    decision,
                    findings_json,
                    request_id,
                )
            )

            return cursor.lastrowid

    except sqlite3.Error:
        logger.exception("Failed to save security event")
        raise

    finally:
        connection.close()


def get_security_events(limit: int = 100) -> list[dict]:
    """
    Return the newest security events first.

    The findings_json database column is returned as a findings list.
    """
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit <= 0
    ):
        raise ValueError("limit must be a positive integer")

    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT
                id,
                created_at,
                source,
                classification,
                risk_score,
                decision,
                findings_json,
                request_id
            FROM security_events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,)
        ).fetchall()

        events = []

        for row in rows:
            try:
                findings = json.loads(row["findings_json"])
                if not isinstance(findings, list):
                    findings = []
            except (json.JSONDecodeError, TypeError):
                logger.warning(
                    "Invalid findings JSON in security event id=%s",
                    row["id"]
                )
                findings = []

            events.append({
                "id": row["id"],
                "created_at": row["created_at"],
                "source": row["source"],
                "classification": row["classification"],
                "risk_score": row["risk_score"],
                "decision": row["decision"],
                "findings": findings,
                "request_id": row["request_id"]
            })

        return events

    except sqlite3.Error:
        logger.exception("Failed to retrieve security events")
        raise

    finally:
        connection.close()

def insert_knowledge_chunks(chunks: list[dict]) -> list[int]:
    """
    Insert multiple approved knowledge chunks in one transaction.

    Each chunk must contain non-empty content and source strings.
    Returns the automatically generated database IDs.
    Approval must be enforced by the ingestion workflow.
    """
    if not isinstance(chunks, list):
        raise ValueError("chunks must be a list")

    if not chunks:
        return []

    validated_chunks = []

    for chunk in chunks:
        if not isinstance(chunk, dict):
            raise ValueError("Each chunk must be a dictionary")

        content = chunk.get("content")
        source = chunk.get("source")

        if not isinstance(content, str) or not content.strip():
            raise ValueError("Chunk content must be a non-empty string")

        if not isinstance(source, str) or not source.strip():
            raise ValueError("Chunk source must be a non-empty string")

        validated_chunks.append((content.strip(), source.strip()))

    connection = get_connection()

    try:
        with connection:
            inserted_ids = []

            for content, source in validated_chunks:
                cursor = connection.execute(
                    """
                    INSERT INTO knowledge_chunks (content, source)
                    VALUES (?, ?)
                    """,
                    (content, source)
                )
                inserted_ids.append(cursor.lastrowid)

        return inserted_ids

    except sqlite3.Error:
        logger.exception("Failed to insert knowledge chunks")
        raise

    finally:
        connection.close()
