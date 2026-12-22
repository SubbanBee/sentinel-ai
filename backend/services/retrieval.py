
"""Read-only retrieval from the shared SQLite FTS5 knowledge index."""

import logging
import re

from backend.database.db import get_connection

logger = logging.getLogger(__name__)

MAX_RESULTS = 5


def _prepare_fts_query(query: str) -> str:
    """Convert user input into safely quoted FTS5 search terms."""
    terms = re.findall(r"\w+", query, flags=re.UNICODE)

    if not terms:
        return ""

    # Quote each term so FTS5 operators and special syntax
    # are treated as ordinary search terms.
    return " ".join(f'"{term}"' for term in terms)


def retrieve_context(query: str) -> list[dict]:
    """
    Retrieve relevant knowledge chunks using SQLite FTS5.

    Returns:
        List of dictionaries containing id, content, source, and score.
        Returns at most MAX_RESULTS chunks.
    """
    if not isinstance(query, str) or not query.strip():
        return []

    fts_query = _prepare_fts_query(query)

    if not fts_query:
        return []

    connection = None

    try:
        connection = get_connection()

        rows = connection.execute(
            """
            SELECT
                knowledge_chunks.id,
                knowledge_chunks.content,
                knowledge_chunks.source,
                bm25(knowledge_chunks_fts) AS score
            FROM knowledge_chunks_fts
            JOIN knowledge_chunks
                ON knowledge_chunks_fts.rowid = knowledge_chunks.id
            WHERE knowledge_chunks_fts MATCH ?
            ORDER BY bm25(knowledge_chunks_fts) ASC
            LIMIT ?
            """,
            (fts_query, MAX_RESULTS)
        ).fetchall()

        return [
            {
                "id": row["id"],
                "content": row["content"],
                "source": row["source"],
                "score": row["score"]
            }
            for row in rows
        ]

    except Exception:
        logger.exception("Knowledge retrieval failed")
        raise

    finally:
        if connection is not None:
            connection.close()
