
"""Read-only retrieval from the shared SQLite FTS5 knowledge index."""

import logging

from backend.database.db import get_connection

logger = logging.getLogger(__name__)


def retrieve_context(query: str) -> list[dict]:
    """
    Retrieve relevant knowledge chunks using SQLite FTS5.

    Returns:
        List of dictionaries containing id, content, source, and score.
    """

    if not isinstance(query, str) or not query.strip():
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
            """,
            (query.strip(),)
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
