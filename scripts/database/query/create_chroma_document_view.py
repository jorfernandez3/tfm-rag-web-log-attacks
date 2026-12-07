#!/usr/bin/env python3
"""Create a read-only, tabular view of the local Chroma knowledge collection."""

import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
CHROMA_DATABASE = PROJECT_ROOT / "data/chroma_security_knowledge/chroma.sqlite3"

VIEW_SQL = """
CREATE VIEW knowledge_documents_view AS
SELECT
    e.embedding_id AS document_id,
    MAX(CASE WHEN m.key = 'title' THEN m.string_value END) AS title,
    MAX(CASE WHEN m.key = 'topic' THEN m.string_value END) AS topic,
    MAX(CASE WHEN m.key = 'document_type' THEN m.string_value END) AS document_type,
    MAX(CASE WHEN m.key = 'chroma:document' THEN m.string_value END) AS content,
    MAX(CASE WHEN m.key = 'source_ids' THEN m.string_value END) AS source_ids,
    MAX(CASE WHEN m.key = 'source_urls' THEN m.string_value END) AS source_urls,
    MAX(CASE WHEN m.key = 'publisher' THEN m.string_value END) AS publisher,
    MAX(CASE WHEN m.key = 'source_version' THEN m.string_value END) AS source_version,
    MAX(CASE WHEN m.key = 'knowledge_base_version' THEN m.string_value END) AS knowledge_base_version,
    MAX(CASE WHEN m.key = 'accessed_on' THEN m.string_value END) AS accessed_on,
    MAX(CASE WHEN m.key = 'section' THEN m.string_value END) AS section
FROM embeddings AS e
JOIN segments AS s ON s.id = e.segment_id
JOIN collections AS c ON c.id = s.collection
JOIN databases AS d ON d.id = c.database_id
LEFT JOIN embedding_metadata AS m ON m.id = e.id
WHERE c.name = 'trusted_security_knowledge_v1'
  AND d.name = 'default_database'
  AND d.tenant_id = 'default_tenant'
GROUP BY e.id, e.embedding_id
"""


def create_document_view(database_path: Path) -> int:
    if not database_path.is_file():
        raise FileNotFoundError(f"Local Chroma database not found: {database_path}")
    uri = f"{database_path.resolve().as_uri()}?mode=rw"
    with sqlite3.connect(uri, uri=True) as db:
        db.execute("BEGIN IMMEDIATE")
        collection_count = db.execute(
            """
            SELECT COUNT(*) FROM collections AS c
            JOIN databases AS d ON d.id = c.database_id
            WHERE c.name = ? AND d.name = ? AND d.tenant_id = ?
            """,
            ("trusted_security_knowledge_v1", "default_database", "default_tenant"),
        ).fetchone()[0]
        if collection_count != 1:
            raise ValueError("The default Chroma knowledge collection was not found")
        existing = db.execute(
            "SELECT type, sql FROM sqlite_master WHERE name = ?",
            ("knowledge_documents_view",),
        ).fetchone()
        if existing:
            if existing[0] != "view" or existing[1] != VIEW_SQL.strip():
                raise ValueError("An incompatible knowledge_documents_view already exists")
        else:
            db.execute(VIEW_SQL)
        count = db.execute("SELECT COUNT(*) FROM knowledge_documents_view").fetchone()[0]
    return count


if __name__ == "__main__":
    print(f"Chroma document view ready: {create_document_view(CHROMA_DATABASE)} rows")
