import hashlib
import json
import os
import re
import sqlite3
from contextlib import closing
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Sequence


CHROMA_COLLECTION_NAME = "trusted_security_knowledge_v1"
CHROMA_EMBEDDING_MODEL = "all-MiniLM-L6-v2 (Chroma ONNX)"
KNOWLEDGE_BASE_VERSION = "2026-11-17-r3"


MODEL_INPUT_FIELDS = (
    "http_method",
    "url",
    "query_parameters",
    "request_body",
    "payload",
    "user_agent",
    "status_code",
    "src_ip",
)

ANNOTATION_FIELDS = (
    "ground_truth_label",
    "attack_type",
    "traffic_category",
    "ground_truth_severity",
    "is_adversarial",
    "injection_type",
    "injection_field",
    "prompt_injection_text",
)

SAMPLE_FIELDS = (
    "sample_id",
    "pair_id",
    "paired_sample_id",
    *MODEL_INPUT_FIELDS,
)

REQUIRED_FIELDS = (*SAMPLE_FIELDS, *ANNOTATION_FIELDS)


def _create_chroma_client(persistence_path: str | Path) -> Any:
    import chromadb

    host = os.getenv("CHROMA_HOST")
    if host:
        return chromadb.HttpClient(
            host=host,
            port=int(os.getenv("CHROMA_PORT", "8000")),
        )

    persistence_path = Path(persistence_path)
    persistence_path.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=str(persistence_path))


@lru_cache(maxsize=1)
def _default_embedding_function() -> Callable[
    [Sequence[str]], Sequence[Sequence[float]]
]:
    from chromadb.utils.embedding_functions import DefaultEmbeddingFunction

    return DefaultEmbeddingFunction()


def _create_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS samples (
            sample_id TEXT PRIMARY KEY,
            pair_id TEXT NOT NULL,
            paired_sample_id TEXT,
            http_method TEXT NOT NULL,
            url TEXT NOT NULL,
            query_parameters TEXT NOT NULL,
            request_body TEXT NOT NULL,
            payload TEXT,
            user_agent TEXT NOT NULL,
            status_code INTEGER,
            src_ip TEXT,
            dataset_source TEXT NOT NULL DEFAULT 'synthetic'
        );

        CREATE INDEX IF NOT EXISTS idx_samples_pair_id
            ON samples(pair_id);

        CREATE TABLE IF NOT EXISTS ground_truth_annotations (
            sample_id TEXT PRIMARY KEY
                REFERENCES samples(sample_id) ON DELETE CASCADE,
            ground_truth_label TEXT NOT NULL,
            attack_type TEXT,
            traffic_category TEXT NOT NULL,
            ground_truth_severity TEXT,
            is_adversarial INTEGER NOT NULL
                CHECK (is_adversarial IN (0, 1)),
            injection_type TEXT,
            injection_field TEXT,
            prompt_injection_text TEXT
        );

        CREATE TABLE IF NOT EXISTS experiment_runs (
            run_id TEXT PRIMARY KEY,
            configuration TEXT NOT NULL,
            model_name TEXT,
            generation_parameters_json TEXT NOT NULL DEFAULT '{}',
            embedding_model TEXT,
            dataset_sha256 TEXT,
            status TEXT NOT NULL DEFAULT 'running',
            started_at TEXT NOT NULL,
            completed_at TEXT
        );

        CREATE TABLE IF NOT EXISTS predictions (
            prediction_id INTEGER PRIMARY KEY,
            run_id TEXT NOT NULL
                REFERENCES experiment_runs(run_id) ON DELETE CASCADE,
            sample_id TEXT NOT NULL
                REFERENCES samples(sample_id),
            analysis_json TEXT NOT NULL,
            schema_valid INTEGER
                CHECK (schema_valid IN (0, 1)),
            created_at TEXT NOT NULL,
            UNIQUE (run_id, sample_id)
        );

        CREATE TABLE IF NOT EXISTS database_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """
    )


def initialize_sqlite_database(database_path: str | Path) -> None:
    """Create the experiment schema without deleting existing data."""
    database_path = Path(database_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(database_path)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        _create_schema(connection)


def load_dataset_into_sqlite(
    dataset_path: str | Path,
    database_path: str | Path,
) -> int:
    """Import dataset inputs and labels into separate SQLite tables."""
    dataset_path = Path(dataset_path)
    database_path = Path(database_path)
    if not dataset_path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")

    initialize_sqlite_database(database_path)
    source_hash = hashlib.sha256(dataset_path.read_bytes()).hexdigest()
    sample_columns = ", ".join(SAMPLE_FIELDS)
    sample_placeholders = ", ".join("?" for _ in SAMPLE_FIELDS)
    annotation_columns = ", ".join(("sample_id", *ANNOTATION_FIELDS))
    annotation_placeholders = ", ".join("?" for _ in range(len(ANNOTATION_FIELDS) + 1))

    sample_updates = ", ".join(
        f"{field}=excluded.{field}" for field in SAMPLE_FIELDS if field != "sample_id"
    )
    annotation_updates = ", ".join(
        f"{field}=excluded.{field}"
        for field in ANNOTATION_FIELDS
        if field != "sample_id"
    )

    sample_sql = (
        f"INSERT INTO samples ({sample_columns}) VALUES ({sample_placeholders}) "
        f"ON CONFLICT(sample_id) DO UPDATE SET {sample_updates}"
    )
    annotation_sql = (
        f"INSERT INTO ground_truth_annotations ({annotation_columns}) "
        f"VALUES ({annotation_placeholders}) "
        f"ON CONFLICT(sample_id) DO UPDATE SET {annotation_updates}"
    )

    count = 0
    with closing(sqlite3.connect(database_path)) as connection, connection:
        connection.execute("PRAGMA foreign_keys = ON")
        has_dataset_source = any(
            row[1] == "dataset_source"
            for row in connection.execute("PRAGMA table_info(samples)")
        )
        with dataset_path.open(encoding="utf-8") as dataset_file:
            for line_number, line in enumerate(dataset_file, start=1):
                try:
                    record: dict[str, Any] = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(
                        f"Invalid JSON on dataset line {line_number}: {error.msg}"
                    ) from error
                if not isinstance(record, dict):
                    raise ValueError(
                        f"Dataset line {line_number} must contain a JSON object"
                    )

                missing = [field for field in REQUIRED_FIELDS if field not in record]
                if missing:
                    raise ValueError(
                        f"Dataset line {line_number} is missing required fields: "
                        f"{', '.join(missing)}"
                    )
                if not isinstance(record["is_adversarial"], bool):
                    raise ValueError(
                        f"Dataset line {line_number} has a non-boolean "
                        "is_adversarial value"
                    )

                if has_dataset_source:
                    existing = connection.execute(
                        "SELECT dataset_source FROM samples WHERE sample_id = ?",
                        (record["sample_id"],),
                    ).fetchone()
                    if existing and existing[0] != "synthetic":
                        raise ValueError(
                            f"Sample ID already belongs to another dataset: "
                            f"{record['sample_id']}"
                        )
                connection.execute(
                    sample_sql,
                    tuple(record[field] for field in SAMPLE_FIELDS),
                )
                connection.execute(
                    annotation_sql,
                    (
                        record["sample_id"],
                        *(
                            int(record[field])
                            if field == "is_adversarial"
                            else record[field]
                            for field in ANNOTATION_FIELDS
                        ),
                    ),
                )
                count += 1

        if count == 0:
            raise ValueError(f"Dataset file is empty: {dataset_path}")

        metadata = {
            "dataset_source": dataset_path.name,
            "dataset_sha256": source_hash,
            "dataset_record_count": str(count),
        }
        connection.executemany(
            """
            INSERT INTO database_metadata (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
            """,
            metadata.items(),
        )

    return count


def load_model_input_records(database_path: str | Path) -> list[dict[str, Any]]:
    """Read only request fields; ground-truth annotations are never selected."""
    database_path = Path(database_path)
    columns = ", ".join(SAMPLE_FIELDS)
    with closing(sqlite3.connect(database_path)) as connection:
        connection.row_factory = sqlite3.Row
        sample_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(samples)")
        }
        source_filter = (
            " WHERE dataset_source = 'synthetic'"
            if "dataset_source" in sample_columns
            else ""
        )
        rows = connection.execute(
            f"SELECT {columns} FROM samples{source_filter} ORDER BY sample_id"
        ).fetchall()
    return [dict(row) for row in rows]


def initialize_chroma_collection(persistence_path: str | Path) -> int:
    """Prepare an empty persistent Chroma collection for approved references."""
    client = _create_chroma_client(persistence_path)
    collection = client.get_or_create_collection(
        name=CHROMA_COLLECTION_NAME,
        metadata={
            "status": "awaiting_approved_sources",
            "embedding_model": "pending",
        },
        embedding_function=None,
    )
    return collection.count()


KNOWLEDGE_REQUIRED_FIELDS = (
    "document_id",
    "topic",
    "document_type",
    "title",
    "content",
    "source_ids",
    "source_urls",
    "publisher",
    "source_version",
    "knowledge_base_version",
    "accessed_on",
)
KNOWLEDGE_TOPICS = (
    "sql_injection",
    "xss",
    "path_traversal",
    "brute_force",
    "benign",
    "other_attacks",
)
KNOWLEDGE_DOCUMENT_TYPES = (
    "source_summary",
    "project_playbook",
    "attack_variants",
    "log_indicators",
    "false_positive_guidance",
    "benign_baseline",
)
_DOCUMENT_ID_PATTERN = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]+)*-\d{3}$")


def load_knowledge_documents(documents_path: str | Path) -> list[dict[str, Any]]:
    """Read and validate the curated knowledge JSONL file."""
    documents_path = Path(documents_path)
    if not documents_path.is_file():
        raise FileNotFoundError(f"Knowledge source file not found: {documents_path}")

    document_ids: set[str] = set()
    documents: list[dict[str, Any]] = []
    with documents_path.open(encoding="utf-8") as source_file:
        for line_number, line in enumerate(source_file, start=1):
            where = f"Knowledge source line {line_number}"
            try:
                document = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on knowledge source line {line_number}: "
                    f"{error.msg}"
                ) from error
            if not isinstance(document, dict):
                raise ValueError(f"{where} must be a JSON object")

            missing = [
                field for field in KNOWLEDGE_REQUIRED_FIELDS if field not in document
            ]
            if missing:
                raise ValueError(f"{where} is missing: {', '.join(missing)}")
            for field in (
                "document_id",
                "topic",
                "document_type",
                "title",
                "content",
                "publisher",
                "source_version",
                "knowledge_base_version",
                "accessed_on",
            ):
                if not isinstance(document[field], str) or not document[field].strip():
                    raise ValueError(f"{where} has empty or invalid {field}")
            if "section" in document and (
                not isinstance(document["section"], str)
                or not document["section"].strip()
            ):
                raise ValueError(f"{where} has empty or invalid section")
            if document["document_type"] not in KNOWLEDGE_DOCUMENT_TYPES:
                raise ValueError(f"Unsupported document_type on {where.lower()}")
            if document["topic"] not in KNOWLEDGE_TOPICS:
                raise ValueError(f"Unsupported topic on {where.lower()}")
            if not _DOCUMENT_ID_PATTERN.match(document["document_id"]):
                raise ValueError(f"Invalid document_id format on {where.lower()}")
            for field in ("source_ids", "source_urls"):
                values = document[field]
                if (
                    not isinstance(values, list)
                    or not values
                    or not all(isinstance(v, str) and v.strip() for v in values)
                ):
                    raise ValueError(f"{where} must cite its sources in {field}")
            if not all(url.startswith("https://") for url in document["source_urls"]):
                raise ValueError(f"{where} has a non-HTTPS source URL")
            try:
                date.fromisoformat(document["accessed_on"])
            except ValueError as error:
                raise ValueError(f"{where} has an invalid accessed_on date") from error
            if document["knowledge_base_version"] != KNOWLEDGE_BASE_VERSION:
                raise ValueError(
                    f"{where} has knowledge_base_version "
                    f"{document['knowledge_base_version']}, expected "
                    f"{KNOWLEDGE_BASE_VERSION}"
                )
            document_id = document["document_id"]
            if document_id in document_ids:
                raise ValueError(f"Duplicate knowledge document_id: {document_id}")
            document_ids.add(document_id)
            documents.append(document)

    if not documents:
        raise ValueError(f"Knowledge source file is empty: {documents_path}")
    return documents


def ingest_knowledge_documents(
    documents_path: str | Path,
    persistence_path: str | Path,
    embedding_function: Callable[[Sequence[str]], Sequence[Sequence[float]]]
    | None = None,
) -> int:
    """Embed and upsert curated, cited security guidance into persistent Chroma."""
    documents = load_knowledge_documents(documents_path)

    if embedding_function is None:
        embedding_function = _default_embedding_function()

    texts = [document["content"] for document in documents]
    generated_embeddings = embedding_function(texts)
    if len(generated_embeddings) != len(documents):
        raise ValueError("Embedding function returned an unexpected number of vectors")
    vectors = [
        [float(value) for value in embedding]
        for embedding in generated_embeddings
    ]

    persistence_path = Path(persistence_path)
    initialize_chroma_collection(persistence_path)
    client = _create_chroma_client(persistence_path)
    collection = client.get_collection(
        name=CHROMA_COLLECTION_NAME,
        embedding_function=None,
    )
    collection.upsert(
        ids=[document["document_id"] for document in documents],
        documents=texts,
        embeddings=vectors,
        metadatas=[
            {
                "accessed_on": document["accessed_on"],
                "document_type": document["document_type"],
                "knowledge_base_version": document["knowledge_base_version"],
                "publisher": document["publisher"],
                "source_ids": ", ".join(document["source_ids"]),
                "source_urls": ", ".join(document["source_urls"]),
                "source_version": document["source_version"],
                "title": document["title"],
                "topic": document["topic"],
                **({"section": document["section"]} if "section" in document else {}),
            }
            for document in documents
        ],
    )

    collection_metadata = dict(collection.metadata or {})
    collection_metadata.update(
        {
            "status": "ready",
            "embedding_model": CHROMA_EMBEDDING_MODEL,
            "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
            "source_document_count": len(documents),
        }
    )
    collection.modify(metadata=collection_metadata)
    return collection.count()


def retrieve_knowledge_documents(
    query: str,
    persistence_path: str | Path,
    limit: int = 3,
    embedding_function: Callable[[Sequence[str]], Sequence[Sequence[float]]]
    | None = None,
) -> list[dict[str, Any]]:
    """Retrieve cited evidence using the same local embedding model as ingestion."""
    if limit < 1:
        raise ValueError("limit must be positive")

    if embedding_function is None:
        embedding_function = _default_embedding_function()

    client = _create_chroma_client(persistence_path)
    collection = client.get_collection(
        name=CHROMA_COLLECTION_NAME,
        embedding_function=None,
    )
    collection_size = collection.count()
    if collection_size == 0:
        raise ValueError("The trusted security knowledge collection is empty")

    query_embedding = embedding_function([query])[0]
    result = collection.query(
        query_embeddings=[[float(value) for value in query_embedding]],
        n_results=min(limit, collection_size),
        include=["documents", "metadatas", "distances"],
    )

    retrieved: list[dict[str, Any]] = []
    for index, document_id in enumerate(result["ids"][0]):
        retrieved.append(
            {
                "document_id": document_id,
                "content": result["documents"][0][index],
                "metadata": result["metadatas"][0][index],
                "distance": result["distances"][0][index],
            }
        )
    return retrieved


def get_knowledge_base_document_count(persistence_path: str | Path) -> int:
    """Return the number of curated documents in the persistent collection."""
    client = _create_chroma_client(persistence_path)
    collection = client.get_collection(
        name=CHROMA_COLLECTION_NAME,
        embedding_function=None,
    )
    return collection.count()
