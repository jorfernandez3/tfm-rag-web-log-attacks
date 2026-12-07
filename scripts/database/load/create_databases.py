import os
import sys
from pathlib import Path
from time import sleep

PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT))

from src.database import (
    ingest_knowledge_documents,
    load_dataset_into_sqlite,
)


def wait_for_chroma() -> None:
    host = os.getenv("CHROMA_HOST")
    if not host:
        return

    import chromadb
    import httpx

    client = chromadb.HttpClient(
        host=host,
        port=int(os.getenv("CHROMA_PORT", "8000")),
    )
    for attempt in range(30):
        try:
            client.heartbeat()
            print(f"Chroma is ready at {host}:{os.getenv('CHROMA_PORT', '8000')}")
            return
        except (httpx.ConnectError, httpx.TimeoutException) as error:
            if attempt == 29:
                raise RuntimeError(
                    f"Chroma did not become available at {host}:"
                    f"{os.getenv('CHROMA_PORT', '8000')}"
                ) from error
            sleep(1)


def main() -> None:
    dataset_path = (
        PROJECT_ROOT / "data" / "rag_web_log_dataset_500" / "dataset_all.jsonl"
    )
    knowledge_path = PROJECT_ROOT / "knowledge_base" / "curated_sources.jsonl"
    sqlite_path = PROJECT_ROOT / "data" / "databases" / "experiments.sqlite3"
    chroma_path = PROJECT_ROOT / "data" / "chroma_security_knowledge"

    wait_for_chroma()
    record_count = load_dataset_into_sqlite(dataset_path, sqlite_path)
    collection_count = ingest_knowledge_documents(knowledge_path, chroma_path)

    print(f"SQLite database: {sqlite_path}")
    print(f"Dataset records imported: {record_count}")
    print(f"Chroma collection: trusted_security_knowledge_v1 ({collection_count} documents)")
    print(f"Knowledge sources: {knowledge_path}")


if __name__ == "__main__":
    main()
