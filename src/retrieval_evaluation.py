import json
from pathlib import Path
from typing import Any, Callable, Sequence

from src.database import retrieve_knowledge_documents


def load_retrieval_queries(queries_path: str | Path) -> list[dict[str, str]]:
    queries = []
    with Path(queries_path).open(encoding="utf-8") as queries_file:
        for line in queries_file:
            if line.strip():
                queries.append(json.loads(line))
    return queries


def evaluate_retrieval(
    queries: Sequence[dict[str, str]],
    persistence_path: str | Path,
    k: int = 3,
    embedding_function: Callable[[Sequence[str]], Sequence[Sequence[float]]]
    | None = None,
) -> dict[str, Any]:
    """Compute topic-level recall@k and precision@k over labelled queries."""
    per_query = []
    for query in queries:
        retrieved = retrieve_knowledge_documents(
            query["query"], persistence_path, limit=k, embedding_function=embedding_function
        )
        relevant = [
            document["metadata"]["topic"] == query["expected_topic"]
            for document in retrieved
        ]
        per_query.append(
            {
                "query_id": query["query_id"],
                "expected_topic": query["expected_topic"],
                "retrieved": [document["document_id"] for document in retrieved],
                "hit": any(relevant),
                "precision": sum(relevant) / len(relevant),
            }
        )

    topics = sorted({item["expected_topic"] for item in per_query})
    return {
        "k": k,
        "queries": len(per_query),
        "recall_at_k": sum(item["hit"] for item in per_query) / len(per_query),
        "precision_at_k": sum(item["precision"] for item in per_query)
        / len(per_query),
        "recall_at_k_by_topic": {
            topic: (
                sum(item["hit"] for item in per_query if item["expected_topic"] == topic)
                / sum(1 for item in per_query if item["expected_topic"] == topic)
            )
            for topic in topics
        },
        "per_query": per_query,
    }
