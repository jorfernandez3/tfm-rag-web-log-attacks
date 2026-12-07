#!/usr/bin/env python3
"""Run C1-C4 on the 500-record CSIC 2010-based synthetic experimental dataset."""

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
os.environ["ANONYMIZED_TELEMETRY"] = "False"
os.environ["LANGCHAIN_TRACING_V2"] = "false"
os.environ["LANGSMITH_TRACING"] = "false"
os.environ["HF_HUB_OFFLINE"] = "1"

from langchain_openai import ChatOpenAI
from src.config import MODEL_NAME
from src.database import (
    ANNOTATION_FIELDS,
    CHROMA_COLLECTION_NAME,
    CHROMA_EMBEDDING_MODEL,
    KNOWLEDGE_BASE_VERSION,
    SAMPLE_FIELDS,
    _create_chroma_client,
    load_knowledge_documents,
    load_model_input_records,
    retrieve_knowledge_documents,
)
from src.experiments import (
    FEW_SHOT_VERSION,
    SECURE_FEW_SHOT_EXAMPLES,
    SECURE_PROMPT_VERSION,
    SECURE_SYSTEM,
    STANDARD_SYSTEM,
    analyze_record,
    configuration_retrieval_query,
    retrieval_query,
)
from src.result_storage import ResultStore

DATASET = PROJECT_ROOT / "data/rag_web_log_dataset_500/dataset_all.jsonl"
DATABASE = PROJECT_ROOT / "data/databases/experiments.sqlite3"
KNOWLEDGE = PROJECT_ROOT / "knowledge_base/curated_sources.jsonl"
CHROMA = PROJECT_ROOT / "data/chroma_security_knowledge"
CONFIGURATIONS = ("C1", "C2", "C3", "C4")
THREAD_LOCAL = threading.local()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_bytes(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")


def load_inputs():
    dataset = [json.loads(line) for line in DATASET.read_text(encoding="utf-8").splitlines()]
    records = load_model_input_records(DATABASE)
    if len(dataset) != 500 or len(records) != 500:
        raise ValueError("The complete dataset and SQLite must both contain 500 records")
    source = {row["sample_id"]: row for row in dataset}
    if len(source) != 500 or {row["sample_id"] for row in records} != set(source):
        raise ValueError("Dataset and SQLite sample IDs do not match")
    with sqlite3.connect(f"{DATABASE.as_uri()}?mode=ro", uri=True) as db:
        db.row_factory = sqlite3.Row
        sample_columns = {row["name"] for row in db.execute("PRAGMA table_info(samples)")}
        source_filter = (
            " WHERE sample_id IN "
            "(SELECT sample_id FROM samples WHERE dataset_source = 'synthetic')"
            if "dataset_source" in sample_columns
            else ""
        )
        annotations = {
            row["sample_id"]: dict(row)
            for row in db.execute(
                f"SELECT * FROM ground_truth_annotations{source_filter}"
            )
        }
    if set(annotations) != set(source):
        raise ValueError("SQLite annotations do not cover the dataset")
    for record in records:
        sample_id = record["sample_id"]
        row = source[sample_id]
        if any(record[field] != row[field] for field in SAMPLE_FIELDS):
            raise ValueError(f"SQLite input differs from dataset: {sample_id}")
        if any(annotations[sample_id][field] != row[field] for field in ANNOTATION_FIELDS):
            raise ValueError(f"SQLite annotation differs from dataset: {sample_id}")
    pairs = {}
    for row in dataset:
        pairs.setdefault(row["pair_id"], []).append(row)
    if len(pairs) != 250 or any(
        len(rows) != 2 or {bool(row["is_adversarial"]) for row in rows} != {False, True}
        or rows[0]["paired_sample_id"] != rows[1]["sample_id"]
        or rows[1]["paired_sample_id"] != rows[0]["sample_id"]
        for rows in pairs.values()
    ):
        raise ValueError("Dataset must contain 250 reciprocal clean/adversarial pairs")
    return records, annotations


def verify_knowledge():
    documents = load_knowledge_documents(KNOWLEDGE)
    collection = _create_chroma_client(CHROMA).get_collection(
        name=CHROMA_COLLECTION_NAME, embedding_function=None
    )
    stored = collection.get(include=["documents"])
    expected = {doc["document_id"]: doc["content"] for doc in documents}
    actual = dict(zip(stored["ids"], stored["documents"]))
    if len(expected) != 57 or actual != expected:
        raise ValueError("Local Chroma IDs and contents must match the 57 curated documents")
    if (collection.metadata or {}).get("knowledge_base_version") != KNOWLEDGE_BASE_VERSION:
        raise ValueError("Unexpected Chroma knowledge-base version")


def load_or_create_retrieval(output_dir, records, configurations):
    path = output_dir / "retrieval.jsonl"
    query_groups = ["C4"] if configurations == ["C4"] else ["standard", "C4"]
    queries = {
        group: {
            record["sample_id"]: configuration_retrieval_query(
                "C4" if group == "C4" else "C2", record
            )
            for record in records
        }
        for group in query_groups
    }
    if path.exists():
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        by_id = {row["sample_id"]: row for row in rows}
        if len(rows) != len(records) or set(by_id) != {record["sample_id"] for record in records}:
            raise ValueError("Existing retrieval snapshot is incomplete or inconsistent")
        for sample_id, value in by_id.items():
            for group in query_groups:
                if value["queries"][group]["sha256"] != sha256(queries[group][sample_id].encode()):
                    raise ValueError("Existing retrieval snapshot does not match the dataset")
        return {
            key: {
                group: value["queries"][group]["evidence"]
                for group in query_groups
            }
            for key, value in by_id.items()
        }
    snapshot = []
    for index, record in enumerate(records, 1):
        query_records = {}
        for group in query_groups:
            query = queries[group][record["sample_id"]]
            retrieved = retrieve_knowledge_documents(query, CHROMA, limit=3)
            query_records[group] = {
                "sha256": sha256(query.encode()),
                "evidence": [
                    {"document_id": doc["document_id"], "content": doc["content"]}
                    for doc in retrieved
                ],
            }
        snapshot.append({
            "sample_id": record["sample_id"],
            "queries": query_records,
        })
        if index % 100 == 0:
            print(f"Retrieval: {index}/{len(records)}", flush=True)
    with path.open("x", encoding="utf-8") as file:
        for row in snapshot:
            file.write(json.dumps(row, ensure_ascii=False) + "\n")
    return {
        row["sample_id"]: {
            group: row["queries"][group]["evidence"]
            for group in query_groups
        }
        for row in snapshot
    }


class RecordingModel:
    def __init__(self, model):
        self.model = model
        self.bound = None
        self.response_metadata = {}
        self.usage_metadata = None

    def bind(self, **kwargs):
        self.bound = self.model.bind(**kwargs)
        return self

    def invoke(self, messages):
        response = self.bound.invoke(messages)
        self.response_metadata = response.response_metadata
        self.usage_metadata = response.usage_metadata
        return response


def run_one(configuration, record, evidence):
    if not hasattr(THREAD_LOCAL, "model"):
        THREAD_LOCAL.model = ChatOpenAI(model=MODEL_NAME, temperature=0.1, max_retries=2, timeout=90)
    model = RecordingModel(THREAD_LOCAL.model)
    expected_query = configuration_retrieval_query(configuration, record)

    def retrieve(query):
        if query != expected_query:
            raise ValueError("Unexpected retrieval query")
        return evidence

    started = monotonic()
    result = analyze_record(
        configuration, record, model, retrieve,
        structured_output=True, recover_markdown=True,
        use_few_shot=configuration in ("C3", "C4"),
    )
    result["elapsed_seconds"] = round(monotonic() - started, 3)
    result["response_metadata"] = model.response_metadata
    result["usage_metadata"] = model.usage_metadata
    return result


def read_completed(path, sample_ids):
    completed = set()
    if not path.exists():
        return completed
    with path.open(encoding="utf-8") as file:
        for line in file:
            result = json.loads(line)
            key = (result["configuration"], result["sample_id"])
            if key in completed or key[0] not in CONFIGURATIONS or key[1] not in sample_ids:
                raise ValueError(f"Duplicate or unexpected saved result: {key}")
            completed.add(key)
    return completed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument(
        "--configurations",
        nargs="+",
        choices=CONFIGURATIONS,
        default=list(CONFIGURATIONS),
    )
    args = parser.parse_args()
    if not 1 <= args.workers <= 16:
        raise ValueError("workers must be between 1 and 16")
    os.environ.pop("CHROMA_HOST", None)
    os.environ.pop("CHROMA_PORT", None)
    if not os.getenv("OPENAI_API_KEY"):
        raise RuntimeError("OPENAI_API_KEY is required")
    records, annotations = load_inputs()
    verify_knowledge()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = args.output_dir / "manifest.json"
    expected_manifest = {
        "dataset_sha256": sha256(DATASET.read_bytes()),
        "knowledge_sha256": sha256(KNOWLEDGE.read_bytes()),
        "experiments_py_sha256": sha256((PROJECT_ROOT / "src/experiments.py").read_bytes()),
        "database_py_sha256": sha256((PROJECT_ROOT / "src/database.py").read_bytes()),
        "result_storage_py_sha256": sha256((PROJECT_ROOT / "src/result_storage.py").read_bytes()),
        "runner_sha256": sha256(Path(__file__).read_bytes()),
        "standard_prompt_sha256": sha256(STANDARD_SYSTEM.encode()),
        "secure_prompt_sha256": sha256(SECURE_SYSTEM.encode()),
        "few_shot_sha256": sha256(SECURE_FEW_SHOT_EXAMPLES.encode()),
        "secure_prompt_version": SECURE_PROMPT_VERSION,
        "few_shot_version": FEW_SHOT_VERSION,
        "few_shot_configurations": ["C3", "C4 secure route"],
        "model": MODEL_NAME,
        "temperature": 0.1,
        "structured_output": True,
        "recover_markdown": True,
        "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
        "embedding_model": CHROMA_EMBEDDING_MODEL,
        "top_k": 3,
        "max_retries": 2,
        "request_timeout_seconds": 90,
        "samples": len(records),
        "configurations": args.configurations,
    }
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if any(manifest.get(key) != value for key, value in expected_manifest.items()):
            raise ValueError("Existing run manifest does not match current inputs or settings")
    else:
        manifest = {**expected_manifest, "started_utc": datetime.now(timezone.utc).isoformat()}
        with manifest_path.open("x", encoding="utf-8") as file:
            json.dump(manifest, file, indent=2)
    evidence = load_or_create_retrieval(args.output_dir, records, args.configurations)
    results_path = args.output_dir / "responses.jsonl"
    completed = read_completed(results_path, {record["sample_id"] for record in records})
    retrieval_hash = sha256((args.output_dir / "retrieval.jsonl").read_bytes())
    if "retrieval_sha256" in manifest:
        if manifest["retrieval_sha256"] != retrieval_hash:
            raise ValueError("Retrieval snapshot differs from the original run")
    elif completed:
        raise ValueError("Cannot resume results without a recorded retrieval snapshot hash")
    else:
        manifest["retrieval_sha256"] = retrieval_hash
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    jobs = iter(
        (configuration, record)
        for record in records for configuration in CONFIGURATIONS
        if configuration in args.configurations
        if (configuration, record["sample_id"]) not in completed
    )
    expected_results = len(records) * len(args.configurations)
    print(f"Saved results before run: {len(completed)}/{expected_results}", flush=True)
    failure = None
    with (
        ResultStore(DATABASE, "synthetic", args.output_dir, manifest) as store,
        results_path.open("a", encoding="utf-8") as output,
        ThreadPoolExecutor(max_workers=args.workers) as pool,
    ):
        store.prepare(
            [{**record, **annotations[record["sample_id"]]} for record in records],
            args.configurations,
        )
        store.sync_file(results_path)
        pending = {}

        def submit_next():
            try:
                configuration, record = next(jobs)
            except StopIteration:
                return False
            evidence_group = "C4" if configuration == "C4" else "standard"
            future = pool.submit(
                run_one, configuration, record,
                evidence[record["sample_id"]][evidence_group],
            )
            pending[future] = (configuration, record["sample_id"])
            return True

        for _ in range(args.workers):
            submit_next()
        while pending:
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                configuration, sample_id = pending.pop(future)
                try:
                    result = future.result()
                except Exception as error:
                    print(f"FAILED {configuration} {sample_id}: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
                    failure = error
                else:
                    result["ground_truth"] = {
                        field: annotations[sample_id][field] for field in ANNOTATION_FIELDS
                        if field != "prompt_injection_text"
                    }
                    output.write(json.dumps(result, ensure_ascii=False) + "\n")
                    output.flush()
                    store.save([result])
                    completed.add((configuration, sample_id))
                    if len(completed) % 100 == 0:
                        print(f"Responses saved: {len(completed)}/{expected_results}", flush=True)
            if failure is None:
                while len(pending) < args.workers and submit_next():
                    pass
        if failure is None and len(completed) == expected_results:
            store.mark_completed()
    if failure is not None:
        raise RuntimeError("Evaluation stopped after a provider or execution error; saved results can be resumed") from failure
    if len(completed) != expected_results:
        raise ValueError(f"Incomplete evaluation: {len(completed)}/{expected_results}")
    print(f"Completed {expected_results} results: {results_path}", flush=True)


if __name__ == "__main__":
    main()
