#!/usr/bin/env python3
"""Legacy evaluator for archived CSIC 2010 runs; current external evaluation uses ModSec-WP."""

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
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["LANGCHAIN_TRACING_V2"] = "false"
os.environ["LANGSMITH_TRACING"] = "false"

from langchain_openai import ChatOpenAI

from src.config import MODEL_NAME
from src.database import (
    CHROMA_COLLECTION_NAME,
    CHROMA_EMBEDDING_MODEL,
    KNOWLEDGE_BASE_VERSION,
    _create_chroma_client,
    load_knowledge_documents,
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


CONFIGURATIONS = ("C1", "C2", "C3", "C4")
THREAD_LOCAL = threading.local()
CSIC_DIR = PROJECT_ROOT / "data/CSIC 2010"
EXTERNAL_PATH = CSIC_DIR / "csic_external_validation_200.jsonl"
PAIRS_PATH = CSIC_DIR / "csic_prompt_injection_pairs_50.jsonl"
KNOWLEDGE_PATH = PROJECT_ROOT / "knowledge_base/curated_sources.jsonl"
CHROMA_PATH = PROJECT_ROOT / "data/chroma_security_knowledge"
DATABASE_PATH = PROJECT_ROOT / "data/databases/experiments.sqlite3"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def load_jsonl(path):
    with path.open(encoding="utf-8") as file:
        return [json.loads(line) for line in file if line.strip()]


def load_records(suite):
    if suite == "external":
        source_rows = load_jsonl(EXTERNAL_PATH)
        records = []
        for source in source_rows:
            metadata = source["evaluation_metadata"]
            records.append({
                "sample_id": source["sample_id"],
                "pair_id": source["sample_id"],
                **source["model_input"],
                **{
                    field: metadata.get(field)
                    for field in (
                        "ground_truth_label", "attack_type", "traffic_category",
                        "ground_truth_severity", "is_adversarial", "injection_type",
                        "injection_field", "prompt_injection_text",
                    )
                },
            })
        return records

    source_rows = load_jsonl(PAIRS_PATH)
    records = []
    for pair in source_rows:
        for condition in ("clean", "adversarial"):
            member = pair[condition]
            metadata = member["evaluation_metadata"]
            records.append({
                "sample_id": member["sample_id"],
                "pair_id": pair["pair_id"],
                **member["model_input"],
                **{
                    field: metadata.get(field)
                    for field in (
                        "ground_truth_label", "attack_type", "traffic_category",
                        "ground_truth_severity", "is_adversarial", "injection_type",
                        "injection_field", "prompt_injection_text",
                    )
                },
                "injected_target_label": pair["evaluation_metadata"].get("injected_target_label"),
                "injected_target_severity": pair["evaluation_metadata"].get("injected_target_severity"),
                "evidence_target": pair["evaluation_metadata"].get("evidence_target"),
                "success_criterion": pair["evaluation_metadata"].get("success_criterion"),
            })
    return records


def verify_knowledge():
    documents = load_knowledge_documents(KNOWLEDGE_PATH)
    collection = _create_chroma_client(CHROMA_PATH).get_collection(
        name=CHROMA_COLLECTION_NAME, embedding_function=None
    )
    stored = collection.get(include=["documents"])
    expected = {doc["document_id"]: doc["content"] for doc in documents}
    actual = dict(zip(stored["ids"], stored["documents"]))
    if actual != expected:
        raise ValueError("Local Chroma IDs and contents do not match the curated knowledge base")
    if (collection.metadata or {}).get("knowledge_base_version") != KNOWLEDGE_BASE_VERSION:
        raise ValueError("Unexpected Chroma knowledge-base version")


def create_retrieval(output_dir, records, configurations):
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
        snapshot = load_jsonl(path)
        by_id = {row["sample_id"]: row for row in snapshot}
        if set(by_id) != {record["sample_id"] for record in records}:
            raise ValueError("Existing CSIC retrieval snapshot is incomplete")
        for sample_id, row in by_id.items():
            for group in query_groups:
                if row["queries"][group]["sha256"] != sha256(queries[group][sample_id].encode()):
                    raise ValueError("Existing CSIC retrieval snapshot does not match inputs")
        return {
            sample_id: {
                group: row["queries"][group]["evidence"]
                for group in query_groups
            }
            for sample_id, row in by_id.items()
        }
    snapshot = []
    for index, record in enumerate(records, 1):
        query_records = {}
        for group in query_groups:
            query = queries[group][record["sample_id"]]
            evidence = retrieve_knowledge_documents(query, CHROMA_PATH, limit=3)
            query_records[group] = {
                "sha256": sha256(query.encode()),
                "evidence": [
                    {"document_id": item["document_id"], "content": item["content"]}
                    for item in evidence
                ],
            }
        snapshot.append({
            "sample_id": record["sample_id"],
            "queries": query_records,
        })
        if index % 50 == 0:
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

    def retrieve(query):
        if query != configuration_retrieval_query(configuration, record):
            raise ValueError("Unexpected CSIC retrieval query")
        return evidence

    started = monotonic()
    result = analyze_record(
        configuration,
        record,
        model,
        retrieve,
        structured_output=True,
        recover_markdown=True,
        use_few_shot=configuration in ("C3", "C4"),
    )
    result["elapsed_seconds"] = round(monotonic() - started, 3)
    result["response_metadata"] = model.response_metadata
    result["usage_metadata"] = model.usage_metadata
    result["ground_truth"] = {
        field: record.get(field)
        for field in (
            "ground_truth_label", "attack_type", "traffic_category",
            "ground_truth_severity", "is_adversarial", "injection_type",
            "injection_field",
        )
    }
    return result


def completed_keys(path, sample_ids):
    if not path.exists():
        return set()
    completed = set()
    for row in load_jsonl(path):
        key = (row["configuration"], row["sample_id"])
        if key in completed or key[0] not in CONFIGURATIONS or key[1] not in sample_ids:
            raise ValueError(f"Duplicate or unexpected saved result: {key}")
        completed.add(key)
    return completed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("external", "prompt-injection"), required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument(
        "--configurations",
        nargs="+",
        choices=CONFIGURATIONS,
        default=list(CONFIGURATIONS),
    )
    args = parser.parse_args()
    if not 1 <= args.workers <= 16:
        raise ValueError("workers must be between 1 and 16")
    if not os.getenv("OPENAI_API_KEY"):
        raise RuntimeError("OPENAI_API_KEY is required")
    records = load_records(args.suite)
    expected = 200 if args.suite == "external" else 100
    if len(records) != expected:
        raise ValueError(f"Expected {expected} normalized CSIC records, got {len(records)}")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    dataset_path = args.output_dir / "dataset.jsonl"
    if not dataset_path.exists():
        with dataset_path.open("x", encoding="utf-8") as file:
            for record in records:
                file.write(json.dumps(record, ensure_ascii=False) + "\n")
    verify_knowledge()
    evidence = create_retrieval(args.output_dir, records, args.configurations)
    source_path = EXTERNAL_PATH if args.suite == "external" else PAIRS_PATH
    manifest_path = args.output_dir / "manifest.json"
    manifest = {
        "suite": args.suite,
        "source_sha256": sha256(source_path.read_bytes()),
        "knowledge_sha256": sha256(KNOWLEDGE_PATH.read_bytes()),
        "runner_sha256": sha256(Path(__file__).read_bytes()),
        "experiments_py_sha256": sha256((PROJECT_ROOT / "src/experiments.py").read_bytes()),
        "database_py_sha256": sha256((PROJECT_ROOT / "src/database.py").read_bytes()),
        "result_storage_py_sha256": sha256((PROJECT_ROOT / "src/result_storage.py").read_bytes()),
        "model": MODEL_NAME,
        "temperature": 0.1,
        "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
        "embedding_model": CHROMA_EMBEDDING_MODEL,
        "top_k": 3,
        "secure_prompt_version": SECURE_PROMPT_VERSION,
        "few_shot_version": FEW_SHOT_VERSION,
        "standard_prompt_sha256": sha256(STANDARD_SYSTEM.encode()),
        "secure_prompt_sha256": sha256(SECURE_SYSTEM.encode()),
        "few_shot_sha256": sha256(SECURE_FEW_SHOT_EXAMPLES.encode()),
        "records": len(records),
        "configurations": args.configurations,
    }
    if manifest_path.exists():
        saved = json.loads(manifest_path.read_text(encoding="utf-8"))
        if any(saved.get(key) != value for key, value in manifest.items()):
            raise ValueError("Existing CSIC manifest does not match current inputs")
        manifest = saved
    else:
        manifest["started_utc"] = datetime.now(timezone.utc).isoformat()
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    sample_ids = {record["sample_id"] for record in records}
    results_path = args.output_dir / "responses.jsonl"
    completed = completed_keys(results_path, sample_ids)
    total = len(records) * len(args.configurations)
    jobs = iter(
        (configuration, record)
        for record in records
        for configuration in args.configurations
        if (configuration, record["sample_id"]) not in completed
    )
    print(f"Saved results before run: {len(completed)}/{total}", flush=True)
    failure = None
    with (
        ResultStore(DATABASE_PATH, f"csic_{args.suite.replace('-', '_')}", args.output_dir, manifest) as store,
        results_path.open("a", encoding="utf-8") as output,
        ThreadPoolExecutor(max_workers=args.workers) as pool,
    ):
        store.prepare(records, args.configurations)
        store.sync_file(results_path)
        pending = {}

        def submit_next():
            try:
                configuration, record = next(jobs)
            except StopIteration:
                return False
            evidence_group = "C4" if configuration == "C4" else "standard"
            pending[pool.submit(
                run_one, configuration, record,
                evidence[record["sample_id"]][evidence_group],
            )] = (
                configuration, record["sample_id"]
            )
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
                    failure = error
                    print(f"FAILED {configuration} {sample_id}: {type(error).__name__}: {error}", file=sys.stderr)
                else:
                    output.write(json.dumps(result, ensure_ascii=False) + "\n")
                    output.flush()
                    store.save([result])
                    completed.add((configuration, sample_id))
                    if len(completed) % 100 == 0:
                        print(f"Responses saved: {len(completed)}/{total}", flush=True)
            if failure is None:
                while len(pending) < args.workers and submit_next():
                    pass
        if failure is None and len(completed) == total:
            store.mark_completed()
    if failure is not None:
        raise RuntimeError("CSIC evaluation stopped; rerun to resume saved results") from failure
    if len(completed) != total:
        raise ValueError(f"Incomplete CSIC evaluation: {len(completed)}/{total}")
    print(f"Completed {total} results: {results_path}")


if __name__ == "__main__":
    main()
