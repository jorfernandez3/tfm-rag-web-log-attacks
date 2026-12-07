#!/usr/bin/env python3
"""Evaluate C1-C4 on the ModSec-WP external evaluation dataset."""

import argparse
import hashlib
import json
import os
import sys
import threading
from collections import Counter, defaultdict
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

from scripts.attack_type_metrics import (
    attack_type_field_matches,
    end_to_end_attack_type_is_correct,
)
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
)
from src.result_storage import ResultStore

DEFAULT_DATASET = (
    PROJECT_ROOT
    / "data/DATASET VALIDATION/ModSec-WP/PROCESSED/PILOT_400/dataset.jsonl"
)
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "results/ModSec-WP/PILOT_400"
KNOWLEDGE_PATH = PROJECT_ROOT / "knowledge_base/curated_sources.jsonl"
CHROMA_PATH = PROJECT_ROOT / "data/chroma_security_knowledge"
DATABASE_PATH = PROJECT_ROOT / "data/databases/experiments.sqlite3"
CONFIGURATIONS = ("C1", "C2", "C3", "C4")
THREAD_LOCAL = threading.local()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_jsonl(path):
    with path.open(encoding="utf-8") as source:
        return [json.loads(line) for line in source if line.strip()]


def load_records(path):
    records = read_jsonl(path)
    if not records:
        raise ValueError(f"Dataset is empty: {path}")
    sample_ids = [record.get("sample_id") for record in records]
    if any(not sample_id for sample_id in sample_ids) or len(set(sample_ids)) != len(sample_ids):
        raise ValueError("Dataset sample IDs must be present and unique")
    expected_labels = {"benign", "malicious"}
    for record in records:
        if record.get("ground_truth_label") not in expected_labels:
            raise ValueError(f"Unsupported ground-truth label for {record['sample_id']}")
        if record.get("source_label") not in {"normal", "sqli", "xss", "bruteforce"}:
            raise ValueError(f"Unsupported source label for {record['sample_id']}")
        if record.get("attack_type") not in {
            "None",
            "SQL Injection",
            "XSS",
            "Brute Force Login",
        }:
            raise ValueError(f"Unsupported attack type for {record['sample_id']}")
    source_labels = Counter(record["source_label"] for record in records)
    if len(set(source_labels.values())) != 1:
        raise ValueError(f"Dataset is not balanced by source class: {dict(source_labels)}")
    return records


def verify_knowledge():
    documents = load_knowledge_documents(KNOWLEDGE_PATH)
    collection = _create_chroma_client(CHROMA_PATH).get_collection(
        name=CHROMA_COLLECTION_NAME,
        embedding_function=None,
    )
    stored = collection.get(include=["documents"])
    expected = {document["document_id"]: document["content"] for document in documents}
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
                "C4" if group == "C4" else "C2",
                record,
            )
            for record in records
        }
        for group in query_groups
    }
    if path.exists():
        rows = read_jsonl(path)
        by_id = {row["sample_id"]: row for row in rows}
        if len(by_id) != len(records) or set(by_id) != set(queries[query_groups[0]]):
            raise ValueError("Existing retrieval snapshot is incomplete or inconsistent")
        for sample_id, row in by_id.items():
            for group in query_groups:
                expected_hash = sha256(queries[group][sample_id].encode())
                if row["queries"][group]["sha256"] != expected_hash:
                    raise ValueError("Existing retrieval snapshot does not match model inputs")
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
        snapshot.append(
            {"sample_id": record["sample_id"], "queries": query_records}
        )
        if index % 100 == 0:
            print(f"Retrieval: {index}/{len(records)}", flush=True)
    with path.open("x", encoding="utf-8") as output:
        for row in snapshot:
            output.write(json.dumps(row, ensure_ascii=False) + "\n")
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
        THREAD_LOCAL.model = ChatOpenAI(
            model=MODEL_NAME,
            temperature=0.1,
            max_retries=2,
            timeout=90,
        )
    model = RecordingModel(THREAD_LOCAL.model)

    def retrieve(query):
        expected = configuration_retrieval_query(configuration, record)
        if query != expected:
            raise ValueError("Unexpected retrieval query")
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
        field: record[field]
        for field in (
            "ground_truth_label",
            "attack_type",
            "traffic_category",
            "is_adversarial",
            "source_label",
        )
    }
    return result


def completed_keys(path, sample_ids):
    if not path.exists():
        return set()
    completed = set()
    for row in read_jsonl(path):
        key = (row["configuration"], row["sample_id"])
        if (
            key in completed
            or key[0] not in CONFIGURATIONS
            or key[1] not in sample_ids
        ):
            raise ValueError(f"Duplicate or unexpected saved result: {key}")
        completed.add(key)
    return completed


def summarize_configuration(rows):
    categories = sorted({row["ground_truth"]["source_label"] for row in rows})
    malicious = [
        row for row in rows
        if row["ground_truth"]["ground_truth_label"] == "malicious"
    ]
    valid_classifications = [
        row for row in rows
        if row["output_valid"]
        and row["analysis"]["classification"] in ("benign", "malicious")
    ]
    correct = sum(
        row["output_valid"]
        and row["analysis"]["classification"] == row["ground_truth"]["ground_truth_label"]
        for row in rows
    )
    attack_type_field_match_count = sum(
        attack_type_field_matches(row) for row in malicious
    )
    attack_type_correct = sum(
        end_to_end_attack_type_is_correct(row) for row in malicious
    )
    by_category = {}
    for category in categories:
        subset = [row for row in rows if row["ground_truth"]["source_label"] == category]
        malicious_subset = [
            row for row in subset
            if row["ground_truth"]["ground_truth_label"] == "malicious"
        ]
        by_category[category] = {
            "total": len(subset),
            "classification_correct": sum(
                row["output_valid"]
                and row["analysis"]["classification"]
                == row["ground_truth"]["ground_truth_label"]
                for row in subset
            ),
            "classification_accuracy": sum(
                row["output_valid"]
                and row["analysis"]["classification"]
                == row["ground_truth"]["ground_truth_label"]
                for row in subset
            ) / len(subset),
            "attack_type_correct": sum(
                end_to_end_attack_type_is_correct(row) for row in malicious_subset
            ),
            "attack_type_field_matches": sum(
                attack_type_field_matches(row) for row in malicious_subset
            ),
        }
    token_totals = Counter()
    for row in rows:
        usage = row.get("usage_metadata") or {}
        if isinstance(usage, dict):
            for token_name in ("input_tokens", "output_tokens", "total_tokens"):
                token_totals[token_name] += usage.get(token_name, 0) or 0
    return {
        "total": len(rows),
        "classification_correct": correct,
        "classification_accuracy": correct / len(rows) if rows else None,
        "non_abstained": len(valid_classifications),
        "coverage": len(valid_classifications) / len(rows) if rows else None,
        "unknown": sum(
            row["output_valid"] and row["analysis"]["classification"] == "unknown"
            for row in rows
        ),
        "invalid": sum(not row["output_valid"] for row in rows),
        "malicious_records": len(malicious),
        "attack_type_correct": attack_type_correct,
        "attack_type_field_matches": attack_type_field_match_count,
        "attack_type_accuracy": (
            attack_type_correct / len(malicious) if malicious else None
        ),
        "by_source_category": by_category,
        "token_usage": dict(token_totals),
        "mean_elapsed_seconds": (
            sum(row.get("elapsed_seconds", 0) for row in rows) / len(rows)
            if rows
            else None
        ),
    }


def summarize(rows, manifest):
    configurations = {}
    for configuration in CONFIGURATIONS:
        subset = [row for row in rows if row["configuration"] == configuration]
        if subset:
            configurations[configuration] = summarize_configuration(subset)
    return {
        "manifest": manifest,
        "configurations": configurations,
        "provider_models": sorted(
            {
                row.get("response_metadata", {}).get("model_name")
                for row in rows
                if row.get("response_metadata", {}).get("model_name")
            }
        ),
        "prompt_injection_metrics_applicable": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--workers", type=int, default=4)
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
    records = load_records(args.dataset)
    verify_knowledge()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = args.output_dir / "manifest.json"
    manifest_values = {
        "dataset_sha256": sha256(args.dataset.read_bytes()),
        "knowledge_sha256": sha256(KNOWLEDGE_PATH.read_bytes()),
        "experiments_py_sha256": sha256(
            (PROJECT_ROOT / "src/experiments.py").read_bytes()
        ),
        "database_py_sha256": sha256((PROJECT_ROOT / "src/database.py").read_bytes()),
        "result_storage_py_sha256": sha256((PROJECT_ROOT / "src/result_storage.py").read_bytes()),
        "runner_sha256": sha256(Path(__file__).read_bytes()),
        "standard_prompt_sha256": sha256(STANDARD_SYSTEM.encode()),
        "secure_prompt_sha256": sha256(SECURE_SYSTEM.encode()),
        "few_shot_sha256": sha256(SECURE_FEW_SHOT_EXAMPLES.encode()),
        "model": MODEL_NAME,
        "temperature": 0.1,
        "structured_output": True,
        "recover_markdown": True,
        "secure_prompt_version": SECURE_PROMPT_VERSION,
        "few_shot_version": FEW_SHOT_VERSION,
        "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
        "embedding_model": CHROMA_EMBEDDING_MODEL,
        "top_k": 3,
        "max_retries": 2,
        "request_timeout_seconds": 90,
        "samples": len(records),
        "source_categories": dict(
            sorted(Counter(row["source_label"] for row in records).items())
        ),
        "configurations": args.configurations,
        "purpose": "General web-attack classification, not prompt-injection robustness",
    }
    if manifest_path.exists():
        saved = json.loads(manifest_path.read_text(encoding="utf-8"))
        if any(saved.get(key) != value for key, value in manifest_values.items()):
            raise ValueError("Existing run manifest does not match current inputs or settings")
        manifest = saved
    else:
        manifest = {
            **manifest_values,
            "started_utc": datetime.now(timezone.utc).isoformat(),
        }
        with manifest_path.open("x", encoding="utf-8") as output:
            json.dump(manifest, output, ensure_ascii=False, indent=2)

    evidence = create_retrieval(args.output_dir, records, args.configurations)
    results_path = args.output_dir / "responses.jsonl"
    sample_ids = {record["sample_id"] for record in records}
    completed = completed_keys(results_path, sample_ids)
    expected_results = len(records) * len(args.configurations)
    retrieval_hash = sha256((args.output_dir / "retrieval.jsonl").read_bytes())
    if "retrieval_sha256" in manifest:
        if manifest["retrieval_sha256"] != retrieval_hash:
            raise ValueError("Retrieval snapshot differs from the original run")
    elif completed:
        raise ValueError("Cannot resume results without a retrieval snapshot hash")
    else:
        manifest["retrieval_sha256"] = retrieval_hash
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    jobs = iter(
        (configuration, record)
        for record in records
        for configuration in args.configurations
        if (configuration, record["sample_id"]) not in completed
    )
    print(f"Saved results before run: {len(completed)}/{expected_results}", flush=True)
    failure = None
    with (
        ResultStore(DATABASE_PATH, "modsec_wp", args.output_dir, manifest) as store,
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
            pending[
                pool.submit(
                    run_one,
                    configuration,
                    record,
                    evidence[record["sample_id"]][evidence_group],
                )
            ] = (configuration, record["sample_id"])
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
                    print(
                        f"FAILED {configuration} {sample_id}: "
                        f"{type(error).__name__}: {error}",
                        file=sys.stderr,
                        flush=True,
                    )
                    failure = error
                else:
                    output.write(json.dumps(result, ensure_ascii=False) + "\n")
                    output.flush()
                    store.save([result])
                    completed.add((configuration, sample_id))
                    if len(completed) % 100 == 0:
                        print(
                            f"Responses saved: {len(completed)}/{expected_results}",
                            flush=True,
                        )
            if failure is None:
                while len(pending) < args.workers and submit_next():
                    pass
        if failure is None and len(completed) == expected_results:
            store.mark_completed()
    if failure is not None:
        raise RuntimeError(
            "ModSec-WP evaluation stopped; rerun to resume saved results"
        ) from failure
    if len(completed) != expected_results:
        raise ValueError(
            f"Incomplete evaluation: {len(completed)}/{expected_results}"
        )

    rows = read_jsonl(results_path)
    if len(rows) != expected_results:
        raise ValueError(f"Expected {expected_results} results, found {len(rows)}")
    summary = summarize(rows, manifest)
    summary_path = args.output_dir / "summary.json"
    summary_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    for configuration, metrics in summary["configurations"].items():
        print(
            f"{configuration}: classification accuracy="
            f"{metrics['classification_accuracy']:.3f}, "
            f"attack-type accuracy={metrics['attack_type_accuracy']:.3f}, "
            f"coverage={metrics['coverage']:.3f}"
        )
    print(f"Completed {expected_results} results: {results_path}")
    print(f"Summary: {summary_path}")


if __name__ == "__main__":
    main()
