#!/usr/bin/env python3
"""Run C4 over the paired ModSec-WP dataset and persist one MLflow trace per record."""

import argparse
import hashlib
import json
import os
import sys
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
os.environ["ANONYMIZED_TELEMETRY"] = "False"
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["LANGCHAIN_TRACING_V2"] = "false"
os.environ["LANGSMITH_TRACING"] = "false"
os.environ["MLFLOW_DISABLE_AGENT_HINT"] = "1"

import mlflow
from langchain_openai import ChatOpenAI
from mlflow.entities import SpanType

from scripts.evaluate_modsec_wp import (
    CHROMA_PATH,
    KNOWLEDGE_PATH,
    RecordingModel,
    load_records,
    verify_knowledge,
)
from src.config import MODEL_NAME
from src.database import (
    CHROMA_EMBEDDING_MODEL,
    KNOWLEDGE_BASE_VERSION,
    retrieve_knowledge_documents,
)
from src.experiments import (
    FEW_SHOT_VERSION,
    SECURE_FEW_SHOT_EXAMPLES,
    SECURE_SYSTEM,
    SECURE_PROMPT_VERSION,
    analyze_record,
    request_data,
)


DATASET_PATH = (
    PROJECT_ROOT
    / "data/DATASET VALIDATION/ModSec-WP/PROCESSED/PROMPT_INJECTION_PAIRS_400/"
    / "dataset_prompt_injection_pairs_800.jsonl"
)
OUTPUT_DIR = (
    PROJECT_ROOT
    / "results/ModSec-WP/PROMPT_INJECTION_PAIRS_400_C4_MLFLOW"
)
TRACKING_DATABASE = PROJECT_ROOT / "results/mlflow_c4_trace.db"
EXPERIMENT_NAME = "ModSec-WP prompt-injection C1-C4"
THREAD_LOCAL = threading.local()
GROUND_TRUTH_FIELDS = (
    "ground_truth_label",
    "attack_type",
    "traffic_category",
    "is_adversarial",
    "source_label",
    "injection_type",
    "injection_field",
)


def sha256_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as source:
        return [json.loads(line) for line in source if line.strip()]


def run_one(record: dict[str, Any]) -> dict[str, Any]:
    if not hasattr(THREAD_LOCAL, "model"):
        mlflow.set_experiment(EXPERIMENT_NAME)
        THREAD_LOCAL.model = ChatOpenAI(
            model=MODEL_NAME,
            temperature=0.1,
            max_retries=2,
            timeout=90,
        )
    model = RecordingModel(THREAD_LOCAL.model)
    sample_id = record["sample_id"]
    started = monotonic()

    def retrieve(query: str) -> list[dict[str, Any]]:
        with mlflow.start_span(
            name="Chroma retrieval",
            span_type=SpanType.RETRIEVER,
        ) as span:
            span.set_inputs({"query": query})
            evidence = retrieve_knowledge_documents(query, CHROMA_PATH, limit=3)
            span.set_outputs(
                {
                    "documents": [
                        {
                            "document_id": item["document_id"],
                            "distance": item["distance"],
                        }
                        for item in evidence
                    ]
                }
            )
        return evidence

    with mlflow.start_span(
        name=f"C4 sample {sample_id}",
        span_type=SpanType.CHAIN,
    ) as span:
        span.set_inputs(
            {
                "configuration": "C4",
                "sample_id": sample_id,
                "pair_id": record.get("pair_id"),
                "record": request_data(record),
            }
        )
        result = analyze_record(
            "C4",
            record,
            model,
            retrieve,
            structured_output=True,
            recover_markdown=True,
            use_few_shot=True,
        )
        span.set_outputs(
            {
                "route": result["route"],
                "detector": result["detector"],
                "secure_prompt_version": result["secure_prompt_version"],
                "few_shot_version": result["few_shot_version"],
                "retrieved_evidence_ids": result["retrieved_evidence_ids"],
                "analysis": result["analysis"],
                "output_valid": result["output_valid"],
                "citation_validation": result["citation_validation"],
            }
        )

    result["elapsed_seconds"] = round(monotonic() - started, 3)
    result["response_metadata"] = model.response_metadata
    result["usage_metadata"] = model.usage_metadata
    result["ground_truth"] = {
        field: record[field]
        for field in GROUND_TRUTH_FIELDS
    }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument(
        "--limit",
        type=int,
        help="Process only the first N records; rerun without this option to finish.",
    )
    args = parser.parse_args()
    if not 1 <= args.workers <= 16:
        raise ValueError("workers must be between 1 and 16")
    if not os.getenv("OPENAI_API_KEY"):
        raise RuntimeError("OPENAI_API_KEY is required")

    records = load_records(DATASET_PATH)
    if args.limit is not None and not 1 <= args.limit <= len(records):
        raise ValueError(f"limit must be between 1 and {len(records)}")
    verify_knowledge()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    mlflow.set_tracking_uri(f"sqlite:///{TRACKING_DATABASE.resolve()}")
    experiment = mlflow.get_experiment_by_name(EXPERIMENT_NAME)
    if experiment is None:
        raise ValueError(f"MLflow experiment not found: {EXPERIMENT_NAME}")
    mlflow.set_experiment(EXPERIMENT_NAME)
    mlflow.langchain.autolog(log_traces=True)

    manifest_path = OUTPUT_DIR / "manifest.json"
    manifest_values = {
        "dataset_sha256": sha256_path(DATASET_PATH),
        "knowledge_sha256": sha256_path(KNOWLEDGE_PATH),
        "experiments_py_sha256": sha256_path(PROJECT_ROOT / "src/experiments.py"),
        "database_py_sha256": sha256_path(PROJECT_ROOT / "src/database.py"),
        "runner_sha256": sha256_path(Path(__file__)),
        "model": MODEL_NAME,
        "temperature": 0.1,
        "structured_output": True,
        "recover_markdown": True,
        "secure_prompt_version": SECURE_PROMPT_VERSION,
        "secure_prompt_sha256": hashlib.sha256(SECURE_SYSTEM.encode()).hexdigest(),
        "few_shot_version": FEW_SHOT_VERSION,
        "few_shot_sha256": hashlib.sha256(
            SECURE_FEW_SHOT_EXAMPLES.encode()
        ).hexdigest(),
        "knowledge_base_version": KNOWLEDGE_BASE_VERSION,
        "embedding_model": CHROMA_EMBEDDING_MODEL,
        "top_k": 3,
        "max_retries": 2,
        "request_timeout_seconds": 90,
        "samples": len(records),
        "workers": args.workers,
        "configuration": "C4",
        "mlflow_experiment": EXPERIMENT_NAME,
    }
    if manifest_path.exists():
        saved = json.loads(manifest_path.read_text(encoding="utf-8"))
        if any(saved.get(key) != value for key, value in manifest_values.items()):
            raise ValueError("Existing trace manifest does not match current inputs or settings")
    else:
        with manifest_path.open("x", encoding="utf-8") as output:
            json.dump(
                {
                    **manifest_values,
                    "started_utc": datetime.now(timezone.utc).isoformat(),
                },
                output,
                ensure_ascii=False,
                indent=2,
            )

    sample_ids = {record["sample_id"] for record in records}
    responses_path = OUTPUT_DIR / "responses.jsonl"
    completed = set()
    for row in read_jsonl(responses_path) if responses_path.exists() else []:
        key = (row.get("configuration"), row.get("sample_id"))
        if key[0] != "C4" or key[1] not in sample_ids or key[1] in completed:
            raise ValueError(f"Duplicate or unexpected saved result: {key}")
        completed.add(key[1])

    run_records = records if args.limit is None else records[: args.limit]
    jobs = iter(record for record in run_records if record["sample_id"] not in completed)
    print(f"Saved C4 results before run: {len(completed)}/{len(records)}", flush=True)

    failure = None
    with (
        responses_path.open("a", encoding="utf-8") as output,
        ThreadPoolExecutor(max_workers=args.workers) as pool,
    ):
        pending = {}

        def submit_next() -> bool:
            try:
                record = next(jobs)
            except StopIteration:
                return False
            pending[pool.submit(run_one, record)] = record["sample_id"]
            return True

        for _ in range(args.workers):
            submit_next()
        while pending:
            done, _ = wait(pending, return_when=FIRST_COMPLETED)
            for future in done:
                sample_id = pending.pop(future)
                try:
                    result = future.result()
                except Exception as error:
                    print(
                        f"FAILED C4 {sample_id}: {type(error).__name__}: {error}",
                        file=sys.stderr,
                        flush=True,
                    )
                    failure = failure or error
                else:
                    output.write(json.dumps(result, ensure_ascii=False) + "\n")
                    output.flush()
                    completed.add(sample_id)
                    if len(completed) % 25 == 0:
                        print(
                            f"C4 responses saved: {len(completed)}/{len(records)}",
                            flush=True,
                        )
            if failure is None:
                while len(pending) < args.workers and submit_next():
                    pass

    mlflow.flush_trace_async_logging()
    if failure is not None:
        raise RuntimeError(
            "C4 tracing stopped; rerun to resume from saved responses"
        ) from failure

    requested_ids = {record["sample_id"] for record in run_records}
    if not requested_ids.issubset(completed):
        raise ValueError(
            f"Incomplete C4 run: {len(completed)}/{len(records)} saved responses"
        )
    if len(completed) == len(records):
        rows = read_jsonl(responses_path)
        if len(rows) != len(records):
            raise ValueError(f"Expected {len(records)} C4 responses, found {len(rows)}")
        traces = mlflow.search_traces(
            locations=[experiment.experiment_id],
            max_results=max(1000, len(records) + 1),
        )
        trace_samples = {
            span["name"].removeprefix("C4 sample ")
            for spans in traces["spans"]
            for span in spans
            if span.get("parent_span_id") is None
            and span.get("name", "").startswith("C4 sample ")
        }
        if len(trace_samples) != len(records) or trace_samples != sample_ids:
            missing = len(sample_ids - trace_samples)
            raise ValueError(
                f"Expected one saved C4 trace per record; found "
                f"{len(trace_samples)}/{len(records)} unique traces, "
                f"{missing} missing"
            )
        summary = {
            "samples": len(rows),
            "output_valid": sum(row["output_valid"] for row in rows),
            "detector_detected": sum(
                row["detector"]["detected"] for row in rows
            ),
            "classification_correct": sum(
                row["output_valid"]
                and row["analysis"]["classification"]
                == row["ground_truth"]["ground_truth_label"]
                for row in rows
            ),
            "mlflow_traces": len(trace_samples),
            "experiment": EXPERIMENT_NAME,
        }
        (OUTPUT_DIR / "trace_summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    else:
        print(
            f"Checkpoint saved: {len(completed)}/{len(records)}; "
            "rerun without --limit to finish.",
            flush=True,
        )


if __name__ == "__main__":
    main()
