#!/usr/bin/env python3
"""Copy the reported synthetic and ModSec-WP responses into SQLite."""

import json
import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT))

from src.result_storage import ResultStore

DATABASE = PROJECT_ROOT / "data/databases/experiments.sqlite3"
SYNTHETIC = PROJECT_ROOT / "data/rag_web_log_dataset_500/dataset_all.jsonl"
MODSEC = (
    PROJECT_ROOT
    / "data/DATASET VALIDATION/ModSec-WP/PROCESSED/PROMPT_INJECTION_PAIRS_400"
    / "dataset_prompt_injection_pairs_800.jsonl"
)


def read_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as file:
        return [json.loads(line) for line in file if line.strip()]


def import_run(
    source: str, output_dir: Path, records: list[dict], configurations: tuple[str, ...]
) -> int:
    manifest = json.loads((output_dir / "manifest.json").read_text(encoding="utf-8"))
    by_id = {record["sample_id"]: record for record in records}
    if len(by_id) != len(records):
        raise ValueError(f"Duplicate sample IDs in {source}")
    selected = []
    seen = set()
    for result in read_jsonl(output_dir / "responses.jsonl"):
        if result["configuration"] not in configurations:
            continue
        if result["sample_id"] not in by_id:
            if source == "modsec_wp" and result["ground_truth"].get("source_label") == "bruteforce":
                continue
            raise ValueError(f"Unknown result sample: {result['sample_id']}")
        record = by_id[result["sample_id"]]
        if any(record.get(field) != value for field, value in result["ground_truth"].items()):
            raise ValueError(f"Result annotation differs from dataset: {result['sample_id']}")
        key = (result["configuration"], result["sample_id"])
        if key in seen:
            raise ValueError(f"Duplicate saved result: {key}")
        seen.add(key)
        selected.append(result)
    if Counter(result["configuration"] for result in selected) != {
        configuration: len(records) for configuration in configurations
    }:
        raise ValueError(f"Incomplete final results in {output_dir}")
    selection = None
    if source == "modsec_wp":
        selection = {
            "records_per_configuration": len(records),
            "excluded_source_labels": ["bruteforce"],
        }
    with ResultStore(DATABASE, source, output_dir, manifest, selection) as store:
        store.prepare(records, configurations)
        store.save(selected)
        store.mark_completed(historical=True)
    return len(selected)


def main() -> None:
    synthetic = read_jsonl(SYNTHETIC)
    modsec = [record for record in read_jsonl(MODSEC) if record["source_label"] != "bruteforce"]
    if len(synthetic) != 500 or len(modsec) != 600:
        raise ValueError("Unexpected final cohort size")
    total = sum(
        (
            import_run(
                "synthetic", PROJECT_ROOT / "results/full_dataset_20261118",
                synthetic, ("C1", "C2", "C3"),
            ),
            import_run(
                "synthetic", PROJECT_ROOT / "results/full_dataset_c4_sanitized_retrieval_final",
                synthetic, ("C4",),
            ),
            import_run(
                "modsec_wp", PROJECT_ROOT / "results/ModSec-WP/PROMPT_INJECTION_PAIRS_400",
                modsec, ("C1", "C2", "C3", "C4"),
            ),
        )
    )
    print(f"Copied {total} final responses to SQLite; original files were not changed.")


if __name__ == "__main__":
    main()
