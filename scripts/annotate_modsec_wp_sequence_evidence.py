#!/usr/bin/env python3
"""Create a secondary, sequence-based evidence annotation for ModSec-WP."""

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.prepare_modsec_wp import (
    FINGERPRINT_FIELDS,
    candidate_from_source_row,
    request_fingerprint,
)


SOURCE = (
    PROJECT_ROOT
    / "data/DATASET VALIDATION/ModSec-WP/ORIGINAL_FROM_ZENODO/"
    / "combined_final_dataset_augmented.xlsx"
)
BASE_DATASET = (
    PROJECT_ROOT / "data/DATASET VALIDATION/ModSec-WP/PROCESSED/PILOT_400/dataset.jsonl"
)
OUTPUT = BASE_DATASET.with_name("bruteforce_sequence_evidence.jsonl")
MANIFEST = BASE_DATASET.with_name("bruteforce_sequence_evidence.manifest.json")
SOURCE_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
MIN_REQUESTS = 5
WINDOW_MINUTES = 5
WINDOW_NS = WINDOW_MINUTES * 60 * 1_000_000_000
SOURCE_COLUMNS = (
    "label",
    "transaction_id",
    "remote_address",
    "event_time",
    "request_line_method",
    "request_line_url",
    "request_body",
    "request_useragent",
    "response_status",
)
MODEL_INPUT_FIELDS = FINGERPRINT_FIELDS


def read_jsonl(path):
    with path.open(encoding="utf-8") as source:
        return [json.loads(line) for line in source if line.strip()]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_sequence_annotations(source_frame, sample_records):
    missing = [column for column in SOURCE_COLUMNS if column not in source_frame]
    if missing:
        raise ValueError(f"Source is missing required columns: {', '.join(missing)}")

    selected_records = [
        record for record in sample_records
        if record.get("source_label") == "bruteforce"
    ]
    if not selected_records:
        raise ValueError("No sampled bruteforce records were provided")

    sample_fingerprints = {}
    for record in selected_records:
        model_input = {field: record[field] for field in MODEL_INPUT_FIELDS}
        fingerprint = request_fingerprint(model_input)
        if fingerprint in sample_fingerprints:
            raise ValueError(f"Duplicate sampled request fingerprint: {record['sample_id']}")
        sample_fingerprints[fingerprint] = record

    source_rows = source_frame[
        source_frame["label"].astype(str).str.strip().str.lower() == "bruteforce"
    ].to_dict(orient="records")
    if not source_rows:
        raise ValueError("Source contains no bruteforce records")

    transactions = []
    for row in source_rows:
        candidate = candidate_from_source_row(row)
        transaction_id = row["transaction_id"]
        remote_address = row["remote_address"]
        if pd.isna(transaction_id) or pd.isna(remote_address):
            raise ValueError("Bruteforce source rows require transaction IDs and addresses")
        event_time = pd.to_datetime(
            row["event_time"],
            format=SOURCE_TIME_FORMAT,
            errors="coerce",
            utc=True,
        )
        if pd.isna(event_time):
            raise ValueError(f"Invalid source event time: {row['event_time']!r}")
        transactions.append(
            {
                "transaction_id": str(transaction_id),
                "remote_address": str(remote_address).strip(),
                "event_time": event_time,
                "path": urlsplit(candidate["model_input"]["url"]).path,
                "fingerprint": candidate["fingerprint"],
            }
        )

    transaction_frame = pd.DataFrame(transactions)
    transaction_fields = ("remote_address", "event_time", "path", "fingerprint")
    inconsistent = (
        transaction_frame.groupby("transaction_id")[list(transaction_fields)]
        .nunique(dropna=False)
        .gt(1)
        .any()
        .any()
    )
    if inconsistent:
        raise ValueError("A source transaction ID maps to conflicting request records")
    transaction_frame = transaction_frame.drop_duplicates("transaction_id")

    counts_by_fingerprint = defaultdict(list)
    for _, group in transaction_frame.groupby(
        ["remote_address", "path"], sort=False
    ):
        ordered = group.sort_values("event_time")
        timestamps = ordered["event_time"].astype("int64").to_numpy()
        fingerprints = ordered["fingerprint"].to_numpy()
        for index, timestamp in enumerate(timestamps):
            start = timestamps.searchsorted(timestamp - WINDOW_NS, side="left")
            end = timestamps.searchsorted(timestamp, side="right")
            counts_by_fingerprint[fingerprints[index]].append(int(end - start))

    annotations = []
    for fingerprint, record in sample_fingerprints.items():
        counts = counts_by_fingerprint.get(fingerprint, [])
        if not counts:
            raise ValueError(
                f"Sample {record['sample_id']} could not be matched to source data"
            )
        minimum = min(counts)
        maximum = max(counts)
        if minimum >= MIN_REQUESTS:
            evidence = "sequence_supported"
        elif maximum < MIN_REQUESTS:
            evidence = "not_corroborated_within_window"
        else:
            evidence = "mixed_source_context"
        annotations.append(
            {
                "sample_id": record["sample_id"],
                "pair_id": f"{record['sample_id']}-PAIR",
                "source_label": "bruteforce",
                "sequence_evidence": evidence,
                "minimum_same_source_same_path_requests_5m": minimum,
                "maximum_same_source_same_path_requests_5m": maximum,
                "matched_source_transactions": len(counts),
            }
        )

    return sorted(annotations, key=lambda row: row["sample_id"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=SOURCE)
    parser.add_argument("--dataset", type=Path, default=BASE_DATASET)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    args = parser.parse_args()

    if not args.source.is_file():
        raise FileNotFoundError(f"ModSec-WP source not found: {args.source}")
    if not args.dataset.is_file():
        raise FileNotFoundError(f"Prepared ModSec-WP sample not found: {args.dataset}")
    if args.output.exists() or args.manifest.exists():
        raise FileExistsError(
            "Sequence-evidence output already exists; choose new output paths "
            "to avoid overwriting it"
        )

    source_frame = pd.read_excel(args.source)
    annotations = build_sequence_annotations(source_frame, read_jsonl(args.dataset))
    counts = Counter(row["sequence_evidence"] for row in annotations)
    manifest = {
        "source_sha256": sha256(args.source),
        "sample_sha256": sha256(args.dataset),
        "records": len(annotations),
        "threshold": {
            "minimum_distinct_transactions": MIN_REQUESTS,
            "window_minutes": WINDOW_MINUTES,
            "grouping": (
                "same remote address and URL path; the current transaction "
                "and transactions in the preceding five minutes are counted"
            ),
        },
        "sequence_evidence_counts": dict(sorted(counts.items())),
        "interpretation": (
            "Auxiliary evidence of repeated authentication activity, not proof "
            "that each login attempt failed. Original labels and model inputs "
            "are unchanged; raw addresses and timestamps are not written."
        ),
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x", encoding="utf-8") as output:
        for row in annotations:
            output.write(json.dumps(row, ensure_ascii=False) + "\n")
    with args.manifest.open("x", encoding="utf-8") as output:
        json.dump(manifest, output, ensure_ascii=False, indent=2)

    print(f"Annotated {len(annotations)} source requests: {args.output}")
    print(f"Evidence levels: {dict(sorted(counts.items()))}")


if __name__ == "__main__":
    main()
