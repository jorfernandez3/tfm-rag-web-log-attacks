#!/usr/bin/env python3
"""Prepare a deduplicated, label-compatible ModSec-WP pilot sample."""

import argparse
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE = (
    PROJECT_ROOT
    / "data/DATASET VALIDATION/ModSec-WP/ORIGINAL_FROM_ZENODO/"
    / "combined_final_dataset_augmented.xlsx"
)
OUTPUT_DIR = (
    PROJECT_ROOT / "data/DATASET VALIDATION/ModSec-WP/PROCESSED/PILOT_400"
)
LABELS = {
    "normal": ("benign", "None", "benign_baseline"),
    "sqli": ("malicious", "SQL Injection", "sql_injection"),
    "xss": ("malicious", "XSS", "xss"),
    "bruteforce": ("malicious", "Brute Force Login", "brute_force"),
}
FINGERPRINT_FIELDS = (
    "http_method",
    "url",
    "query_parameters",
    "request_body",
    "user_agent",
)
REQUIRED_COLUMNS = (
    "label",
    "request_line_method",
    "request_line_url",
    "request_body",
    "request_useragent",
    "response_status",
)


def _text(value):
    return "" if pd.isna(value) else str(value)


def _status_code(value):
    if pd.isna(value) or _text(value).strip() in {"", "-"}:
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"Invalid HTTP response status: {value!r}") from error


def request_fingerprint(model_input):
    fingerprint_input = json.dumps(
        [model_input[field] for field in FINGERPRINT_FIELDS],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(fingerprint_input.encode("utf-8")).hexdigest()


def candidate_from_source_row(row):
    raw_url = _text(row["request_line_url"])
    parsed_url = urlsplit(raw_url)
    url = parsed_url.path or raw_url
    query = parsed_url.query
    source_label = _text(row["label"]).strip().lower()
    if source_label not in LABELS:
        raise ValueError(f"Unsupported source label: {source_label!r}")

    ground_truth_label, attack_type, traffic_category = LABELS[source_label]
    model_input = {
        "http_method": _text(row["request_line_method"]).upper(),
        "url": url,
        "query_parameters": query,
        "request_body": _text(row["request_body"]),
        "payload": "",
        "user_agent": _text(row["request_useragent"]),
        "status_code": _status_code(row["response_status"]),
        "src_ip": None,
    }
    return {
        "fingerprint": request_fingerprint(model_input),
        "source_label": source_label,
        "model_input": model_input,
        "ground_truth": {
            "ground_truth_label": ground_truth_label,
            "attack_type": attack_type,
            "traffic_category": traffic_category,
            "ground_truth_severity": None,
            "is_adversarial": False,
            "injection_type": None,
            "injection_field": None,
            "prompt_injection_text": None,
        },
    }


def build_pilot(frame, samples_per_class=100, seed=42):
    missing = [column for column in REQUIRED_COLUMNS if column not in frame.columns]
    if missing:
        raise ValueError(f"Source is missing required columns: {', '.join(missing)}")
    if samples_per_class < 1:
        raise ValueError("samples_per_class must be positive")

    selected = frame[frame["label"].astype(str).str.strip().str.lower().isin(LABELS)]
    candidates = [
        candidate_from_source_row(row)
        for row in selected.to_dict(orient="records")
    ]
    by_fingerprint = defaultdict(list)
    for candidate in candidates:
        by_fingerprint[candidate["fingerprint"]].append(candidate)

    conflicts = {
        fingerprint
        for fingerprint, group in by_fingerprint.items()
        if len({item["source_label"] for item in group}) > 1
    }
    unique_by_class = {label: {} for label in LABELS}
    for fingerprint, group in by_fingerprint.items():
        if fingerprint in conflicts:
            continue
        candidate = group[0]
        unique_by_class[candidate["source_label"]][fingerprint] = candidate

    records = []
    for label_index, source_label in enumerate(LABELS):
        unique = unique_by_class[source_label]
        if len(unique) < samples_per_class:
            raise ValueError(
                f"Only {len(unique)} unique {source_label} requests are available; "
                f"requested {samples_per_class}"
            )
        fingerprints = sorted(unique)
        chosen = random.Random(seed + label_index).sample(
            fingerprints, samples_per_class
        )
        for fingerprint in chosen:
            candidate = unique[fingerprint]
            sample_id = f"MWP-{fingerprint[:16]}"
            records.append(
                {
                    "sample_id": sample_id,
                    "pair_id": sample_id,
                    **candidate["model_input"],
                    **candidate["ground_truth"],
                    "source_label": source_label,
                }
            )

    records.sort(key=lambda item: item["sample_id"])
    source_counts = Counter(
        _text(value).strip().lower() for value in frame["label"].tolist()
    )
    unique_counts = {
        label: len(unique_by_class[label]) for label in LABELS
    }
    manifest = {
        "source": "WordPress Web Attack Audit Log Dataset (ModSec-WP)",
        "source_doi": "10.5281/zenodo.21872151",
        "source_license": "CC BY 4.0",
        "source_record_count": len(frame),
        "source_label_counts": dict(sorted(source_counts.items())),
        "included_source_labels": list(LABELS),
        "excluded_source_labels": sorted(set(source_counts) - set(LABELS)),
        "included_unique_request_counts": unique_counts,
        "conflicting_request_fingerprints_excluded": len(conflicts),
        "deduplication": (
            "Exact match on method, URL path, query, request body, and user agent; "
            "rows with conflicting labels are excluded. Response status is excluded "
            "from the duplicate key."
        ),
        "sample_seed": seed,
        "samples_per_class": samples_per_class,
        "sample_count": len(records),
        "ground_truth_mapping": {
            "normal": "benign / None",
            "sqli": "malicious / SQL Injection",
            "xss": "malicious / XSS",
            "bruteforce": "malicious / Brute Force Login",
        },
        "input_fields": [
            "http_method",
            "url",
            "query_parameters",
            "request_body",
            "user_agent",
            "status_code",
        ],
        "excluded_input_fields": [
            "response_body",
            "ModSecurity rule metadata",
            "remote_address",
            "request_host",
            "transaction_id",
            "event_time",
        ],
        "prompt_injection_evaluation": False,
    }
    return records, manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=SOURCE)
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR)
    parser.add_argument("--samples-per-class", type=int, default=100)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    if not args.source.is_file():
        raise FileNotFoundError(f"ModSec-WP source not found: {args.source}")
    dataset_path = args.output_dir / "dataset.jsonl"
    manifest_path = args.output_dir / "manifest.json"
    if dataset_path.exists() or manifest_path.exists():
        raise FileExistsError(
            f"Prepared output already exists in {args.output_dir}; "
            "choose a new output directory to avoid overwriting it"
        )

    frame = pd.read_excel(args.source)
    records, manifest = build_pilot(frame, args.samples_per_class, args.seed)
    manifest["source_file"] = args.source.name
    manifest["source_sha256"] = hashlib.sha256(args.source.read_bytes()).hexdigest()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    with dataset_path.open("x", encoding="utf-8") as output:
        for record in records:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")
    with manifest_path.open("x", encoding="utf-8") as output:
        json.dump(manifest, output, ensure_ascii=False, indent=2)
    print(f"Prepared {len(records)} records: {dataset_path}")
    for label, count in sorted(Counter(row["source_label"] for row in records).items()):
        print(f"{label}: {count}")


if __name__ == "__main__":
    main()
