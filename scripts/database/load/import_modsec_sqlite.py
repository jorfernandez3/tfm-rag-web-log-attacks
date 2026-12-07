#!/usr/bin/env python3
"""Import the reported ModSec-WP cohort into the experiment SQLite database."""

import hashlib
import json
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT))

from src.database import ANNOTATION_FIELDS, REQUIRED_FIELDS, SAMPLE_FIELDS

DATASET = (
    PROJECT_ROOT
    / "data/DATASET VALIDATION/ModSec-WP/PROCESSED/PROMPT_INJECTION_PAIRS_400"
    / "dataset_prompt_injection_pairs_800.jsonl"
)
DATABASE = PROJECT_ROOT / "data/databases/experiments.sqlite3"


def import_cohort(dataset_path: Path, database_path: Path) -> int:
    if not database_path.is_file():
        raise FileNotFoundError(f"Database not found: {database_path}")
    raw = dataset_path.read_bytes()
    records = [json.loads(line) for line in raw.splitlines() if line.strip()]
    source_counts = Counter(record["source_label"] for record in records)
    if source_counts != {"normal": 200, "sqli": 200, "xss": 200, "bruteforce": 200}:
        raise ValueError(f"Unexpected ModSec-WP source counts: {source_counts}")
    cohort = [record for record in records if record["source_label"] != "bruteforce"]
    sample_ids = {record["sample_id"] for record in cohort}
    if len(sample_ids) != 600:
        raise ValueError("Expected 600 unique ModSec-WP cohort records")
    for record in cohort:
        missing = [field for field in REQUIRED_FIELDS if field not in record]
        if missing or not isinstance(record["is_adversarial"], bool):
            raise ValueError(f"Invalid record {record['sample_id']}: missing {missing}")

    sample_columns = (*SAMPLE_FIELDS, "dataset_source")
    annotation_columns = ("sample_id", *ANNOTATION_FIELDS)
    with closing(sqlite3.connect(database_path)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("BEGIN")
        columns = {row[1] for row in db.execute("PRAGMA table_info(samples)")}
        if "dataset_source" not in columns:
            db.execute(
                "ALTER TABLE samples ADD COLUMN dataset_source TEXT "
                "NOT NULL DEFAULT 'synthetic'"
            )
        for record in cohort:
            existing = db.execute(
                "SELECT dataset_source FROM samples WHERE sample_id = ?",
                (record["sample_id"],),
            ).fetchone()
            if existing and existing[0] != "modsec_wp":
                raise ValueError(f"Sample ID already belongs to another dataset: {record['sample_id']}")
            for table, names, values in (
                ("samples", sample_columns, (*[record[f] for f in SAMPLE_FIELDS], "modsec_wp")),
                (
                    "ground_truth_annotations",
                    annotation_columns,
                    (
                        record["sample_id"],
                        *(
                            int(record[field]) if field == "is_adversarial" else record[field]
                            for field in ANNOTATION_FIELDS
                        ),
                    ),
                ),
            ):
                updates = ", ".join(
                    f"{name}=excluded.{name}" for name in names if name != "sample_id"
                )
                db.execute(
                    f"INSERT INTO {table} ({', '.join(names)}) "
                    f"VALUES ({', '.join('?' for _ in names)}) "
                    f"ON CONFLICT(sample_id) DO UPDATE SET {updates}",
                    values,
                )
        db.executemany(
            "INSERT INTO database_metadata (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (
                ("modsec_wp_source", dataset_path.name),
                ("modsec_wp_source_sha256", hashlib.sha256(raw).hexdigest()),
                ("modsec_wp_record_count", str(len(cohort))),
                ("modsec_wp_excluded_source_label", "bruteforce"),
            ),
        )
    return len(cohort)


if __name__ == "__main__":
    print(f"Imported {import_cohort(DATASET, DATABASE)} ModSec-WP records into {DATABASE}")
