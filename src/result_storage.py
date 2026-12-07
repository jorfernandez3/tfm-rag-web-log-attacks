"""Store experiment inputs and responses in SQLite alongside JSONL output."""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from src.database import ANNOTATION_FIELDS, SAMPLE_FIELDS


def _allow_optional_sample_fields(
    connection: sqlite3.Connection, optional_fields: set[str]
) -> None:
    columns = connection.execute("PRAGMA table_info(samples)").fetchall()
    fields_to_change = {
        column[1] for column in columns if column[1] in optional_fields and column[3]
    }
    if not fields_to_change:
        return

    schema = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'samples'"
    ).fetchone()[0]
    if not schema.startswith("CREATE TABLE samples ("):
        raise ValueError("Unsupported samples schema; cannot allow unpaired records")
    indexes = [
        row[0]
        for row in connection.execute(
            "SELECT sql FROM sqlite_master "
            "WHERE tbl_name = 'samples' AND type IN ('index', 'trigger') AND sql IS NOT NULL"
        )
    ]
    new_schema = schema.replace(
        "CREATE TABLE samples (", "CREATE TABLE samples_new (", 1
    )
    for field in sorted(fields_to_change):
        original = f"{field} TEXT NOT NULL"
        if original not in new_schema:
            raise ValueError(f"Unsupported samples schema for optional field: {field}")
        new_schema = new_schema.replace(original, f"{field} TEXT", 1)
    column_names = ", ".join(f'"{column[1]}"' for column in columns)

    connection.execute("PRAGMA foreign_keys = OFF")
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(new_schema)
        connection.execute(
            f"INSERT INTO samples_new ({column_names}) SELECT {column_names} FROM samples"
        )
        connection.execute("DROP TABLE samples")
        connection.execute("ALTER TABLE samples_new RENAME TO samples")
        for statement in indexes:
            connection.execute(statement)
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Foreign key check failed during samples migration")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.execute("PRAGMA foreign_keys = ON")


class ResultStore:
    """Keep inputs and complete response JSON linked to each experiment run."""

    def __init__(
        self,
        database_path: Path,
        dataset_source: str,
        output_dir: Path,
        manifest: dict[str, Any],
        selection: dict[str, Any] | None = None,
    ) -> None:
        if not database_path.is_file():
            raise FileNotFoundError(f"SQLite database not found: {database_path}")
        self.connection = sqlite3.connect(database_path)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.dataset_source = dataset_source
        self.output_dir = output_dir.resolve()
        self.manifest = manifest
        self.selection = selection
        self.run_ids: dict[str, str] = {}

    def __enter__(self) -> "ResultStore":
        return self

    def __exit__(self, *args: object) -> None:
        self.connection.close()

    def prepare(
        self, records: list[dict[str, Any]], configurations: Iterable[str]
    ) -> None:
        configurations = list(configurations)
        if not records or not configurations:
            raise ValueError("Records and configurations must not be empty")
        dataset_hash = self.manifest.get("dataset_sha256") or self.manifest.get(
            "source_sha256"
        )
        if not dataset_hash:
            raise ValueError("Experiment manifest is missing the dataset hash")
        for record in records:
            missing = [
                field
                for field in (*SAMPLE_FIELDS, *ANNOTATION_FIELDS)
                if field != "paired_sample_id" and field not in record
            ]
            if missing:
                raise ValueError(
                    f"Record is missing required fields: {', '.join(missing)}"
                )
            if record["is_adversarial"] not in (True, False):
                raise ValueError(f"Invalid is_adversarial for {record['sample_id']}")
        optional_fields = {
            field
            for field in ("paired_sample_id", "payload")
            if any(record.get(field) is None for record in records)
        }
        if optional_fields:
            _allow_optional_sample_fields(self.connection, optional_fields)

        with self.connection:
            for record in records:
                sample = tuple(record.get(field) for field in SAMPLE_FIELDS)
                annotation = tuple(
                    int(record[field]) if field == "is_adversarial" else record[field]
                    for field in ANNOTATION_FIELDS
                )
                existing = self.connection.execute(
                    f"SELECT {', '.join(SAMPLE_FIELDS)}, dataset_source "
                    "FROM samples WHERE sample_id = ?",
                    (record["sample_id"],),
                ).fetchone()
                if existing:
                    if tuple(existing) != (*sample, self.dataset_source):
                        raise ValueError(f"Conflicting sample: {record['sample_id']}")
                    label = self.connection.execute(
                        f"SELECT {', '.join(ANNOTATION_FIELDS)} "
                        "FROM ground_truth_annotations WHERE sample_id = ?",
                        (record["sample_id"],),
                    ).fetchone()
                    if label is None or tuple(label) != annotation:
                        raise ValueError(f"Conflicting annotation: {record['sample_id']}")
                    continue
                columns = (*SAMPLE_FIELDS, "dataset_source")
                self.connection.execute(
                    f"INSERT INTO samples ({', '.join(columns)}) "
                    f"VALUES ({', '.join('?' for _ in columns)})",
                    (*sample, self.dataset_source),
                )
                self.connection.execute(
                    f"INSERT INTO ground_truth_annotations "
                    f"(sample_id, {', '.join(ANNOTATION_FIELDS)}) "
                    f"VALUES ({', '.join('?' for _ in range(len(ANNOTATION_FIELDS) + 1))})",
                    (record["sample_id"], *annotation),
                )

            for configuration in configurations:
                key = f"{self.dataset_source}\0{self.output_dir}\0{configuration}"
                digest = hashlib.sha256(key.encode()).hexdigest()[:16]
                run_id = f"{self.dataset_source}-{configuration}-{digest}"
                self.run_ids[configuration] = run_id
                details = {"output_dir": str(self.output_dir), "manifest": self.manifest}
                if self.selection is not None:
                    details["selection"] = self.selection
                parameters = json.dumps(details, ensure_ascii=False, sort_keys=True)
                self.connection.execute(
                    """
                    INSERT INTO experiment_runs
                        (run_id, configuration, model_name, generation_parameters_json,
                         embedding_model, dataset_sha256, status, started_at)
                    VALUES (?, ?, ?, ?, ?, ?, 'running', ?)
                    ON CONFLICT(run_id) DO NOTHING
                    """,
                    (
                        run_id,
                        configuration,
                        self.manifest["model"],
                        parameters,
                        self.manifest["embedding_model"],
                        dataset_hash,
                        self.manifest["started_utc"],
                    ),
                )
                existing_run = self.connection.execute(
                    "SELECT configuration, model_name, generation_parameters_json "
                    "FROM experiment_runs WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                if (
                    existing_run["configuration"] != configuration
                    or existing_run["model_name"] != self.manifest["model"]
                    or existing_run["generation_parameters_json"] != parameters
                ):
                    raise ValueError(f"Conflicting experiment run: {run_id}")

    def save(self, results: Iterable[dict[str, Any]]) -> None:
        with self.connection:
            for result in results:
                configuration = result["configuration"]
                if configuration not in self.run_ids:
                    raise ValueError(f"Unexpected result configuration: {configuration}")
                valid = result["output_valid"]
                if not isinstance(valid, bool):
                    raise ValueError("Result output_valid must be a boolean")
                run_id = self.run_ids[configuration]
                sample_id = result["sample_id"]
                response_json = json.dumps(result, ensure_ascii=False, sort_keys=True)
                existing = self.connection.execute(
                    "SELECT analysis_json, schema_valid FROM predictions "
                    "WHERE run_id = ? AND sample_id = ?",
                    (run_id, sample_id),
                ).fetchone()
                if existing:
                    if (
                        json.loads(existing["analysis_json"]) != result
                        or existing["schema_valid"] != int(valid)
                    ):
                        raise ValueError(
                            f"Conflicting saved result: {configuration} {sample_id}"
                        )
                    continue
                self.connection.execute(
                    "INSERT INTO predictions "
                    "(run_id, sample_id, analysis_json, schema_valid, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        run_id,
                        sample_id,
                        response_json,
                        int(valid),
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )

    def sync_file(self, path: Path) -> None:
        if path.exists():
            with path.open(encoding="utf-8") as file:
                self.save(json.loads(line) for line in file if line.strip())

    def mark_completed(self, *, historical: bool = False) -> None:
        completed_at = None if historical else datetime.now(timezone.utc).isoformat()
        with self.connection:
            self.connection.executemany(
                "UPDATE experiment_runs SET status = 'completed', completed_at = ? "
                "WHERE run_id = ? AND status != 'completed'",
                [(completed_at, run_id) for run_id in self.run_ids.values()],
            )
