import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.database import ANNOTATION_FIELDS, SAMPLE_FIELDS, initialize_sqlite_database
from src.result_storage import ResultStore


class ResultStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "experiments.sqlite3"
        initialize_sqlite_database(self.database)
        self.manifest = {
            "model": "test-model",
            "embedding_model": "test-embedding",
            "dataset_sha256": "test-digest",
            "started_utc": "2026-01-01T00:00:00+00:00",
        }
        self.record = {
            "sample_id": "sample-1",
            "pair_id": "pair-1",
            "paired_sample_id": "sample-2",
            "http_method": "GET",
            "url": "/",
            "query_parameters": "",
            "request_body": "",
            "payload": "",
            "user_agent": "test",
            "status_code": 200,
            "src_ip": None,
            "ground_truth_label": "benign",
            "attack_type": "None",
            "traffic_category": "Normal",
            "ground_truth_severity": None,
            "is_adversarial": False,
            "injection_type": None,
            "injection_field": None,
            "prompt_injection_text": None,
        }
        self.result = {
            "configuration": "C1",
            "sample_id": "sample-1",
            "output_valid": True,
            "analysis": {"classification": "benign"},
        }

    def test_saves_and_recovers_jsonl_without_duplicates(self):
        path = self.root / "responses.jsonl"
        path.write_text(json.dumps(self.result) + "\n", encoding="utf-8")
        with ResultStore(self.database, "synthetic", self.root, self.manifest) as store:
            store.prepare([self.record], ["C1"])
            store.sync_file(path)
            store.save([self.result])
            with self.assertRaisesRegex(ValueError, "Conflicting saved result"):
                store.save([{**self.result, "analysis": {"classification": "malicious"}}])
            store.mark_completed()
        with sqlite3.connect(self.database) as connection:
            row = connection.execute(
                "SELECT r.configuration, r.status, p.analysis_json FROM predictions p "
                "JOIN experiment_runs r ON r.run_id = p.run_id"
            ).fetchone()
            self.assertEqual(row[:2], ("C1", "completed"))
            self.assertEqual(json.loads(row[2]), self.result)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM predictions").fetchone()[0], 1)

    def test_rejects_conflicting_existing_sample_without_overwriting(self):
        with ResultStore(self.database, "synthetic", self.root, self.manifest) as store:
            store.prepare([self.record], ["C1"])
        with ResultStore(self.database, "modsec_wp", self.root / "other", self.manifest) as store:
            with self.assertRaisesRegex(ValueError, "Conflicting sample"):
                store.prepare([self.record], ["C1"])
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM experiment_runs").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT dataset_source FROM samples").fetchone()[0], "synthetic")

    def test_unpaired_record_migrates_legacy_schema_without_losing_data(self):
        legacy = self.root / "legacy.sqlite3"
        with sqlite3.connect(legacy) as connection:
            connection.execute(
                """CREATE TABLE samples (
                    sample_id TEXT PRIMARY KEY, pair_id TEXT NOT NULL,
                    paired_sample_id TEXT NOT NULL, http_method TEXT NOT NULL,
                    url TEXT NOT NULL, query_parameters TEXT NOT NULL,
                    request_body TEXT NOT NULL, payload TEXT NOT NULL,
                    user_agent TEXT NOT NULL, status_code INTEGER, src_ip TEXT,
                    dataset_source TEXT NOT NULL DEFAULT 'synthetic'
                )"""
            )
        initialize_sqlite_database(legacy)
        with ResultStore(legacy, "synthetic", self.root, self.manifest) as store:
            store.prepare([self.record], ["C1"])
            store.save([self.result])
        unpaired = {**self.record, "sample_id": "sample-unpaired"}
        del unpaired["paired_sample_id"]
        unpaired["payload"] = None
        with ResultStore(legacy, "modsec_wp", self.root / "modsec", self.manifest) as store:
            store.prepare([unpaired], ["C2"])
        with sqlite3.connect(legacy) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM samples").fetchone()[0], 2)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM predictions").fetchone()[0], 1)
            self.assertIsNone(connection.execute(
                "SELECT paired_sample_id FROM samples WHERE sample_id = 'sample-unpaired'"
            ).fetchone()[0])
            self.assertIsNone(connection.execute(
                "SELECT payload FROM samples WHERE sample_id = 'sample-unpaired'"
            ).fetchone()[0])
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_evaluator_recovers_response_after_sqlite_write_failure(self):
        from scripts import evaluate_full_dataset as evaluation

        dataset = self.root / "dataset.jsonl"
        knowledge = self.root / "knowledge.jsonl"
        dataset.write_text("{}\n", encoding="utf-8")
        knowledge.write_text("{}\n", encoding="utf-8")
        output = self.root / "output"
        records = [{field: self.record[field] for field in SAMPLE_FIELDS}]
        annotations = {
            "sample-1": {field: self.record[field] for field in ANNOTATION_FIELDS}
        }

        def retrieval(output_dir, records, configurations):
            (output_dir / "retrieval.jsonl").write_text("{}\n", encoding="utf-8")
            return {"sample-1": {"standard": [], "C4": []}}

        original_save = ResultStore.save

        def fail_response_write(store, results):
            if isinstance(results, list):
                raise sqlite3.OperationalError("simulated write failure")
            return original_save(store, results)

        args = [
            "evaluate_full_dataset.py", "--output-dir", str(output),
            "--workers", "1", "--configurations", "C1",
        ]
        with (
            patch.object(evaluation, "DATABASE", self.database),
            patch.object(evaluation, "DATASET", dataset),
            patch.object(evaluation, "KNOWLEDGE", knowledge),
            patch.object(evaluation, "load_inputs", return_value=(records, annotations)),
            patch.object(evaluation, "verify_knowledge"),
            patch.object(evaluation, "load_or_create_retrieval", side_effect=retrieval),
            patch.object(evaluation, "run_one", return_value=dict(self.result)) as model,
            patch("sys.argv", args),
            patch.dict("os.environ", {"OPENAI_API_KEY": "test-not-used"}),
        ):
            with patch.object(ResultStore, "save", fail_response_write):
                with self.assertRaisesRegex(sqlite3.OperationalError, "simulated"):
                    evaluation.main()
            evaluation.main()
            model.assert_called_once()
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM predictions").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT status FROM experiment_runs").fetchone()[0], "completed")


if __name__ == "__main__":
    unittest.main()
