import json
import tempfile
import unittest
from pathlib import Path

from notebooks.run_experiments import ExperimentRunner


class ExperimentRunnerTests(unittest.TestCase):
    def test_summary_uses_current_results_and_ignores_stale_failed_run(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            runner = ExperimentRunner(str(path), str(path))
            (path / "c1_results.json").write_text(
                json.dumps([{"output_valid": True}, {"output_valid": False}]),
                encoding="utf-8",
            )
            (path / "c4_results.json").write_text(
                json.dumps([{"output_valid": True}]), encoding="utf-8"
            )
            runner.results = {"C1": True, "C2": False, "C3": False, "C4": False}
            summary = runner.generate_summary()["configurations"]
            self.assertEqual(summary["C1"]["total_logs_processed"], 2)
            self.assertEqual(summary["C1"]["successful"], 1)
            self.assertEqual(summary["C1"]["valid_output_rate"], "50.0%")
            self.assertIsNone(summary["C1"]["raw_valid_outputs"])
            self.assertIsNone(summary["C1"]["markdown_recovered_outputs"])
            self.assertEqual(summary["C4"]["status"], "failed")

    def test_summary_separates_raw_valid_and_recovered_responses(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            runner = ExperimentRunner(str(path), str(path))
            (path / "c1_results.json").write_text(
                json.dumps([
                    {"output_valid": True, "raw_output_valid": True, "markdown_recovered": False},
                    {"output_valid": True, "raw_output_valid": False, "markdown_recovered": True},
                    {"output_valid": False, "raw_output_valid": False, "markdown_recovered": False},
                ]),
                encoding="utf-8",
            )
            runner.results = {"C1": True}
            summary = runner.generate_summary()["configurations"]["C1"]
            self.assertEqual(summary["successful"], 2)
            self.assertEqual(summary["raw_valid_outputs"], 1)
            self.assertEqual(summary["markdown_recovered_outputs"], 1)


if __name__ == "__main__":
    unittest.main()
