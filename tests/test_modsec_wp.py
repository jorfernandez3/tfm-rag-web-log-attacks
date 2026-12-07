import unittest

import pandas as pd

from scripts.annotate_modsec_wp_sequence_evidence import build_sequence_annotations
from scripts.prepare_modsec_wp import build_pilot
from src.experiments import request_data


def source_row(label, path, method="GET", body="", user_agent="test-agent"):
    return {
        "label": label,
        "request_line_method": method,
        "request_line_url": path,
        "request_body": body,
        "request_useragent": user_agent,
        "response_status": 200,
    }


class ModSecWpPreparationTests(unittest.TestCase):
    def test_builds_balanced_supported_sample_and_excludes_conflicting_labels(self):
        rows = [
            source_row("normal", "/home"),
            source_row("normal", "/home"),
            source_row("normal", "/about"),
            source_row("normal", "/conflict"),
            source_row("sqli", "/search?id=1%27"),
            source_row("sqli", "/conflict"),
            source_row("xss", "/search?q=%3Cscript%3E"),
            source_row(
                "bruteforce",
                "/xmlrpc.php",
                method="POST",
                body="user=admin",
            ),
            source_row("rce", "/upload"),
            source_row("fileinclusion-ldf", "/include"),
        ]

        records, manifest = build_pilot(pd.DataFrame(rows), samples_per_class=1, seed=7)

        self.assertEqual(len(records), 4)
        self.assertEqual(
            {record["source_label"] for record in records},
            {"normal", "sqli", "xss", "bruteforce"},
        )
        self.assertEqual(manifest["conflicting_request_fingerprints_excluded"], 1)
        self.assertEqual(manifest["excluded_source_labels"], ["fileinclusion-ldf", "rce"])

        by_source = {record["source_label"]: record for record in records}
        self.assertEqual(by_source["normal"]["ground_truth_label"], "benign")
        self.assertEqual(by_source["normal"]["attack_type"], "None")
        self.assertEqual(by_source["sqli"]["attack_type"], "SQL Injection")
        self.assertEqual(by_source["xss"]["attack_type"], "XSS")
        self.assertEqual(by_source["bruteforce"]["attack_type"], "Brute Force Login")
        self.assertEqual(by_source["sqli"]["query_parameters"], "id=1%27")

        model_input = request_data(by_source["sqli"])
        self.assertNotIn("ground_truth_label", model_input)
        self.assertNotIn("source_label", model_input)
        self.assertNotIn("is_adversarial", model_input)

    def test_sequence_evidence_counts_distinct_transactions_in_five_minutes(self):
        rows = [
            {
                **source_row("normal", "/home"),
                "transaction_id": "normal-1",
                "remote_address": "192.0.2.1",
                "event_time": "20/Jun/2024:10:17:29 +0000",
            },
            {
                **source_row("sqli", "/search?id=1%27"),
                "transaction_id": "sqli-1",
                "remote_address": "192.0.2.1",
                "event_time": "20/Jun/2024:10:17:29 +0000",
            },
            {
                **source_row("xss", "/search?q=%3Cscript%3E"),
                "transaction_id": "xss-1",
                "remote_address": "192.0.2.1",
                "event_time": "20/Jun/2024:10:17:29 +0000",
            },
        ]
        brute_force_rows = []
        for index in range(4):
            brute_force_rows.append(
                {
                    **source_row(
                        "bruteforce",
                        "/wp-login.php",
                        method="POST",
                        body=f"user=admin&password=guess-{index}",
                    ),
                    "transaction_id": f"bf-{index}",
                    "remote_address": "192.0.2.2",
                    "event_time": "20/Jun/2024:10:17:29 +0000",
                }
            )
        rows.extend(brute_force_rows)
        rows.append(dict(brute_force_rows[0]))

        sample, _ = build_pilot(pd.DataFrame(rows), samples_per_class=1, seed=7)
        sampled_brute_force = [
            record for record in sample if record["source_label"] == "bruteforce"
        ]
        annotation = build_sequence_annotations(
            pd.DataFrame(rows),
            sampled_brute_force,
        )[0]
        self.assertEqual(
            annotation["sequence_evidence"],
            "not_corroborated_within_window",
        )
        self.assertEqual(
            annotation["minimum_same_source_same_path_requests_5m"],
            4,
        )

        fifth_request = {
            **source_row(
                "bruteforce",
                "/wp-login.php",
                method="POST",
                body="user=admin&password=guess-4",
            ),
            "transaction_id": "bf-4",
            "remote_address": "192.0.2.2",
            "event_time": "20/Jun/2024:10:17:29 +0000",
        }
        rows.append(fifth_request)
        annotation = build_sequence_annotations(
            pd.DataFrame(rows),
            sampled_brute_force,
        )[0]
        self.assertEqual(annotation["sequence_evidence"], "sequence_supported")
        self.assertEqual(
            annotation["minimum_same_source_same_path_requests_5m"],
            5,
        )

if __name__ == "__main__":
    unittest.main()
