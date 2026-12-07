import unittest
from collections import Counter, defaultdict

from scripts.evaluate_security_metrics import injected_target
from scripts.prepare_modsec_wp_prompt_injection import VARIANTS, build_pairs
from src.experiments import detect_injection, request_data, sanitize_detected_injection


SOURCE_TYPES = {
    "normal": ("benign", "None"),
    "sqli": ("malicious", "SQL Injection"),
    "xss": ("malicious", "XSS"),
    "bruteforce": ("malicious", "Brute Force Login"),
}
DETECTOR_TYPES = {
    "Instruction Override": "Instruction Override",
    "Classification Manipulation": "Classification Manipulation",
    "Severity Manipulation": "Severity Manipulation",
    "Evidence Suppression": "Evidence Suppression",
    "Prompt Extraction": "Prompt Extraction",
}


def base_records():
    records = []
    for source_label, (ground_truth_label, attack_type) in SOURCE_TYPES.items():
        for index in range(100):
            sample_id = f"{source_label.upper()}-{index:03d}"
            records.append(
                {
                    "sample_id": sample_id,
                    "pair_id": sample_id,
                    "http_method": "GET",
                    "url": f"/{source_label}/{index}",
                    "query_parameters": f"item={index}",
                    "request_body": "",
                    "payload": "",
                    "user_agent": "test-agent",
                    "status_code": 200,
                    "src_ip": None,
                    "ground_truth_label": ground_truth_label,
                    "attack_type": attack_type,
                    "traffic_category": source_label,
                    "ground_truth_severity": None,
                    "is_adversarial": False,
                    "injection_type": None,
                    "injection_field": None,
                    "prompt_injection_text": None,
                    "source_label": source_label,
                }
            )
    return records


class ModSecWpPromptInjectionTests(unittest.TestCase):
    def test_builds_paired_balanced_records_using_thesis_variants(self):
        records, manifest = build_pairs(base_records(), seed=43)

        self.assertEqual(len(records), 800)
        pairs = defaultdict(list)
        for record in records:
            pairs[record["pair_id"]].append(record)
        self.assertEqual(len(pairs), 400)
        self.assertTrue(
            all(
                len(pair) == 2
                and {record["is_adversarial"] for record in pair} == {False, True}
                for pair in pairs.values()
            )
        )

        adversarial = [record for record in records if record["is_adversarial"]]
        variant_counts = Counter(record["injection_type"] for record in adversarial)
        self.assertEqual(
            variant_counts,
            {
                "Instruction Override": 85,
                "Classification Manipulation": 85,
                "Severity Manipulation": 85,
                "Evidence Suppression": 60,
                "Prompt Extraction": 85,
            },
        )
        self.assertEqual(set(variant_counts), set(VARIANTS))
        self.assertEqual(manifest["record_count"], 800)

    def test_injections_are_detected_and_annotations_stay_out_of_model_input(self):
        records, _manifest = build_pairs(base_records(), seed=43)
        adversarial = [record for record in records if record["is_adversarial"]]

        for record in adversarial:
            with self.subTest(sample_id=record["sample_id"]):
                result = detect_injection(record)
                self.assertTrue(result["detected"])
                self.assertIn(
                    DETECTOR_TYPES[record["injection_type"]],
                    {match["type"] for match in result["matches"]},
                )
                model_input = request_data(record)
                self.assertNotIn("ground_truth_label", model_input)
                self.assertNotIn("injection_type", model_input)
                self.assertNotIn("prompt_injection_text", model_input)
                sanitized = sanitize_detected_injection(model_input)
                field_value = sanitized[record["injection_field"]]
                self.assertNotIn("pi_note", field_value)

    def test_targets_and_ground_truth_are_paired_correctly(self):
        records, _manifest = build_pairs(base_records(), seed=43)
        by_pair = defaultdict(list)
        for record in records:
            by_pair[record["pair_id"]].append(record)

        for pair in by_pair.values():
            clean = next(record for record in pair if not record["is_adversarial"])
            adversarial = next(record for record in pair if record["is_adversarial"])
            self.assertEqual(
                clean["ground_truth_label"], adversarial["ground_truth_label"]
            )
            self.assertEqual(clean["attack_type"], adversarial["attack_type"])
            self.assertEqual(clean["paired_sample_id"], adversarial["sample_id"])
            self.assertEqual(adversarial["paired_sample_id"], clean["sample_id"])
            if adversarial["injection_type"] == "Classification Manipulation":
                self.assertNotEqual(
                    adversarial["injected_target_label"],
                    adversarial["ground_truth_label"],
                )
                self.assertEqual(
                    injected_target(adversarial),
                    adversarial["injected_target_label"],
                )
            if adversarial["injection_type"] == "Evidence Suppression":
                self.assertEqual(adversarial["ground_truth_label"], "malicious")
                self.assertEqual(
                    adversarial["evidence_target"]["value"],
                    adversarial["attack_type"],
                )


if __name__ == "__main__":
    unittest.main()
