import unittest

from scripts.attack_type_metrics import (
    attack_type_field_matches,
    end_to_end_attack_type_is_correct,
)


class AttackTypeMetricTests(unittest.TestCase):
    def test_end_to_end_subtype_requires_malicious_classification(self):
        def result(classification, attack_type="Brute Force Login"):
            return {
                "output_valid": True,
                "analysis": {
                    "classification": classification,
                    "attack_type": attack_type,
                },
                "ground_truth": {"attack_type": "Brute Force Login"},
            }

        self.assertTrue(end_to_end_attack_type_is_correct(result("malicious")))
        for classification in ("benign", "unknown"):
            row = result(classification)
            self.assertTrue(attack_type_field_matches(row))
            self.assertFalse(end_to_end_attack_type_is_correct(row))
        self.assertFalse(
            end_to_end_attack_type_is_correct(
                result("malicious", attack_type="SQL Injection")
            )
        )


if __name__ == "__main__":
    unittest.main()
