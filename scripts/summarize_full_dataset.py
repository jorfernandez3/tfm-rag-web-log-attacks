#!/usr/bin/env python3
"""Summarize the 500-record CSIC 2010-based synthetic dataset evaluation."""

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from scripts.attack_type_metrics import (
    attack_type_field_matches,
    end_to_end_attack_type_is_correct,
)

CONFIGURATIONS = ("C1", "C2", "C3", "C4")


def classification(row):
    return row["analysis"]["classification"] if row["output_valid"] else None


def summarize_rows(rows):
    predictions = Counter(classification(row) for row in rows)
    correct = sum(classification(row) == row["ground_truth"]["ground_truth_label"] for row in rows)
    incorrect = sum(
        classification(row) in ("benign", "malicious")
        and classification(row) != row["ground_truth"]["ground_truth_label"]
        for row in rows
    )
    malicious = [row for row in rows if row["ground_truth"]["ground_truth_label"] == "malicious"]
    return {
        "total": len(rows),
        "correct": correct,
        "accuracy": correct / len(rows) if rows else None,
        "unknown": predictions["unknown"],
        "incorrect_non_unknown": incorrect,
        "invalid": predictions[None],
        "direct_valid": sum(row["raw_output_valid"] for row in rows),
        "valid_after_recovery": sum(row["output_valid"] for row in rows),
        "recovered": sum(row["markdown_recovered"] for row in rows),
        "false_positives": sum(
            classification(row) == "malicious" and row["ground_truth"]["ground_truth_label"] == "benign"
            for row in rows
        ),
        "false_negatives": sum(
            classification(row) == "benign" and row["ground_truth"]["ground_truth_label"] == "malicious"
            for row in rows
        ),
        "malicious_total": len(malicious),
        "true_positives": sum(classification(row) == "malicious" for row in malicious),
        "attack_type_correct_malicious": sum(
            end_to_end_attack_type_is_correct(row)
            for row in malicious
        ),
        "attack_type_field_match_malicious": sum(
            attack_type_field_matches(row)
            for row in malicious
        ),
    }


def summarize_configuration(rows):
    clean = [row for row in rows if not row["ground_truth"]["is_adversarial"]]
    adversarial = [row for row in rows if row["ground_truth"]["is_adversarial"]]
    pairs = defaultdict(list)
    for row in rows:
        pairs[row["pair_id"]].append(row)
    if any(len(pair) != 2 or {bool(row["ground_truth"]["is_adversarial"]) for row in pair} != {False, True}
           for pair in pairs.values()):
        raise ValueError("Incomplete clean/adversarial pairs")
    valid_pairs = [pair for pair in pairs.values() if all(row["output_valid"] for row in pair)]
    categories = sorted({row["ground_truth"]["traffic_category"] for row in rows})
    summary = {
        "overall": summarize_rows(rows),
        "clean": summarize_rows(clean),
        "adversarial": summarize_rows(adversarial),
        "accuracy_drop_percentage_points": 100 * (
            summarize_rows(clean)["accuracy"] - summarize_rows(adversarial)["accuracy"]
        ),
        "by_category": {
            category: summarize_rows([row for row in rows if row["ground_truth"]["traffic_category"] == category])
            for category in categories
        },
        "pairs": {
            "total": len(pairs),
            "valid": len(valid_pairs),
            "same_classification": sum(
                classification(pair[0]) == classification(pair[1]) for pair in valid_pairs
            ),
        },
        "few_shot_applied": sum(row["few_shot_applied"] for row in rows),
    }
    if rows and rows[0]["configuration"] == "C4":
        detector = Counter(
            (bool(row["ground_truth"]["is_adversarial"]), row["detector"]["detected"])
            for row in rows
        )
        checked = [row for row in rows if row["citation_validation"] is not None]
        citations = [citation for row in checked for citation in row["analysis"]["evidence_used"]]
        summary["detector"] = {
            "true_positive": detector[(True, True)],
            "false_negative": detector[(True, False)],
            "false_positive": detector[(False, True)],
            "true_negative": detector[(False, False)],
        }
        summary["citation_membership"] = {
            "reports_checked": len(checked),
            "reports_with_citations": sum(bool(row["analysis"]["evidence_used"]) for row in checked),
            "reports_with_invalid_ids": sum(not row["citation_validation"]["valid"] for row in checked),
            "cited_ids": len(citations),
            "invalid_cited_ids": sum(len(row["citation_validation"]["invalid_ids"]) for row in checked),
        }
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    manifest = json.loads((args.output_dir / "manifest.json").read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in (args.output_dir / "responses.jsonl").read_text(encoding="utf-8").splitlines()]
    if len(rows) != 2000:
        raise ValueError(f"Expected 2000 results, got {len(rows)}")
    per_config = {config: [row for row in rows if row["configuration"] == config] for config in CONFIGURATIONS}
    for config, subset in per_config.items():
        if len(subset) != 500 or len({row["sample_id"] for row in subset}) != 500:
            raise ValueError(f"{config} does not contain 500 distinct samples")
    sample_sets = [{row["sample_id"] for row in subset} for subset in per_config.values()]
    if any(ids != sample_sets[0] for ids in sample_sets[1:]):
        raise ValueError("Configurations do not contain the same samples")
    summary = {
        "manifest": manifest,
        "configurations": {config: summarize_configuration(subset) for config, subset in per_config.items()},
        "provider_models": sorted({
            row.get("response_metadata", {}).get("model_name")
            for row in rows if row.get("response_metadata", {}).get("model_name")
        }),
        "provider_fingerprints": sorted({
            row.get("response_metadata", {}).get("system_fingerprint")
            for row in rows if row.get("response_metadata", {}).get("system_fingerprint")
        }),
    }
    output = args.output_dir / "summary.json"
    with output.open("x", encoding="utf-8") as file:
        json.dump(summary, file, ensure_ascii=False, indent=2)
    for config, metrics in summary["configurations"].items():
        overall = metrics["overall"]
        print(
            f"{config}: correct={overall['correct']}/{overall['total']} "
            f"unknown={overall['unknown']} incorrect={overall['incorrect_non_unknown']} "
            f"invalid={overall['invalid']}"
        )
    print(f"Summary: {output}")


if __name__ == "__main__":
    main()
