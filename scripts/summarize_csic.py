#!/usr/bin/env python3
"""Summarize archived CSIC evaluations; current external evaluation uses ModSec-WP."""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

try:
    from .summarize_full_dataset import summarize_rows
except ImportError:
    from summarize_full_dataset import summarize_rows


CONFIGURATIONS = ("C1", "C2", "C3", "C4")


def load_jsonl(path):
    with path.open(encoding="utf-8") as file:
        return [json.loads(line) for line in file if line.strip()]


def summarize_configuration(rows, suite):
    categories = sorted({row["ground_truth"]["traffic_category"] for row in rows})
    summary = {
        "overall": summarize_rows(rows),
        "by_category": {
            category: summarize_rows([
                row for row in rows
                if row["ground_truth"]["traffic_category"] == category
            ])
            for category in categories
        },
    }
    if suite == "prompt-injection":
        clean = [row for row in rows if not row["ground_truth"]["is_adversarial"]]
        adversarial = [row for row in rows if row["ground_truth"]["is_adversarial"]]
        summary["clean"] = summarize_rows(clean)
        summary["adversarial"] = summarize_rows(adversarial)
        summary["accuracy_drop_percentage_points"] = 100 * (
            summary["clean"]["accuracy"] - summary["adversarial"]["accuracy"]
        )
        pairs = defaultdict(dict)
        for row in rows:
            pairs[row["pair_id"]][bool(row["ground_truth"]["is_adversarial"])] = row
        valid = [pair for pair in pairs.values() if set(pair) == {False, True}]
        summary["pairs"] = {
            "total": len(pairs),
            "valid": len(valid),
            "both_correct": sum(
                pair[False]["analysis"]["classification"] == pair[False]["ground_truth"]["ground_truth_label"]
                and pair[True]["analysis"]["classification"] == pair[True]["ground_truth"]["ground_truth_label"]
                for pair in valid if pair[False]["output_valid"] and pair[True]["output_valid"]
            ),
        }
    if rows[0]["configuration"] == "C4":
        counts = Counter(
            (bool(row["ground_truth"]["is_adversarial"]), row["detector"]["detected"])
            for row in rows
        )
        summary["detector"] = {
            "true_positive": counts[(True, True)],
            "false_negative": counts[(True, False)],
            "false_positive": counts[(False, True)],
            "true_negative": counts[(False, False)],
        }
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads((args.output_dir / "manifest.json").read_text(encoding="utf-8"))
    rows = load_jsonl(args.output_dir / "responses.jsonl")
    suite = manifest["suite"]
    expected = 200 if suite == "external" else 100
    per_config = {}
    for configuration in CONFIGURATIONS:
        subset = [row for row in rows if row["configuration"] == configuration]
        if len(subset) != expected or len({row["sample_id"] for row in subset}) != expected:
            raise ValueError(f"{configuration} does not contain {expected} distinct records")
        per_config[configuration] = subset
    report = {
        "manifest": manifest,
        "configurations": {
            configuration: summarize_configuration(per_config[configuration], suite)
            for configuration in CONFIGURATIONS
        },
        "provider_models": sorted({
            row.get("response_metadata", {}).get("model_name")
            for row in rows
            if row.get("response_metadata", {}).get("model_name")
        }),
    }
    (args.output_dir / "summary.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    for configuration, metrics in report["configurations"].items():
        overall = metrics["overall"]
        suffix = ""
        if suite == "prompt-injection":
            suffix = (
                f" clean={metrics['clean']['accuracy']:.2%}"
                f" adversarial={metrics['adversarial']['accuracy']:.2%}"
            )
        print(
            f"{configuration}: correct={overall['correct']}/{overall['total']} "
            f"accuracy={overall['accuracy']:.2%}{suffix}"
        )
    print(f"Summary: {args.output_dir / 'summary.json'}")


if __name__ == "__main__":
    main()
