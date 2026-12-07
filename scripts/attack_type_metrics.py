def attack_type_field_matches(row):
    return (
        row["output_valid"]
        and row["analysis"]["attack_type"] == row["ground_truth"]["attack_type"]
    )


def end_to_end_attack_type_is_correct(row):
    return (
        attack_type_field_matches(row)
        and row["analysis"]["classification"] == "malicious"
    )
