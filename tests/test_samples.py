"""The labelled sample set is the detection and false-positive measurement."""

import json
from pathlib import Path

from nhi_sprawl_audit.catalog import RULES
from nhi_sprawl_audit.evaluate import evaluate_samples

ROOT = Path(__file__).resolve().parents[1]


def test_labelled_samples_match_the_readme_rates() -> None:
    metrics, result = evaluate_samples(ROOT / "samples")
    assert metrics.exit_code() == 0
    assert metrics.render().splitlines() == [
        "labelled_positives=32",
        "true_positives=32",
        "false_negatives=0",
        "labelled_negatives=45",
        "false_positives=0",
        "true_negatives=45",
        "detection_rate=1.0000",
        "false_positive_rate=0.0000",
        "unlabelled_findings=0",
        "limitation_cases=1",
        "limitation_mismatches=0",
    ]
    assert len(result.findings) == 33
    produced = {item.rule_id for item in result.findings}
    assert produced == set(RULES)


def test_every_rule_has_a_counted_positive_and_negative() -> None:
    manifest = json.loads((ROOT / "samples" / "manifest.json").read_text(encoding="utf-8"))
    counted = [case for case in manifest["cases"] if case["counts"] is True]
    for rule_id in RULES:
        positives = [
            case for case in counted if case["rule_id"] == rule_id and case["expect"] == "finding"
        ]
        negatives = [
            case for case in counted if case["rule_id"] == rule_id and case["expect"] == "absent"
        ]
        assert positives, rule_id
        assert negatives, rule_id
    limitations = [case for case in manifest["cases"] if case["counts"] is False]
    assert len(limitations) == 1
    assert limitations[0]["identity_id"] == "svc-gpo-deny"
    assert "reference_time" in manifest
    assert manifest["reference_time"] == "2026-12-15T00:00:00Z"
