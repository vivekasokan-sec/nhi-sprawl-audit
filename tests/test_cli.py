"""Command behaviour: help text, exit codes, and scope flags."""

import json
from pathlib import Path

from tests.helpers import write_ad

from nhi_sprawl_audit.cli import AUTHORIZED_USE, _parser, main

ROOT = Path(__file__).resolve().parents[1]


def test_help_states_authorized_use() -> None:
    text = _parser().format_help()
    assert "authorized to assess" in text
    assert "authorized to assess" in AUTHORIZED_USE
    assert "does not connect" in text


def test_audit_without_exports_exits_2(capsys) -> None:
    assert main(["audit"]) == 2
    captured = capsys.readouterr()
    assert "at least one export" in captured.err


def test_missing_export_exits_2(tmp_path: Path, capsys) -> None:
    missing = tmp_path / "missing.csv"
    assert main(["audit", "--ad-csv", str(missing)]) == 2
    captured = capsys.readouterr()
    assert "cannot read file" in captured.err


def test_fail_on_uses_severity(tmp_path: Path) -> None:
    source = write_ad(tmp_path / "ad.csv", [{"SamAccountName": "svc-ownerless", "ManagedBy": ""}])
    output = tmp_path / "out"
    common = [
        "audit",
        "--ad-csv",
        str(source),
        "--reference-time",
        "2026-12-15T00:00:00Z",
        "--output-dir",
        str(output),
        "--format",
        "json",
    ]
    assert main([*common, "--fail-on", "medium"]) == 0
    assert main([*common, "--fail-on", "low"]) == 1


def test_exclude_and_extra_prefix(tmp_path: Path, capsys) -> None:
    source = write_ad(
        tmp_path / "ad.csv",
        [
            {"SamAccountName": "svc-ownerless", "ManagedBy": ""},
            {
                "SamAccountName": "bot-sql",
                "ServicePrincipalName": "",
                "Name": "bot-sql",
            },
        ],
    )
    output = tmp_path / "out"
    code = main(
        [
            "audit",
            "--ad-csv",
            str(source),
            "--reference-time",
            "2026-12-15T00:00:00Z",
            "--exclude",
            "svc-ownerless",
            "--service-prefix",
            "bot-",
            "--output-dir",
            str(output),
            "--format",
            "json",
        ]
    )
    assert code == 0
    captured = capsys.readouterr()
    assert "findings=0" in captured.out
    payload = json.loads((output / "report.json").read_text(encoding="utf-8"))
    inventory = {item["identity_id"] for item in payload["inventory"]}
    excluded = {item["identity_id"] for item in payload["excluded"]}
    assert "bot-sql" in inventory
    assert "svc-ownerless" in excluded


def test_evaluate_command_prints_the_measured_rates(capsys) -> None:
    assert main(["evaluate", "--samples", str(ROOT / "samples")]) == 0
    captured = capsys.readouterr()
    assert "detection_rate=1.0000" in captured.out
    assert "false_positive_rate=0.0000" in captured.out
    assert "unlabelled_findings=0" in captured.out
