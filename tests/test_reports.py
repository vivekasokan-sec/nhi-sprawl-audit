"""Report shapes: SARIF 2.1.0, CSV injection guard, and discarded secrets."""

import json
from pathlib import Path

from tests.helpers import REFERENCE, audit, sp_document, write_ad, write_json

from nhi_sprawl_audit.catalog import RULE_ORDER
from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.evaluate import evaluate_samples
from nhi_sprawl_audit.report import write_reports
from nhi_sprawl_audit.report.common import cell
from nhi_sprawl_audit.rules.engine import result_from

ROOT = Path(__file__).resolve().parents[1]
SECRET = "super-secret-do-not-print"


def test_cell_prefixes_formula_characters() -> None:
    assert cell("=HYPERLINK()") == "'=HYPERLINK()"
    assert cell("+owner") == "'+owner"
    assert cell("-1") == "'-1"
    assert cell("@cmd") == "'@cmd"
    assert cell("\t=1") == "'\t=1"
    assert cell("\r=1") == "'\r=1"
    assert cell(" -1") == "' -1"
    assert cell("svc-healthy") == "svc-healthy"


def test_sample_reports_are_sarif_2_1_0(tmp_path: Path) -> None:
    _metrics, result = evaluate_samples(ROOT / "samples")
    written = write_reports(result, tmp_path, {"sarif", "markdown", "json"})
    by_name = {path.name: path.read_text(encoding="utf-8") for path in written}
    sarif = json.loads(by_name["report.sarif"])
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "nhi-sprawl-audit"
    assert [rule["id"] for rule in driver["rules"]] == list(RULE_ORDER)
    assert all(rule["properties"]["precision"] == "medium" for rule in driver["rules"])
    first = sarif["runs"][0]["results"][0]
    for field in ("ruleId", "ruleIndex", "level", "message", "locations", "partialFingerprints"):
        assert field in first
    assert first["level"] in {"error", "warning", "note"}
    assert "authorized to assess" in by_name["report.md"]
    payload = json.loads(by_name["report.json"])
    assert payload["tool"]["version"] == "0.1.1"
    assert SECRET not in by_name["report.json"]


def test_markdown_escapes_html_and_table_breaks(tmp_path: Path) -> None:
    name = "<script>alert(1)</script> a|b `c`"
    path = write_ad(
        tmp_path / "ad.csv",
        [{"SamAccountName": "svc-markup", "Name": name, "ManagedBy": ""}],
    )
    identities, findings, warnings = audit(tmp_path, ad_csv=path)
    result = result_from(identities, findings, warnings, AuditConfig(reference_time=REFERENCE))
    files = write_reports(result, tmp_path / "out", {"markdown"})
    text = files[0].read_text(encoding="utf-8")
    assert "<script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    assert "a\\|b" in text
    assert "\\`c\\`" in text


def test_formula_display_name_is_quoted(tmp_path: Path) -> None:
    path = write_ad(
        tmp_path / "ad.csv",
        [{"SamAccountName": "svc-formula", "Name": "=svc-formula", "ManagedBy": ""}],
    )
    identities, findings, warnings = audit(tmp_path, ad_csv=path)
    result = result_from(identities, findings, warnings, AuditConfig(reference_time=REFERENCE))
    files = write_reports(result, tmp_path / "out", {"csv"})
    text = "\n".join(path.read_text(encoding="utf-8") for path in files)
    assert "'=svc-formula" in text


def test_secret_text_is_discarded_from_every_report(tmp_path: Path) -> None:
    path = write_json(tmp_path / "sp.json", sp_document("sp-secret", secret_text=SECRET, owners=[]))
    identities, findings, warnings = audit(tmp_path, entra_service_principals=path)
    result = result_from(identities, findings, warnings, AuditConfig(reference_time=REFERENCE))
    files = write_reports(result, tmp_path / "out", {"markdown", "csv", "json", "sarif"})
    blob = "\n".join(item.read_text(encoding="utf-8") for item in files)
    blob += "\n".join(warnings)
    assert SECRET not in blob
    assert any("discarded" in note for note in warnings)
    assert findings[0].rule_id == "NHI-OWNERLESS"
