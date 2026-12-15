"""Write the requested report files."""

from __future__ import annotations

from pathlib import Path

from nhi_sprawl_audit.models import AuditResult
from nhi_sprawl_audit.report.csv_report import render_findings_csv, render_inventory_csv
from nhi_sprawl_audit.report.json_report import render_json
from nhi_sprawl_audit.report.markdown import render_markdown
from nhi_sprawl_audit.report.sarif import render_sarif

FORMATS = frozenset({"markdown", "csv", "json", "sarif"})


def write_reports(result: AuditResult, output_dir: Path, formats: set[str]) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    if "markdown" in formats:
        written.append(_write(output_dir / "report.md", render_markdown(result)))
    if "csv" in formats:
        written.append(_write(output_dir / "findings.csv", render_findings_csv(result)))
        written.append(_write(output_dir / "inventory.csv", render_inventory_csv(result)))
    if "json" in formats:
        written.append(_write(output_dir / "report.json", render_json(result)))
    if "sarif" in formats:
        written.append(_write(output_dir / "report.sarif", render_sarif(result)))
    return written


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path
