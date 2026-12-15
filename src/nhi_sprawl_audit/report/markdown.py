"""Markdown report."""

from __future__ import annotations

from collections import Counter

from nhi_sprawl_audit.models import AuditResult, Finding
from nhi_sprawl_audit.report.common import highest, owner_text
from nhi_sprawl_audit.timeparse import iso

_AUTHORIZED = (
    "Authorized use: only review exports from systems you own or are explicitly "
    "authorized to assess. This report was produced offline from files you supplied."
)


def render_markdown(result: AuditResult) -> str:
    counts = Counter(item.severity for item in result.findings)
    lines = [
        "# NHI sprawl audit",
        "",
        _AUTHORIZED,
        "",
        f"Reference time: {iso(result.reference_time)}",
        f"Stale after: {result.stale_days} days",
        f"Rotation window: {result.rotation_days} days",
        f"Maximum client-secret lifetime: {result.max_secret_lifetime_days} days",
        "",
        "## Summary",
        "",
        f"In-scope identities: {len(result.identities)}",
        f"Excluded identities: {len(result.excluded)}",
        f"Findings: {len(result.findings)}",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity in ("critical", "high", "medium", "low"):
        lines.append(f"| {severity} | {counts.get(severity, 0)} |")
    lines.extend(["", "## Findings", ""])
    if not result.findings:
        lines.append("No findings.")
    for finding in result.findings:
        lines.extend(_finding(finding))
    lines.extend(["", "## Inventory", ""])
    lines.extend(_inventory(result))
    if result.excluded:
        lines.extend(["", "## Excluded", ""])
        lines.append("| Identity | Platform | Reason |")
        lines.append("| --- | --- | --- |")
        for identity in result.excluded:
            identity_cell = _md(identity.identity_id)
            reason = _md(identity.scope_reason)
            lines.append(f"| {identity_cell} | {identity.platform} | {reason} |")
    if result.warnings:
        lines.extend(["", "## Warnings", ""])
        for warning in result.warnings:
            lines.append(f"- {_md(warning)}")
    lines.append("")
    return "\n".join(lines)


def _finding(finding: Finding) -> list[str]:
    credential = f" ({_md(finding.credential)})" if finding.credential else ""
    owner = finding.owner or "none recorded"
    attack = ", ".join(finding.attack) or "none"
    owasp = ", ".join(finding.owasp) or "none"
    cwe = ", ".join(finding.cwe) or "none"
    nist = ", ".join(finding.nist) or "none"
    heading = (
        f"### {finding.rank}. {finding.severity} — {finding.rule_id} — "
        f"{_md(finding.display_name)}{credential}"
    )
    return [
        heading,
        "",
        finding.title,
        "",
        f"- Identity: {_code(finding.identity_id)}",
        f"- Platform: {finding.platform}",
        f"- Owner: {_md(owner)}",
        f"- Evidence: {_md(finding.evidence)}",
        f"- Remediation: {_md(finding.remediation)}",
        f"- ATT&CK: {attack}",
        f"- OWASP NHI: {owasp}",
        f"- CWE: {cwe}",
        f"- NIST SP 800-53 Rev. 5: {nist}",
        f"- Source: {_md(finding.source_file)}"
        + (f":{finding.source_line}" if finding.source_line else ""),
        "",
    ]


def _inventory(result: AuditResult) -> list[str]:
    by_identity: dict[str, list[Finding]] = {}
    for finding in result.findings:
        by_identity.setdefault(finding.identity_id, []).append(finding)
    lines = [
        "| Identity | Kind | Owner | Last used | Privilege | Findings | Highest |",
        "| --- | --- | --- | --- | --- | ---: | --- |",
    ]
    ordered = sorted(
        result.identities,
        key=lambda item: (-len(by_identity.get(item.identity_id, [])), item.identity_id),
    )
    for identity in ordered:
        related = by_identity.get(identity.identity_id, [])
        lines.append(
            "| {identity} | {kind} | {owner} | {used} | {priv} | {count} | {high} |".format(
                identity=_md(identity.identity_id),
                kind=identity.kind,
                owner=_md(owner_text(identity)),
                used=iso(identity.last_used) if identity.usage == "timestamp" else identity.usage,
                priv=identity.privilege_tier,
                count=len(related),
                high=highest(related) or "none",
            )
        )
    return lines


def _md(value: str) -> str:
    """Escape text that would break a table or be read as HTML."""
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _code(value: str) -> str:
    """A code span. Backticks in the value cannot close the span."""
    safe = (
        value.replace("\\", "\\\\")
        .replace("`", "'")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\r", " ")
        .replace("\n", " ")
    )
    return f"`{safe}`"
