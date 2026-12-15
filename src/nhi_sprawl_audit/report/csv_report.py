"""CSV inventory and findings."""

from __future__ import annotations

import csv
from collections import defaultdict

from nhi_sprawl_audit.models import AuditResult, Finding
from nhi_sprawl_audit.report.common import cell, highest, owner_text
from nhi_sprawl_audit.timeparse import iso


def render_findings_csv(result: AuditResult) -> str:
    return _render(
        [
            "rank",
            "risk_score",
            "severity",
            "rule_id",
            "platform",
            "identity_id",
            "display_name",
            "credential",
            "title",
            "evidence",
            "remediation",
            "owner",
            "attack",
            "owasp_nhi",
            "cwe",
            "nist",
            "source_file",
            "source_line",
        ],
        [_finding_row(item) for item in result.findings],
    )


def render_inventory_csv(result: AuditResult) -> str:
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for finding in result.findings:
        grouped[finding.identity_id].append(finding)
    rows: list[list[object]] = []
    for identity in sorted(result.identities, key=lambda item: item.identity_id):
        related = grouped.get(identity.identity_id, [])
        rows.append(
            [
                identity.identity_id,
                identity.platform,
                identity.kind,
                identity.display_name,
                identity.enabled,
                identity.scope_reason,
                owner_text(identity),
                identity.owner_state,
                identity.privilege_tier,
                "; ".join(identity.privileged_groups),
                iso(identity.last_used) if identity.usage == "timestamp" else identity.usage,
                len(related),
                highest(related),
                identity.source_file,
            ]
        )
    return _render(
        [
            "identity_id",
            "platform",
            "kind",
            "display_name",
            "enabled",
            "scope_reason",
            "owner",
            "owner_state",
            "privilege_tier",
            "privileged_groups",
            "last_used",
            "finding_count",
            "highest_severity",
            "source_file",
        ],
        rows,
    )


def _finding_row(finding: Finding) -> list[object]:
    return [
        finding.rank,
        finding.risk_score,
        finding.severity,
        finding.rule_id,
        finding.platform,
        finding.identity_id,
        finding.display_name,
        finding.credential,
        finding.title,
        finding.evidence,
        finding.remediation,
        finding.owner or "",
        "; ".join(finding.attack),
        "; ".join(finding.owasp),
        "; ".join(finding.cwe),
        "; ".join(finding.nist),
        finding.source_file,
        finding.source_line if finding.source_line is not None else "",
    ]


def _render(header: list[str], rows: list[list[object]]) -> str:
    from io import StringIO

    buffer = StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    for row in rows:
        writer.writerow([cell(value) for value in row])
    return buffer.getvalue()
