"""JSON report. Secret material is not a field on the model, so it cannot appear here."""

from __future__ import annotations

import json

from nhi_sprawl_audit import __version__
from nhi_sprawl_audit.models import AuditResult, Finding, Identity
from nhi_sprawl_audit.timeparse import iso


def render_json(result: AuditResult) -> str:
    payload = {
        "tool": {"name": "nhi-sprawl-audit", "version": __version__},
        "reference_time": iso(result.reference_time),
        "stale_days": result.stale_days,
        "rotation_days": result.rotation_days,
        "max_secret_lifetime_days": result.max_secret_lifetime_days,
        "warnings": result.warnings,
        "inventory": [_identity(item, result) for item in result.identities],
        "excluded": [
            {
                "identity_id": item.identity_id,
                "platform": item.platform,
                "kind": item.kind,
                "reason": item.scope_reason,
            }
            for item in result.excluded
        ],
        "findings": [_finding(item) for item in result.findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def _identity(identity: Identity, result: AuditResult) -> dict[str, object]:
    related = [item.rule_id for item in result.findings if item.identity_id == identity.identity_id]
    return {
        "identity_id": identity.identity_id,
        "display_name": identity.display_name,
        "platform": identity.platform,
        "kind": identity.kind,
        "enabled": identity.enabled,
        "created": iso(identity.created) if identity.created else None,
        "last_used": iso(identity.last_used) if identity.usage == "timestamp" else None,
        "usage": identity.usage,
        "owner": identity.owner,
        "owner_state": identity.owner_state,
        "privilege_tier": identity.privilege_tier,
        "privileged_groups": identity.privileged_groups,
        "scope_reason": identity.scope_reason,
        "finding_rules": related,
        "source_file": identity.source_file,
    }


def _finding(finding: Finding) -> dict[str, object]:
    return {
        "rank": finding.rank,
        "risk_score": finding.risk_score,
        "severity": finding.severity,
        "rule_id": finding.rule_id,
        "platform": finding.platform,
        "identity_id": finding.identity_id,
        "display_name": finding.display_name,
        "credential": finding.credential,
        "title": finding.title,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "owner": finding.owner,
        "attack": list(finding.attack),
        "owasp_nhi": list(finding.owasp),
        "cwe": list(finding.cwe),
        "nist": list(finding.nist),
        "source_file": finding.source_file,
        "source_line": finding.source_line,
    }
