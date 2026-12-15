"""SARIF 2.1.0. Levels follow the spec: error, warning, note."""

from __future__ import annotations

import hashlib
import json

from nhi_sprawl_audit import __version__
from nhi_sprawl_audit.catalog import RULE_ORDER, RULES
from nhi_sprawl_audit.models import AuditResult, Finding, Severity
from nhi_sprawl_audit.report.common import artifact_uri

_LEVEL: dict[Severity, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def render_sarif(result: AuditResult) -> str:
    index = {rule_id: position for position, rule_id in enumerate(RULE_ORDER)}
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "nhi-sprawl-audit",
                        "version": __version__,
                        "rules": [_rule(rule_id) for rule_id in RULE_ORDER],
                    }
                },
                "results": [_result(item, index[item.rule_id]) for item in result.findings],
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _rule(rule_id: str) -> dict[str, object]:
    info = RULES[rule_id]
    tags = ["security", *info.owasp, *info.cwe, *info.nist]
    return {
        "id": info.id,
        "name": info.id,
        "shortDescription": {"text": info.summary},
        "fullDescription": {"text": info.summary},
        "help": {"text": info.remediation},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": tags, "precision": "medium"},
    }


def _result(finding: Finding, rule_index: int) -> dict[str, object]:
    fingerprint = hashlib.sha256(
        f"{finding.rule_id}|{finding.identity_id}|{finding.credential}".encode()
    ).hexdigest()
    physical: dict[str, object] = {
        "artifactLocation": {"uri": artifact_uri(finding.source_file)},
    }
    if finding.source_line is not None:
        physical["region"] = {"startLine": finding.source_line}
    credential = f" {finding.credential}" if finding.credential else ""
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": _LEVEL[finding.severity],
        "message": {"text": f"{finding.title}:{credential} {finding.evidence}".strip()},
        "locations": [
            {
                "physicalLocation": physical,
                "logicalLocations": [
                    {
                        "name": finding.display_name,
                        "fullyQualifiedName": finding.identity_id,
                        "kind": "member",
                    }
                ],
            }
        ],
        "partialFingerprints": {"identityRule/v1": fingerprint},
        "properties": {
            "platform": finding.platform,
            "credential": finding.credential,
            "riskScore": finding.risk_score,
            "rank": finding.rank,
            "attack": list(finding.attack),
            "owaspNhi": list(finding.owasp),
            "cwe": list(finding.cwe),
            "nist": list(finding.nist),
        },
    }
