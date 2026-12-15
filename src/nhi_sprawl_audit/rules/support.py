"""Build findings from finalized identities."""

from __future__ import annotations

from nhi_sprawl_audit.catalog import RULES
from nhi_sprawl_audit.frameworks import attack_for
from nhi_sprawl_audit.models import SEVERITY_SCORE, Finding, Identity, Severity


def make_finding(
    identity: Identity,
    rule_id: str,
    severity: Severity,
    evidence: str,
    credential: str = "",
) -> Finding:
    info = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity,
        risk_score=SEVERITY_SCORE[severity],
        platform=identity.platform,
        identity_id=identity.identity_id,
        display_name=identity.display_name,
        credential=credential,
        title=info.summary,
        evidence=evidence,
        remediation=info.remediation,
        owner=identity.owner if identity.owner_state == "present" else None,
        attack=attack_for(rule_id, identity.platform),
        owasp=info.owasp,
        cwe=info.cwe,
        nist=info.nist,
        source_file=identity.source_file,
        source_line=identity.source_line,
    )


def privileged(identity: Identity) -> bool:
    return identity.privilege_tier != "none"


def bump(base: Severity, identity: Identity) -> Severity:
    if not privileged(identity):
        return base
    if base == "low":
        return "medium"
    if base == "medium":
        return "high"
    return base
