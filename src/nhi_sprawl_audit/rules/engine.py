"""Run every rule and rank the findings."""

from __future__ import annotations

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import SEVERITY_ORDER, AuditResult, Finding, Identity
from nhi_sprawl_audit.rules.expiry import expiry_findings
from nhi_sprawl_audit.rules.interactive import interactive_findings
from nhi_sprawl_audit.rules.overbroad import overbroad_findings
from nhi_sprawl_audit.rules.ownership import ownership_findings
from nhi_sprawl_audit.rules.privileged import privileged_findings
from nhi_sprawl_audit.rules.rotation import rotation_findings
from nhi_sprawl_audit.rules.spn import spn_findings
from nhi_sprawl_audit.rules.stale import stale_findings


def run_rules(identities: list[Identity], config: AuditConfig) -> list[Finding]:
    findings: list[Finding] = []
    for identity in identities:
        if not identity.in_scope:
            continue
        if _excluded(identity, config):
            identity.in_scope = False
            identity.scope_reason = "excluded by configuration"
            continue
        findings.extend(stale_findings(identity, config))
        findings.extend(rotation_findings(identity, config))
        findings.extend(expiry_findings(identity, config))
        findings.extend(privileged_findings(identity, config))
        findings.extend(spn_findings(identity, config))
        findings.extend(interactive_findings(identity, config))
        findings.extend(ownership_findings(identity, config))
        findings.extend(overbroad_findings(identity, config))
    findings.sort(
        key=lambda item: (
            SEVERITY_ORDER[item.severity],
            -item.risk_score,
            item.rule_id,
            item.identity_id,
            item.credential,
        )
    )
    for rank, finding in enumerate(findings, start=1):
        finding.rank = rank
    return findings


def split_scope(identities: list[Identity]) -> tuple[list[Identity], list[Identity]]:
    included = [item for item in identities if item.in_scope]
    excluded = [item for item in identities if not item.in_scope]
    return included, excluded


def result_from(
    identities: list[Identity],
    findings: list[Finding],
    warnings: list[str],
    config: AuditConfig,
) -> AuditResult:
    included, excluded = split_scope(identities)
    return AuditResult(
        identities=included,
        excluded=excluded,
        findings=findings,
        warnings=warnings,
        reference_time=config.reference_time,
        stale_days=config.stale_days,
        rotation_days=config.rotation_days,
        max_secret_lifetime_days=config.max_secret_lifetime_days,
    )


def _excluded(identity: Identity, config: AuditConfig) -> bool:
    banned = {item.casefold() for item in config.exclude}
    return identity.identity_id.casefold() in banned or identity.display_name.casefold() in banned
