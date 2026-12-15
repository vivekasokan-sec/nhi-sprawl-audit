"""Privileged group, directory role, and IAM group membership."""

from __future__ import annotations

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import Finding, Identity, Severity
from nhi_sprawl_audit.rules.support import make_finding


def privileged_findings(identity: Identity, config: AuditConfig) -> list[Finding]:
    del config
    if not identity.privileged_groups:
        return []
    membership_tier = "none"
    ranks = {"none": 0, "medium": 1, "high": 2, "top": 3}
    for membership in identity.memberships:
        if ranks.get(membership.tier, 0) > ranks[membership_tier]:
            membership_tier = membership.tier
    if membership_tier == "none":
        return []
    severity: Severity = "high" if membership_tier in {"top", "high"} else "medium"
    names = ", ".join(identity.privileged_groups)
    evidence = f"{identity.display_name} is a member of {names}."
    return [make_finding(identity, "NHI-PRIVILEGED-GROUP", severity, evidence)]
