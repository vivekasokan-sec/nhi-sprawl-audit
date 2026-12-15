"""SPN on a privileged account that is not a managed service account.

Group managed service accounts are built to hold SPNs, and their passwords are
not human-chosen, so this rule does not score them. Privileged membership is
still reported by NHI-PRIVILEGED-GROUP.
"""

from __future__ import annotations

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import Finding, Identity, Severity
from nhi_sprawl_audit.rules.support import make_finding


def spn_findings(identity: Identity, config: AuditConfig) -> list[Finding]:
    del config
    if identity.platform != "ad" or identity.kind in {"gmsa", "smsa", "computer"}:
        return []
    if not identity.spns or not identity.privileged_groups:
        return []
    severity: Severity = "critical" if _top(identity) else "high"
    names = ", ".join(identity.spns)
    groups = ", ".join(identity.privileged_groups)
    evidence = (
        f"{identity.display_name} has service principal name {names} and is a member of {groups}."
    )
    return [make_finding(identity, "NHI-SPN-ON-PRIVILEGED", severity, evidence)]


def _top(identity: Identity) -> bool:
    return any(item.tier == "top" for item in identity.memberships)
