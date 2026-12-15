"""Unbounded cloud permissions.

v0.1 flags four patterns and nothing else:

* an Allow statement with Action ``*`` or ``iam:*`` and Resource ``*``
* an Allow statement with NotAction and Resource ``*``
* the AWS managed policies AdministratorAccess, IAMFullAccess, and PowerUserAccess
* four Microsoft Graph application permissions, by appRole value or by the
  application-permission id published in the Graph permissions reference
* an active access key on the AWS account root

Service wildcards such as ``s3:*`` are not flagged. Trust policies are not read.
Permission boundaries and SCPs are not evaluated. A direct admin policy is
over-broad even when the identity is not in a group; group membership is a
separate rule.
"""

from __future__ import annotations

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import Finding, Identity, Severity
from nhi_sprawl_audit.rules.support import make_finding

_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def overbroad_findings(identity: Identity, config: AuditConfig) -> list[Finding]:
    del config
    if not identity.grants:
        return []
    severity: Severity = "low"
    details: list[str] = []
    for grant in identity.grants:
        details.append(grant.detail)
        if _RANK[grant.severity] > _RANK[severity]:
            severity = grant.severity
    evidence = f"{identity.display_name}: " + "; ".join(details) + "."
    return [make_finding(identity, "NHI-OVERBROAD-PERMISSION", severity, evidence)]
