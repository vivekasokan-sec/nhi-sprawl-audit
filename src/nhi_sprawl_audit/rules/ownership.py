"""Missing owner. Unknown is not the same as empty.

AD CSV: the managedBy column must exist. LDIF: managedBy must appear on at least
one entry in the file, otherwise the export did not request the attribute.
AWS: the Tags array must be present (an empty array is missing an owner; a user
seen only in the credential report stays unknown). Entra: the owners navigation
property must be present. An omitted property is unknown and is not a finding.
"""

from __future__ import annotations

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import Finding, Identity
from nhi_sprawl_audit.rules.support import bump, make_finding


def ownership_findings(identity: Identity, config: AuditConfig) -> list[Finding]:
    del config
    if identity.owner_state != "missing":
        return []
    if identity.platform == "ad":
        where = "managedBy is empty"
    elif identity.platform == "aws":
        where = "no Owner, owner, or ApplicationOwner tag is set"
    else:
        where = "the owners collection is empty"
    evidence = f"{identity.display_name}: {where}."
    return [make_finding(identity, "NHI-OWNERLESS", bump("low", identity), evidence)]
