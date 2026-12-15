"""Interactive-logon-capable service accounts.

This is an export heuristic. LogonWorkstations (LDAP userWorkstations) empty
means the account is not pinned to a host. SmartcardLogonRequired or the
SMARTCARD_REQUIRED userAccountControl bit suppresses the finding. Group managed
and managed service accounts are suppressed. User-rights assignments in a GPO
are not in an LDAP or CSV export, so an account denied interactive logon only
by policy is still reported.
"""

from __future__ import annotations

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import Finding, Identity
from nhi_sprawl_audit.rules.support import bump, make_finding


def interactive_findings(identity: Identity, config: AuditConfig) -> list[Finding]:
    del config
    if identity.platform != "ad" or identity.kind in {"gmsa", "smsa", "computer"}:
        return []
    if identity.enabled is False or identity.smartcard is True:
        return []
    if identity.workstation_state != "unrestricted":
        return []
    evidence = (
        f"{identity.display_name} is an in-scope service account with no LogonWorkstations "
        "value. The export does not show GPO user rights, so a deny-interactive policy "
        "would not clear this finding."
    )
    return [
        make_finding(
            identity,
            "NHI-INTERACTIVE-SERVICE-ACCOUNT",
            bump("medium", identity),
            evidence,
        )
    ]
