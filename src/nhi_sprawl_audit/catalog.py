"""Rule text. Severity is chosen by the rule function, not here."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleInfo:
    id: str
    summary: str
    remediation: str
    owasp: tuple[str, ...]
    cwe: tuple[str, ...]
    nist: tuple[str, ...]


RULES: dict[str, RuleInfo] = {
    "NHI-STALE-UNUSED": RuleInfo(
        id="NHI-STALE-UNUSED",
        summary="Stale or unused non-human identity",
        remediation=(
            "Disable or delete the identity if the recorded owner cannot show a current "
            "dependency. Remove unused access keys and client secrets. Confirm the last-used "
            "timestamp in the source export before disabling a production workload."
        ),
        owasp=("NHI1:2025",),
        cwe=(),
        nist=("AC-2(3)",),
    ),
    "NHI-NEVER-ROTATED": RuleInfo(
        id="NHI-NEVER-ROTATED",
        summary="Credential shows no rotation after the identity was created",
        remediation=(
            "Replace the credential. Prefer a short-lived mechanism (an IAM role, an Entra "
            "federated credential, or a group managed service account) over another long-lived "
            "secret. If a static credential must remain, rotate it and record the owner and the "
            "next rotation date."
        ),
        owasp=("NHI7:2025",),
        cwe=(),
        nist=("IA-5",),
    ),
    "NHI-LONG-LIVED-SECRET": RuleInfo(
        id="NHI-LONG-LIVED-SECRET",
        summary="Credential older than the rotation window",
        remediation=(
            "Rotate the credential. The export stores only the latest rotation time, so this "
            "credential is older than the window even if it was rotated once. Move the workload "
            "to a short-lived credential where the platform allows it."
        ),
        owasp=("NHI7:2025",),
        cwe=(),
        nist=("IA-5",),
    ),
    "NHI-PASSWORD-NEVER-EXPIRES": RuleInfo(
        id="NHI-PASSWORD-NEVER-EXPIRES",
        summary="Password or client secret is set not to expire",
        remediation=(
            "Turn on expiration for the account password, or replace the account with a managed "
            "credential that rotates. Shorten client secrets that remain valid well past the "
            "Entra portal maximum. A secret that does not expire stays valid after the people "
            "who handled it have left."
        ),
        owasp=("NHI7:2025",),
        cwe=("CWE-262",),
        nist=("IA-5",),
    ),
    "NHI-PRIVILEGED-GROUP": RuleInfo(
        id="NHI-PRIVILEGED-GROUP",
        summary="Non-human identity is a member of a privileged group or directory role",
        remediation=(
            "Remove the identity from the privileged group or directory role. If it must "
            "administer something, give it a narrower role and keep privileged administration "
            "on a separate account that a service does not use."
        ),
        owasp=("NHI5:2025",),
        cwe=("CWE-250",),
        nist=("AC-6",),
    ),
    "NHI-SPN-ON-PRIVILEGED": RuleInfo(
        id="NHI-SPN-ON-PRIVILEGED",
        summary="Privileged account has a service principal name",
        remediation=(
            "Remove the service principal name from the privileged account. Run the service as "
            "a dedicated account or a group managed service account that is not a member of a "
            "privileged group. Keep the privileged account for administration."
        ),
        owasp=("NHI5:2025",),
        cwe=("CWE-250",),
        nist=("AC-6",),
    ),
    "NHI-INTERACTIVE-SERVICE-ACCOUNT": RuleInfo(
        id="NHI-INTERACTIVE-SERVICE-ACCOUNT",
        summary="Service account is not restricted to non-interactive logon",
        remediation=(
            "Set LogonWorkstations to the hosts that run the service, and deny interactive and "
            "Remote Desktop logon for the account in the user-rights policy that applies to "
            "those hosts. Prefer a group managed service account, which is not used for "
            "interactive logon."
        ),
        owasp=("NHI10:2025",),
        cwe=("CWE-250",),
        nist=("AC-6",),
    ),
    "NHI-OWNERLESS": RuleInfo(
        id="NHI-OWNERLESS",
        summary="In-scope identity has no recorded owner",
        remediation=(
            "Assign an owner before the next review: managedBy in Active Directory, an Owner "
            "tag on the IAM user or role, or an owner on the Entra service principal."
        ),
        owasp=(),
        cwe=(),
        nist=("AC-2",),
    ),
    "NHI-OVERBROAD-PERMISSION": RuleInfo(
        id="NHI-OVERBROAD-PERMISSION",
        summary="Cloud identity has an unbounded or admin-equivalent permission",
        remediation=(
            "Replace AdministratorAccess, IAMFullAccess, PowerUserAccess, wildcard Allow "
            "statements, and the directory-wide Microsoft Graph application permissions listed "
            "by this tool with permissions limited to the actions and resources the workload "
            "uses. Delete active access keys on the AWS account root."
        ),
        owasp=("NHI5:2025",),
        cwe=("CWE-250",),
        nist=("AC-6",),
    ),
}

RULE_ORDER: tuple[str, ...] = tuple(RULES)
