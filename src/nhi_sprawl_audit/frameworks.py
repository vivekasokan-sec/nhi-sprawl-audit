"""Framework identifiers checked against public sources on 2026-12-15.

Only IDs confirmed on those pages are stored here. Rules must not invent new ones.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ExternalId:
    id: str
    title: str
    source: str


# Parent page lists the four sub-techniques. Fetched 2026-12-15.
# https://attack.mitre.org/techniques/T1078/
# https://attack.mitre.org/techniques/T1078/004/
# https://attack.mitre.org/techniques/T1558/003/
ATTACK: dict[str, ExternalId] = {
    "T1078": ExternalId(
        "T1078",
        "Valid Accounts",
        "https://attack.mitre.org/techniques/T1078/",
    ),
    "T1078.002": ExternalId(
        "T1078.002",
        "Valid Accounts: Domain Accounts",
        "https://attack.mitre.org/techniques/T1078/002/",
    ),
    "T1078.004": ExternalId(
        "T1078.004",
        "Valid Accounts: Cloud Accounts",
        "https://attack.mitre.org/techniques/T1078/004/",
    ),
    "T1558.003": ExternalId(
        "T1558.003",
        "Steal or Forge Kerberos Tickets: Kerberoasting",
        "https://attack.mitre.org/techniques/T1558/003/",
    ),
}

# https://owasp.github.io/www-project-non-human-identities-top-10/2025/top-10-2025/
OWASP_NHI: dict[str, ExternalId] = {
    "NHI1:2025": ExternalId(
        "NHI1:2025",
        "Improper Offboarding",
        "https://owasp.github.io/www-project-non-human-identities-top-10/2025/top-10-2025/",
    ),
    "NHI5:2025": ExternalId(
        "NHI5:2025",
        "Overprivileged NHI",
        "https://owasp.github.io/www-project-non-human-identities-top-10/2025/top-10-2025/",
    ),
    "NHI7:2025": ExternalId(
        "NHI7:2025",
        "Long-Lived Secrets",
        "https://owasp.github.io/www-project-non-human-identities-top-10/2025/top-10-2025/",
    ),
    "NHI10:2025": ExternalId(
        "NHI10:2025",
        "Human Use of NHI",
        "https://owasp.github.io/www-project-non-human-identities-top-10/2025/top-10-2025/",
    ),
}

# CWE-262 and CWE-250 are Vulnerability Mapping: ALLOWED as of CWE 5.0.
# CWE-263 and CWE-269 are discouraged and are intentionally not used.
CWE: dict[str, ExternalId] = {
    "CWE-250": ExternalId(
        "CWE-250",
        "Execution with Unnecessary Privileges",
        "https://cwe.mitre.org/data/definitions/250.html",
    ),
    "CWE-262": ExternalId(
        "CWE-262",
        "Not Using Password Aging",
        "https://cwe.mitre.org/data/definitions/262.html",
    ),
}

# NIST SP 800-53 Rev. 5, https://doi.org/10.6028/NIST.SP.800-53r5
NIST: dict[str, ExternalId] = {
    "AC-2": ExternalId(
        "AC-2",
        "Account Management",
        "https://doi.org/10.6028/NIST.SP.800-53r5",
    ),
    "AC-2(3)": ExternalId(
        "AC-2(3)",
        "Account Management | Disable Accounts",
        "https://doi.org/10.6028/NIST.SP.800-53r5",
    ),
    "AC-6": ExternalId(
        "AC-6",
        "Least Privilege",
        "https://doi.org/10.6028/NIST.SP.800-53r5",
    ),
    "IA-5": ExternalId(
        "IA-5",
        "Authenticator Management",
        "https://doi.org/10.6028/NIST.SP.800-53r5",
    ),
}


def attack_for(rule_id: str, platform: str) -> tuple[str, ...]:
    """Technique IDs for the behavior this condition enables, not a detection of it."""

    if rule_id == "NHI-OWNERLESS":
        return ()
    if rule_id == "NHI-SPN-ON-PRIVILEGED":
        return ("T1558.003", "T1078.002")
    if platform == "ad":
        return ("T1078.002",)
    return ("T1078.004",)
