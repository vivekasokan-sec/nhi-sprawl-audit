"""Passwords and client secrets that do not expire.

AD uses the PasswordNeverExpires / DONT_EXPIRE_PASSWORD flag. IAM uses
password_next_rotation = not_supported on a user that has a password. The root
user is not scored: IAM documents that value as always not_supported for root.
Entra client secrets use endDateTime. A year of 2099 or later, or a lifetime
longer than --max-secret-lifetime-days (default 730, the portal maximum), is
treated as not expiring. Certificate keyCredentials are not scored here.
"""

from __future__ import annotations

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import Credential, Finding, Identity
from nhi_sprawl_audit.rules.support import bump, make_finding
from nhi_sprawl_audit.timeparse import iso


def expiry_findings(identity: Identity, config: AuditConfig) -> list[Finding]:
    if identity.kind in {"gmsa", "smsa", "aws_root"}:
        return []
    findings: list[Finding] = []
    for credential in identity.credentials:
        if not credential.active:
            continue
        if credential.expires_at is not None and credential.expires_at <= config.reference_time:
            continue
        if credential.kind == "password" and credential.never_expires is True:
            findings.append(
                _finding(identity, credential, _password_evidence(identity, credential))
            )
        elif credential.kind == "password_credential" and _entra_never(credential, config):
            findings.append(
                _finding(identity, credential, _entra_evidence(identity, credential, config))
            )
    return findings


def _finding(identity: Identity, credential: Credential, evidence: str) -> Finding:
    return make_finding(
        identity,
        "NHI-PASSWORD-NEVER-EXPIRES",
        bump("medium", identity),
        evidence,
        credential.slot,
    )


def _password_evidence(identity: Identity, credential: Credential) -> str:
    if identity.platform == "aws":
        return (
            f"{identity.display_name} has a console password and password_next_rotation is "
            "not_supported, which is what the credential report shows when the account "
            "password policy does not require rotation."
        )
    return (
        f"{identity.display_name} has PasswordNeverExpires set, or userAccountControl "
        "includes DONT_EXPIRE_PASSWORD (0x10000)."
    )


def _entra_never(credential: Credential, config: AuditConfig) -> bool:
    expires = credential.expires_at
    if expires is None:
        return False
    if expires.year >= 2099:
        return True
    if credential.rotated_at is None:
        return False
    return expires - credential.rotated_at > config.max_lifetime


def _entra_evidence(identity: Identity, credential: Credential, config: AuditConfig) -> str:
    return (
        f"{identity.display_name} {credential.slot} starts {iso(credential.rotated_at)} and "
        f"ends {iso(credential.expires_at)}. That is a sentinel expiry (year >= 2099) or a "
        f"lifetime longer than {config.max_secret_lifetime_days} days."
    )
