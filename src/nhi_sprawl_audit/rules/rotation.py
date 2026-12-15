"""Never-rotated versus long-lived credentials.

Never-rotated means the only rotation timestamp is within the creation skew of
the identity's creation time, and that timestamp is older than the rotation
window. A later timestamp that is still old is long-lived: AWS, AD, and Graph
do not keep a rotation count, so a credential created after the identity and
never touched again cannot be distinguished from one that was rotated once.
"""

from __future__ import annotations

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import Credential, Finding, Identity
from nhi_sprawl_audit.rules.support import bump, make_finding
from nhi_sprawl_audit.timeparse import iso

_ROTATING_KINDS = frozenset(
    {"password", "access_key", "signing_certificate", "password_credential", "key_credential"}
)


def rotation_findings(identity: Identity, config: AuditConfig) -> list[Finding]:
    if identity.kind in {"gmsa", "smsa"}:
        return []
    findings: list[Finding] = []
    for credential in identity.credentials:
        finding = _one(identity, credential, config)
        if finding is not None:
            findings.append(finding)
    return findings


def _one(identity: Identity, credential: Credential, config: AuditConfig) -> Finding | None:
    if credential.kind not in _ROTATING_KINDS or not _live(credential, config):
        return None
    if credential.never_set:
        if identity.created is None:
            return None
        if config.reference_time - identity.created <= config.rotation_after:
            return None
        evidence = (
            f"{identity.display_name} {credential.slot} has pwdLastSet 0 or an empty "
            f"password last-set time, and the account was created {iso(identity.created)}."
        )
        return make_finding(
            identity,
            "NHI-NEVER-ROTATED",
            bump("medium", identity),
            evidence,
            credential.slot,
        )
    if credential.rotated_at is None:
        return None
    age = config.reference_time - credential.rotated_at
    if age <= config.rotation_after:
        return None
    created = identity.created
    never = created is not None and abs(credential.rotated_at - created) <= config.creation_skew
    if never:
        evidence = (
            f"{identity.display_name} {credential.slot} was last set {iso(credential.rotated_at)}, "
            f"within {int(config.creation_skew.total_seconds() // 3600)} hours of identity "
            f"creation {iso(created)}, and is older than {config.rotation_days} days."
        )
        return make_finding(
            identity,
            "NHI-NEVER-ROTATED",
            bump("medium", identity),
            evidence,
            credential.slot,
        )
    evidence = (
        f"{identity.display_name} {credential.slot} was last set {iso(credential.rotated_at)}, "
        f"which is more than {config.rotation_days} days before {iso(config.reference_time)}. "
        "The export does not show whether that timestamp was a creation or a rotation."
    )
    return make_finding(
        identity,
        "NHI-LONG-LIVED-SECRET",
        bump("low", identity),
        evidence,
        credential.slot,
    )


def _live(credential: Credential, config: AuditConfig) -> bool:
    if not credential.active:
        return False
    if credential.expires_at is not None and credential.expires_at <= config.reference_time:
        return False
    return True
