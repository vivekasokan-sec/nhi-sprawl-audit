"""Stale or never-used identities and credentials."""

from __future__ import annotations

from datetime import datetime

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import Finding, Identity
from nhi_sprawl_audit.rules.support import bump, make_finding
from nhi_sprawl_audit.timeparse import iso


def stale_findings(identity: Identity, config: AuditConfig) -> list[Finding]:
    if identity.enabled is False:
        return []
    if identity.platform == "aws" and identity.kind in {"iam_user", "aws_root"}:
        return _stale_credentials(identity, config)
    return _stale_identity(identity, config)


def _stale_identity(identity: Identity, config: AuditConfig) -> list[Finding]:
    anchor = identity.created
    if not _is_stale(identity.last_used, identity.usage, anchor, config):
        return []
    evidence = _evidence(
        identity.display_name,
        "identity",
        identity.last_used,
        identity.usage,
        anchor,
        config,
        identity.usage_note,
    )
    return [make_finding(identity, "NHI-STALE-UNUSED", bump("medium", identity), evidence)]


def _stale_credentials(identity: Identity, config: AuditConfig) -> list[Finding]:
    findings: list[Finding] = []
    for credential in identity.credentials:
        if credential.kind not in {"password", "access_key"} or not credential.active:
            continue
        anchor = credential.rotated_at or identity.created
        if not _is_stale(credential.last_used, credential.usage, anchor, config):
            continue
        evidence = _evidence(
            identity.display_name,
            credential.slot,
            credential.last_used,
            credential.usage,
            anchor,
            config,
            credential.usage_note,
        )
        findings.append(
            make_finding(
                identity,
                "NHI-STALE-UNUSED",
                bump("medium", identity),
                evidence,
                credential.slot,
            )
        )
    return findings


def _is_stale(
    last_used: datetime | None,
    usage: str,
    anchor: datetime | None,
    config: AuditConfig,
) -> bool:
    if usage == "timestamp" and last_used is not None:
        return config.reference_time - last_used > config.stale_after
    if usage == "never" and anchor is not None:
        return config.reference_time - anchor > config.stale_after
    return False


def _evidence(
    name: str,
    slot: str,
    last_used: datetime | None,
    usage: str,
    anchor: datetime | None,
    config: AuditConfig,
    note: str,
) -> str:
    if usage == "timestamp":
        text = (
            f"{name} {slot} last used {iso(last_used)}, which is more than "
            f"{config.stale_days} days before {iso(config.reference_time)}."
        )
    else:
        text = (
            f"{name} {slot} has no recorded use and was created or last rotated "
            f"{iso(anchor)}, more than {config.stale_days} days before "
            f"{iso(config.reference_time)}."
        )
    if note:
        text = f"{text} {note}"
    return text
