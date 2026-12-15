"""Normalized identities. Parsers fill these; rules do not read raw exports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

Usage = Literal["timestamp", "never", "unknown"]
OwnerState = Literal["present", "missing", "unknown"]
Severity = Literal["critical", "high", "medium", "low"]

SEVERITY_SCORE: dict[Severity, int] = {
    "critical": 90,
    "high": 70,
    "medium": 50,
    "low": 30,
}
SEVERITY_ORDER: dict[Severity, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


@dataclass
class Credential:
    slot: str
    kind: str
    active: bool
    rotated_at: datetime | None
    last_used: datetime | None
    usage: Usage
    expires_at: datetime | None = None
    never_expires: bool | None = None
    never_set: bool = False
    usage_note: str = ""


@dataclass
class Grant:
    name: str
    kind: str
    severity: Severity
    tier: str
    detail: str


@dataclass
class Membership:
    name: str
    kind: str
    identifier: str
    tier: str = "none"


@dataclass
class Identity:
    platform: str
    identity_id: str
    display_name: str
    kind: str
    enabled: bool | None = None
    created: datetime | None = None
    last_used: datetime | None = None
    usage: Usage = "unknown"
    usage_note: str = ""
    spns: list[str] = field(default_factory=list)
    memberships: list[Membership] = field(default_factory=list)
    privileged_groups: list[str] = field(default_factory=list)
    privilege_tier: str = "none"
    workstation_state: str = "unknown"
    smartcard: bool | None = None
    owner: str | None = None
    owner_state: OwnerState = "unknown"
    credentials: list[Credential] = field(default_factory=list)
    grants: list[Grant] = field(default_factory=list)
    in_scope: bool = False
    scope_reason: str = ""
    app_id: str = ""
    source_file: str = ""
    source_line: int | None = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    risk_score: int
    platform: str
    identity_id: str
    display_name: str
    credential: str
    title: str
    evidence: str
    remediation: str
    owner: str | None
    attack: tuple[str, ...]
    owasp: tuple[str, ...]
    cwe: tuple[str, ...]
    nist: tuple[str, ...]
    source_file: str
    source_line: int | None
    rank: int = 0


@dataclass
class AuditResult:
    identities: list[Identity]
    excluded: list[Identity]
    findings: list[Finding]
    warnings: list[str]
    reference_time: datetime
    stale_days: int
    rotation_days: int
    max_secret_lifetime_days: int
