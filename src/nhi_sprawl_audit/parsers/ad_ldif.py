"""LDIF content exports (ldifde / RFC 2849), limited to entries and folded lines.

``dn:`` records separated by a blank line. Values folded with a leading space are
joined. ``attr::`` is base64. Binary values that are not UTF-8 (objectSid) are
skipped. An attribute that appears on any entry and is missing on another is
treated as empty; an attribute that appears nowhere is unknown, so a partial
export does not mark every account unused or ownerless.
"""

from __future__ import annotations

import base64
from datetime import datetime
from pathlib import Path

from nhi_sprawl_audit.constants import (
    UAC_ACCOUNTDISABLE,
    UAC_DONT_EXPIRE_PASSWORD,
    UAC_SERVER_TRUST,
    UAC_SMARTCARD_REQUIRED,
    UAC_WORKSTATION_TRUST,
)
from nhi_sprawl_audit.errors import ParseError
from nhi_sprawl_audit.models import Credential, Identity, Membership
from nhi_sprawl_audit.parsers.jsonutil import cn_from_dn
from nhi_sprawl_audit.timeparse import parse_time

_TRACKED = (
    "lastlogontimestamp",
    "managedby",
    "userworkstations",
    "pwdlastset",
    "useraccountcontrol",
    "serviceprincipalname",
    "memberof",
    "whencreated",
    "samaccountname",
)


def parse_ad_ldif(path: Path) -> tuple[list[Identity], list[str]]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ParseError(f"cannot read file: {exc.strerror}", path) from exc
    entries = _entries(text, path)
    seen: set[str] = set()
    for entry in entries:
        seen.update(entry.attributes)
    warnings: list[str] = []
    identities = [_identity(entry, seen, path) for entry in entries if not _is_schema_noise(entry)]
    return identities, warnings


class _Entry:
    def __init__(self, line: int, dn: str) -> None:
        self.line = line
        self.dn = dn
        self.attributes: dict[str, list[str]] = {}

    def add(self, name: str, value: str) -> None:
        self.attributes.setdefault(name, []).append(value)

    def first(self, name: str) -> str | None:
        values = self.attributes.get(name)
        if not values:
            return None
        return values[0]

    def all(self, name: str) -> list[str]:
        return list(self.attributes.get(name, []))


def _entries(text: str, path: Path) -> list[_Entry]:
    logical: list[tuple[int, str]] = []
    for line_no, raw in enumerate(text.splitlines(), start=1):
        if raw.startswith(" ") and logical:
            prev_no, prev = logical[-1]
            logical[-1] = (prev_no, prev + raw[1:])
            continue
        if raw.startswith("#"):
            continue
        logical.append((line_no, raw))

    entries: list[_Entry] = []
    current: _Entry | None = None
    for line_no, raw in logical:
        if raw.strip() == "":
            if current is not None:
                entries.append(current)
                current = None
            continue
        if raw.startswith("version:"):
            continue
        name, encoded, value = _split_attr(raw, path, line_no)
        # ldapsearch appends referral and result records after the entries.
        if current is None and name in {"ref", "search", "result"}:
            continue
        if name == "dn" and current is None:
            current = _Entry(line_no, value)
            continue
        if current is None:
            raise ParseError("LDIF attribute appears before dn", path, line_no)
        if encoded:
            decoded = _decode(value, path, line_no)
            if decoded is None:
                continue
            value = decoded
        if name == "dn":
            continue
        current.add(name, value)
    if current is not None:
        entries.append(current)
    return entries


def _split_attr(raw: str, path: Path, line: int) -> tuple[str, bool, str]:
    if "::" in raw:
        name, value = raw.split("::", 1)
        return name.strip().casefold(), True, value.strip()
    if ":" not in raw:
        raise ParseError(f"LDIF line has no attribute separator: {raw[:80]!r}", path, line)
    name, value = raw.split(":", 1)
    return name.strip().casefold(), False, value.lstrip()


def _decode(value: str, path: Path, line: int) -> str | None:
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except ValueError as exc:
        # ValueError is what the stdlib raises for bad base64 in 3.11+.
        raise ParseError("LDIF base64 value cannot be decoded", path, line) from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _is_schema_noise(entry: _Entry) -> bool:
    return entry.first("samaccountname") is None and "useraccountcontrol" not in entry.attributes


def _identity(entry: _Entry, seen: set[str], path: Path) -> Identity:
    sam = entry.first("samaccountname")
    if sam is None or sam.strip() == "":
        raise ParseError("LDIF entry has no sAMAccountName", path, entry.line)
    uac = _uac(entry, seen, path)
    classes = {item.casefold() for item in entry.all("objectclass")}
    kind = _kind(classes, uac)
    enabled = None if uac is None else (uac & UAC_ACCOUNTDISABLE) == 0
    created = _time_attr(entry, "whencreated", seen, path)
    pwd_raw = entry.first("pwdlastset") if "pwdlastset" in seen else None
    never_set = "pwdlastset" in seen and (pwd_raw is None or pwd_raw.strip() in {"", "0"})
    password_last_set: datetime | None = None
    if pwd_raw is not None and pwd_raw.strip() not in {"", "0"}:
        password_last_set = parse_time(pwd_raw, path=path, line=entry.line)
        never_set = False
    never_expires = None if uac is None else (uac & UAC_DONT_EXPIRE_PASSWORD) != 0
    smartcard = None if uac is None else (uac & UAC_SMARTCARD_REQUIRED) != 0
    if "lastlogontimestamp" not in seen:
        usage = "unknown"
        last_used = None
    else:
        raw_logon = entry.first("lastlogontimestamp")
        if raw_logon is None or raw_logon.strip() in {"", "0"}:
            usage = "never"
            last_used = None
        else:
            usage = "timestamp"
            last_used = parse_time(raw_logon, path=path, line=entry.line)
    if "userworkstations" not in seen:
        workstation_state = "unknown"
    elif not entry.first("userworkstations"):
        workstation_state = "unrestricted"
    else:
        workstation_state = "restricted"
    if "managedby" not in seen:
        owner = None
        owner_state = "unknown"
    else:
        managed = entry.first("managedby")
        if managed is None or managed.strip() == "":
            owner = None
            owner_state = "missing"
        else:
            owner = cn_from_dn(managed)
            owner_state = "present"
    identity = Identity(
        platform="ad",
        identity_id=sam.casefold(),
        display_name=entry.first("cn") or sam,
        kind=kind,
        enabled=enabled,
        created=created,
        last_used=last_used,
        usage=usage,  # type: ignore[arg-type]
        spns=entry.all("serviceprincipalname") if "serviceprincipalname" in seen else [],
        workstation_state=workstation_state,
        smartcard=smartcard,
        owner=owner,
        owner_state=owner_state,  # type: ignore[arg-type]
        source_file=str(path),
        source_line=entry.line,
    )
    if "memberof" in seen:
        for group in entry.all("memberof"):
            name = cn_from_dn(group)
            identity.memberships.append(Membership(name=name, kind="ad_group", identifier=name))
    if kind not in {"gmsa", "smsa"}:
        identity.credentials.append(
            Credential(
                slot="password",
                kind="password",
                active=True,
                rotated_at=password_last_set,
                last_used=None,
                usage="unknown",
                never_expires=never_expires,
                never_set=never_set,
            )
        )
    return identity


def _uac(entry: _Entry, seen: set[str], path: Path) -> int | None:
    if "useraccountcontrol" not in seen:
        return None
    raw = entry.first("useraccountcontrol")
    if raw is None or raw.strip() == "":
        return None
    try:
        return int(raw.strip(), 0)
    except ValueError as exc:
        raise ParseError(
            f"userAccountControl {raw!r} is not an integer",
            path,
            entry.line,
        ) from exc


def _time_attr(entry: _Entry, name: str, seen: set[str], path: Path) -> datetime | None:
    if name not in seen:
        return None
    raw = entry.first(name)
    if raw is None or raw.strip() == "":
        return None
    return parse_time(raw, path=path, line=entry.line)


def _kind(classes: set[str], uac: int | None) -> str:
    if "msds-groupmanagedserviceaccount" in classes:
        return "gmsa"
    if "msds-managedserviceaccount" in classes:
        return "smsa"
    if "computer" in classes:
        return "computer"
    if uac is not None and (uac & (UAC_WORKSTATION_TRUST | UAC_SERVER_TRUST)):
        return "computer"
    return "user"
