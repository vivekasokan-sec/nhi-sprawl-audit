"""Active Directory user and service-account CSV.

The column names are the ActiveDirectory PowerShell property names (and the LDAP
names ldifde would use). Multi-valued MemberOf and ServicePrincipalName must be
joined with ';' because a distinguished name already contains commas.
"""

from __future__ import annotations

import csv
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
from nhi_sprawl_audit.parsers.jsonutil import cn_from_dn, parse_bool, split_multi
from nhi_sprawl_audit.timeparse import is_sentinel, parse_time

_ALIASES = {
    "samaccountname": "sam",
    "sam": "sam",
    "distinguishedname": "dn",
    "name": "name",
    "enabled": "enabled",
    "objectclass": "object_class",
    "whencreated": "created",
    "passwordlastset": "password_last_set",
    "pwdlastset": "password_last_set",
    "passwordneverexpires": "password_never_expires",
    "lastlogondate": "last_logon",
    "lastlogontimestamp": "last_logon",
    "serviceprincipalname": "spn",
    "serviceprincipalnames": "spn",
    "memberof": "member_of",
    "useraccountcontrol": "uac",
    "smartcardlogonrequired": "smartcard",
    "logonworkstations": "workstations",
    "userworkstations": "workstations",
    "managedby": "managed_by",
    "admincount": "admin_count",
}


def parse_ad_csv(path: Path) -> tuple[list[Identity], list[str]]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ParseError(f"cannot read file: {exc.strerror}", path) from exc
    reader = csv.DictReader(text.splitlines())
    if reader.fieldnames is None:
        raise ParseError("CSV has no header row", path, 1)
    canonical, present = _header(list(reader.fieldnames), path)
    if "sam" not in present:
        raise ParseError(
            "CSV header has no SamAccountName or sAMAccountName column",
            path,
            1,
        )
    identities: list[Identity] = []
    warnings: list[str] = []
    for offset, raw in enumerate(reader, start=2):
        row = _canonicalize(raw, canonical)
        sam = row.get("sam", "").strip()
        if sam == "":
            raise ParseError("row has an empty account name", path, offset)
        identities.append(_identity(row, present, path, offset))
    return identities, warnings


def _header(fieldnames: list[str], path: Path) -> tuple[dict[str, str], set[str]]:
    canonical: dict[str, str] = {}
    present: set[str] = set()
    for name in fieldnames:
        if name is None or name.strip() == "":
            continue
        key = _ALIASES.get(name.strip().casefold())
        if key is None:
            continue
        canonical[name] = key
        present.add(key)
    if not canonical:
        raise ParseError("CSV header has no recognized Active Directory columns", path, 1)
    return canonical, present


def _canonicalize(raw: dict[str, str | None], canonical: dict[str, str]) -> dict[str, str]:
    row: dict[str, str] = {}
    for original, key in canonical.items():
        value = raw.get(original)
        row[key] = "" if value is None else value.strip()
    return row


def _identity(row: dict[str, str], present: set[str], path: Path, line: int) -> Identity:
    uac = _uac(row.get("uac", ""), path, line) if "uac" in present and row.get("uac") else None
    enabled = parse_bool(row["enabled"]) if "enabled" in present else None
    if enabled is None and uac is not None:
        enabled = (uac & UAC_ACCOUNTDISABLE) == 0
    object_class = row.get("object_class", "")
    kind = _kind(object_class, uac)
    created = _optional_time(row.get("created", ""), path, line) if "created" in present else None
    password_last_set = (
        _optional_time(row.get("password_last_set", ""), path, line, zero_is_unset=True)
        if "password_last_set" in present
        else None
    )
    never_set = "password_last_set" in present and row.get("password_last_set", "").strip() in {
        "0",
        "",
    }
    if row.get("password_last_set", "").strip() not in {"", "0"}:
        never_set = False
    never_expires = (
        parse_bool(row["password_never_expires"]) if "password_never_expires" in present else None
    )
    if never_expires is None and uac is not None:
        never_expires = (uac & UAC_DONT_EXPIRE_PASSWORD) != 0
    smartcard = parse_bool(row["smartcard"]) if "smartcard" in present else None
    if smartcard is None and uac is not None:
        smartcard = (uac & UAC_SMARTCARD_REQUIRED) != 0
    last_logon_raw = row.get("last_logon", "") if "last_logon" in present else ""
    if "last_logon" not in present:
        usage = "unknown"
        last_used = None
    elif last_logon_raw.strip() in {"", "0"} or is_sentinel(last_logon_raw):
        usage = "never"
        last_used = None
    else:
        usage = "timestamp"
        last_used = parse_time(last_logon_raw, path=path, line=line)
    if "workstations" not in present:
        workstation_state = "unknown"
    elif row.get("workstations", "").strip() == "":
        workstation_state = "unrestricted"
    else:
        workstation_state = "restricted"
    if "managed_by" not in present:
        owner_state = "unknown"
        owner = None
    elif row.get("managed_by", "").strip() == "":
        owner_state = "missing"
        owner = None
    else:
        owner_state = "present"
        owner = cn_from_dn(row["managed_by"])
    sam = row["sam"]
    identity = Identity(
        platform="ad",
        identity_id=sam.casefold(),
        display_name=row.get("name") or sam,
        kind=kind,
        enabled=enabled,
        created=created,
        last_used=last_used,
        usage=usage,  # type: ignore[arg-type]
        spns=split_multi(row.get("spn", "")),
        workstation_state=workstation_state,
        smartcard=smartcard,
        owner=owner,
        owner_state=owner_state,  # type: ignore[arg-type]
        source_file=str(path),
        source_line=line,
    )
    for group in split_multi(row.get("member_of", "")):
        identity.memberships.append(
            Membership(name=cn_from_dn(group), kind="ad_group", identifier=cn_from_dn(group))
        )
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
                never_set=never_set and "password_last_set" in present,
            )
        )
    return identity


def _kind(object_class: str, uac: int | None) -> str:
    classes = {part.strip().casefold() for part in split_multi(object_class.replace(",", ";"))}
    if "msds-groupmanagedserviceaccount" in classes:
        return "gmsa"
    if "msds-managedserviceaccount" in classes:
        return "smsa"
    if "computer" in classes:
        return "computer"
    if uac is not None and (uac & (UAC_WORKSTATION_TRUST | UAC_SERVER_TRUST)):
        return "computer"
    return "user"


def _uac(value: str, path: Path, line: int) -> int:
    text = value.strip()
    try:
        return int(text, 0)
    except ValueError as exc:
        raise ParseError(f"userAccountControl {text!r} is not an integer", path, line) from exc


def _optional_time(
    value: str,
    path: Path,
    line: int,
    *,
    zero_is_unset: bool = False,
) -> datetime | None:
    text = value.strip()
    if text == "" or is_sentinel(text):
        return None
    if zero_is_unset and text == "0":
        return None
    return parse_time(text, path=path, line=line)
