"""Timestamps that actually appear in AD, IAM, and Graph exports."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from nhi_sprawl_audit.errors import ParseError

_FILETIME_EPOCH_OFFSET = 11_644_473_600
_GENERALIZED = re.compile(r"^(\d{14})(?:\.(\d+))?Z$")
_NAIVE_FORMATS = (
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y",
)

# Credential-report and Graph placeholders. Callers decide what each one means.
SENTINELS = frozenset({"n/a", "no_information", "not_supported", "none", "null", "never"})


def iso(value: datetime | None) -> str:
    if value is None:
        return "unknown"
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def is_sentinel(value: str) -> bool:
    return value.strip().casefold() in SENTINELS


def parse_time(value: str, *, path: Path | None = None, line: int | None = None) -> datetime | None:
    """Parse an export timestamp.

    Empty is missing. ``N/A`` / ``no_information`` / ``not_supported`` are not
    timestamps; callers must handle those before calling this. Digits of 16 or
    more characters are Windows FILETIME values (pwdLastSet, lastLogonTimestamp).
    ``YYYYMMDDHHMMSS.0Z`` is LDAP generalized time.
    """

    text = value.strip()
    if text == "":
        return None
    if is_sentinel(text):
        raise ParseError(
            f"timestamp placeholder {text!r} was passed to the time parser",
            path,
            line,
        )
    if text.isdigit() and len(text) >= 16:
        return _filetime(text, path, line)
    if text.isdigit() and text == "0":
        return None
    generalized = _GENERALIZED.fullmatch(text)
    if generalized:
        return _generalized(generalized.group(1), path, line)
    iso_text = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        return ensure_utc(datetime.fromisoformat(iso_text))
    except ValueError:
        pass
    for fmt in _NAIVE_FORMATS:
        try:
            return ensure_utc(datetime.strptime(text, fmt))
        except ValueError:
            continue
    raise ParseError(f"unrecognized timestamp {text!r}", path, line)


def _filetime(text: str, path: Path | None, line: int | None) -> datetime | None:
    raw = int(text)
    if raw == 0:
        return None
    seconds = raw / 10_000_000 - _FILETIME_EPOCH_OFFSET
    if seconds < 0 or seconds > 4_102_444_800:
        raise ParseError(f"FILETIME {text} is outside 1970-2100", path, line)
    return datetime.fromtimestamp(seconds, tz=UTC)


def _generalized(digits: str, path: Path | None, line: int | None) -> datetime:
    try:
        parsed = datetime.strptime(digits, "%Y%m%d%H%M%S")
    except ValueError as exc:
        raise ParseError(f"invalid LDAP generalized time {digits}", path, line) from exc
    return parsed.replace(tzinfo=UTC)
