"""IAM credential report CSV from GetCredentialReport / the console download.

Column names and the meanings of ``N/A``, ``no_information``, and ``not_supported``
follow the IAM User Guide page "Generate credential reports for your AWS account".
The report is one row per IAM user, plus ``<root_account>``. Roles are not in it.
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path

from nhi_sprawl_audit.constants import CREDENTIAL_REPORT_COLUMNS
from nhi_sprawl_audit.errors import ParseError
from nhi_sprawl_audit.models import Credential, Identity
from nhi_sprawl_audit.timeparse import is_sentinel, parse_time

_KEY_NOTE = (
    "IAM uses N/A for an access key that was never used or was last used before "
    "22 April 2015, when last-used tracking began."
)
_PASSWORD_NOTE = (
    "IAM uses no_information when the password was never used or has no sign-in "
    "data after tracking began on 20 October 2014. Password use from 3 May 2018 "
    "22:50 PDT through 23 May 2018 14:08 PDT is missing from this field."
)


def parse_credential_report(path: Path) -> tuple[list[Identity], list[str]]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ParseError(f"cannot read file: {exc.strerror}", path) from exc
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        raise ParseError(
            "this file looks like JSON. v0.1 expects the CSV credential report "
            "(console download, or the decoded Content of GetCredentialReport)",
            path,
            1,
        )
    reader = csv.DictReader(text.splitlines())
    if reader.fieldnames is None:
        raise ParseError("credential report has no header row", path, 1)
    fields = {name.strip() for name in reader.fieldnames if name}
    missing = [name for name in CREDENTIAL_REPORT_COLUMNS if name not in fields]
    if missing:
        raise ParseError(
            "credential report is missing columns: " + ", ".join(missing),
            path,
            1,
        )
    has_extra = "additional_credentials_info" in fields
    identities: list[Identity] = []
    warnings: list[str] = []
    for line, raw in enumerate(reader, start=2):
        row = {key: (value or "").strip() for key, value in raw.items() if key}
        user = row.get("user", "")
        arn = row.get("arn", "")
        if user == "" or arn == "":
            raise ParseError("credential report row needs user and arn", path, line)
        identity, row_warnings = _identity(row, path, line, has_extra)
        identities.append(identity)
        warnings.extend(row_warnings)
    return identities, warnings


def _identity(
    row: dict[str, str],
    path: Path,
    line: int,
    has_extra: bool,
) -> tuple[Identity, list[str]]:
    warnings: list[str] = []
    created = parse_time(row["user_creation_time"], path=path, line=line)
    root = row["user"] == "<root_account>" or row["arn"].endswith(":root")
    identity = Identity(
        platform="aws",
        identity_id=row["arn"],
        display_name=row["user"],
        kind="aws_root" if root else "iam_user",
        enabled=True,
        created=created,
        source_file=str(path),
        source_line=line,
        owner_state="unknown",
    )
    password = _password(row, path, line, root)
    if password is not None:
        identity.credentials.append(password)
    for slot, prefix in (("access_key_1", "access_key_1"), ("access_key_2", "access_key_2")):
        key = _key(row, slot, prefix, path, line)
        if key is not None:
            identity.credentials.append(key)
    for slot, prefix in (("cert_1", "cert_1"), ("cert_2", "cert_2")):
        cert = _cert(row, slot, prefix, path, line)
        if cert is not None:
            identity.credentials.append(cert)
    _set_identity_usage(identity)
    if has_extra:
        extra = row.get("additional_credentials_info", "")
        if extra and not is_sentinel(extra) and extra != "0":
            warnings.append(
                f"{row['arn']}: additional_credentials_info={extra!r}. The credential "
                "report only describes two access keys and two signing certificates; "
                "further credentials are not visible to v0.1."
            )
    return identity, warnings


def _password(row: dict[str, str], path: Path, line: int, root: bool) -> Credential | None:
    enabled = row["password_enabled"].casefold()
    if enabled != "true" or root:
        return None
    last_changed_raw = row["password_last_changed"]
    rotated: datetime | None
    if is_sentinel(last_changed_raw):
        rotated = None
    else:
        rotated = parse_time(last_changed_raw, path=path, line=line)
    last_used_raw = row["password_last_used"]
    if is_sentinel(last_used_raw):
        if last_used_raw.casefold() == "no_information":
            usage = "never"
            note = _PASSWORD_NOTE
        else:
            usage = "unknown"
            note = ""
        last_used = None
    else:
        usage = "timestamp"
        note = ""
        last_used = parse_time(last_used_raw, path=path, line=line)
    next_rotation = row["password_next_rotation"]
    never_expires = next_rotation.casefold() == "not_supported"
    expires = None
    if not never_expires and not is_sentinel(next_rotation):
        expires = parse_time(next_rotation, path=path, line=line)
    return Credential(
        slot="password",
        kind="password",
        active=True,
        rotated_at=rotated,
        last_used=last_used,
        usage=usage,  # type: ignore[arg-type]
        expires_at=expires,
        never_expires=never_expires,
        usage_note=note,
    )


def _key(row: dict[str, str], slot: str, prefix: str, path: Path, line: int) -> Credential | None:
    if row[f"{prefix}_active"].casefold() != "true":
        return None
    rotated_raw = row[f"{prefix}_last_rotated"]
    used_raw = row[f"{prefix}_last_used_date"]
    rotated = None if is_sentinel(rotated_raw) else parse_time(rotated_raw, path=path, line=line)
    if is_sentinel(used_raw):
        usage = "never"
        last_used = None
        note = _KEY_NOTE
    else:
        usage = "timestamp"
        last_used = parse_time(used_raw, path=path, line=line)
        note = ""
    return Credential(
        slot=slot,
        kind="access_key",
        active=True,
        rotated_at=rotated,
        last_used=last_used,
        usage=usage,  # type: ignore[arg-type]
        usage_note=note,
    )


def _cert(row: dict[str, str], slot: str, prefix: str, path: Path, line: int) -> Credential | None:
    if row[f"{prefix}_active"].casefold() != "true":
        return None
    rotated_raw = row[f"{prefix}_last_rotated"]
    rotated = None if is_sentinel(rotated_raw) else parse_time(rotated_raw, path=path, line=line)
    return Credential(
        slot=slot,
        kind="signing_certificate",
        active=True,
        rotated_at=rotated,
        last_used=None,
        usage="unknown",
        usage_note="The credential report has no last-used time for signing certificates.",
    )


def _set_identity_usage(identity: Identity) -> None:
    dated = [cred.last_used for cred in identity.credentials if cred.last_used is not None]
    if dated:
        identity.last_used = max(dated)
        identity.usage = "timestamp"
        return
    if any(cred.usage == "never" for cred in identity.credentials):
        identity.usage = "never"
        return
    identity.usage = "unknown"
