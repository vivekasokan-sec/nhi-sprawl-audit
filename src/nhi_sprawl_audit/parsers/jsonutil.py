"""Small JSON and string helpers shared by the parsers."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

from nhi_sprawl_audit.errors import ParseError


def load_json(path: Path) -> object:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ParseError(f"cannot read file: {exc.strerror}", path) from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid JSON: {exc.msg}", path, exc.lineno) from exc


def as_dict(value: object, path: Path, what: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ParseError(f"{what} must be a JSON object", path)
    out: dict[str, object] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise ParseError(f"{what} has a non-string property name", path)
        out[key] = item
    return out


def as_object_list(value: object, path: Path, what: str) -> list[dict[str, object]]:
    if not isinstance(value, list):
        raise ParseError(f"{what} must be a JSON array", path)
    items: list[dict[str, object]] = []
    for index, item in enumerate(value):
        items.append(as_dict(item, path, f"{what}[{index}]"))
    return items


def string_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        found: list[str] = []
        for item in value:
            if isinstance(item, str):
                found.append(item)
        return found
    return []


def as_str(value: object) -> str:
    if isinstance(value, str):
        return value
    return ""


def parse_policy_document(value: object, path: Path, what: str) -> dict[str, object]:
    """Accept a CLI-decoded policy object or the URL-encoded JSON string the API returns."""

    if isinstance(value, dict):
        return as_dict(value, path, what)
    if isinstance(value, str):
        text = unquote(value)
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ParseError(f"{what} is not a policy document: {exc.msg}", path) from exc
        return as_dict(parsed, path, what)
    raise ParseError(f"{what} is not a policy document", path)


def cn_from_dn(value: str) -> str:
    """Return the CN of the first RDN, or the whole string when it is not a DN."""

    text = value.strip()
    if text == "":
        return ""
    if "=" not in text:
        return text
    chars: list[str] = []
    escaped = False
    for char in text:
        if escaped:
            chars.append(char)
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == ",":
            break
        chars.append(char)
    first = "".join(chars).strip()
    if first[:3].casefold() == "cn=":
        return first[3:].strip()
    return first


def split_multi(value: str) -> list[str]:
    """Split a PowerShell-joined multi-value cell.

    Distinguished names contain commas, so the separator is ';' or '|'.
    """

    text = value.strip()
    if text == "":
        return []
    separator = ";" if ";" in text else "|" if "|" in text else ""
    if separator == "":
        return [text]
    return [part.strip() for part in text.split(separator) if part.strip()]


def parse_bool(value: str) -> bool | None:
    text = value.strip().casefold()
    if text in {"true", "yes", "1", "enabled"}:
        return True
    if text in {"false", "no", "0", "disabled"}:
        return False
    if text == "":
        return None
    return None
