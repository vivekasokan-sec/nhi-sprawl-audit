"""Shared report helpers."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

from nhi_sprawl_audit.models import Finding, Identity


def artifact_uri(source: str) -> str:
    first = source.split("; ", 1)[0]
    if first == "":
        return "export"
    path = Path(first)
    try:
        relative = path.resolve().relative_to(Path.cwd().resolve())
        text = relative.as_posix()
    except ValueError:
        text = path.name
    return quote(text, safe="/")


def owner_text(identity: Identity) -> str:
    if identity.owner_state == "present" and identity.owner:
        return identity.owner
    return identity.owner_state


def highest(findings: list[Finding]) -> str:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    if not findings:
        return ""
    return min(findings, key=lambda item: order[item.severity]).severity


def cell(value: object) -> str:
    """Quote spreadsheet formula prefixes, including a leading tab or carriage return.

    OWASP CSV-injection guidance treats ``=``, ``+``, ``-``, ``@``, tab, and
    carriage return as formula starters. A leading space is stripped only for
    the check, because some spreadsheet programs trim it before evaluating.
    """
    text = "" if value is None else str(value)
    probe = text.lstrip(" \t")
    if text[:1] in {"\r", "\n"} or probe[:1] in {"=", "+", "-", "@"}:
        return "'" + text
    return text
