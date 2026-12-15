"""Packaging and import boundaries."""

import ast
from pathlib import Path

from nhi_sprawl_audit import __version__
from nhi_sprawl_audit.catalog import RULES
from nhi_sprawl_audit.frameworks import ATTACK, CWE, NIST, OWASP_NHI, attack_for

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
BANNED_MODULES = ("boto3", "requests", "msal", "httpx", "aiohttp", "urllib.request", "socket")


def _imports(tree: ast.AST) -> list[str]:
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append(node.module)
    return found


def test_library_does_not_import_network_clients() -> None:
    offenders: list[str] = []
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for name in _imports(tree):
            if any(name == banned or name.startswith(banned + ".") for banned in BANNED_MODULES):
                offenders.append(f"{path}: {name}")
    assert offenders == []


def test_framework_ids_are_the_verified_set() -> None:
    for rule in RULES.values():
        for item in rule.owasp:
            assert item in OWASP_NHI
        for item in rule.cwe:
            assert item in CWE
        for item in rule.nist:
            assert item in NIST
        for platform in ("ad", "aws", "entra"):
            for item in attack_for(rule.id, platform):
                assert item in ATTACK
    assert "T1078.001" not in ATTACK
    assert "T1078.003" not in ATTACK
    assert "CWE-263" not in CWE
    assert "CWE-269" not in CWE
    assert "CWE-798" not in CWE
    assert attack_for("NHI-OWNERLESS", "ad") == ()
    assert attack_for("NHI-SPN-ON-PRIVILEGED", "ad") == ("T1558.003", "T1078.002")
    assert attack_for("NHI-STALE-UNUSED", "entra") == ("T1078.004",)


def test_project_files_and_readme_lock_the_measurement() -> None:
    assert __version__ == "0.1.0"
    for name in ("LICENSE", "SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md", "README.md"):
        assert (ROOT / name).is_file(), name
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "Vivek Asokan" in readme
    assert "nhi-sprawl-audit evaluate --samples samples" in readme
    assert "detection_rate=1.0000" in readme
    assert "false_positive_rate=0.0000" in readme
    assert "labelled_positives=32" in readme
    assert "labelled_negatives=45" in readme
    assert "authorized to assess" in readme
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in license_text
    assert "Vivek Asokan" in license_text
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "0.1.0" in changelog
    assert "2026-12-15" in changelog
