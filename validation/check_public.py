"""Download public AWS policy documents and Microsoft docs, then score them.

Nothing downloaded here is written into the repository. The AWS files come from
the MAMIP mirror (GPL-3.0) of AWS managed policies and are used only as input
to this run. Microsoft Graph and Entra pages are read to confirm the ids and
property names this tool already lists.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from nhi_sprawl_audit.constants import (
    ENTRA_PRIVILEGED_ROLES,
    GRAPH_APPLICATION_PERMISSIONS,
)

MAMIP = "https://raw.githubusercontent.com/z0ph/MAMIP/master/policies"
GRAPH_PERMISSIONS = "https://learn.microsoft.com/en-us/graph/permissions-reference"
ENTRA_ROLES = (
    "https://learn.microsoft.com/en-us/entra/identity/"
    "role-based-access-control/permissions-reference"
)
SERVICE_PRINCIPAL = (
    "https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipal?view=graph-rest-1.0"
)
SIGNIN = (
    "https://learn.microsoft.com/en-us/graph/api/resources/"
    "serviceprincipalsigninactivity?view=graph-rest-beta"
)

# Published on the Graph permissions page. This is the delegated id.
# The application id is the one in GRAPH_APPLICATION_PERMISSIONS.
DELEGATED_DIRECTORY_READWRITE_ALL = "c5366453-9fb0-48a5-a156-24f0c49a4b84"
GLOBAL_READER = "f2ef992c-3afb-46b9-b7cf-a126ee74c451"

POLICIES = ("AdministratorAccess", "IAMFullAccess", "PowerUserAccess")
INLINE_SEVERITY = {
    "AdministratorAccess": "critical",
    "IAMFullAccess": "high",
    # The published document uses NotAction on Resource *, which the statement
    # rule scores high. The managed-ARN table scores the same policy medium.
    "PowerUserAccess": "high",
}
ARN_SEVERITY = {
    "AdministratorAccess": "critical",
    "IAMFullAccess": "high",
    "PowerUserAccess": "medium",
}
SP_PROPERTIES = (
    "appId",
    "passwordCredentials",
    "keyCredentials",
    "accountEnabled",
    "servicePrincipalType",
    "owners",
    "appRoleAssignments",
)


def _get(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "nhi-sprawl-audit-verify"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode("utf-8")


def _policy_documents() -> dict[str, dict[str, object]]:
    documents: dict[str, dict[str, object]] = {}
    for name in POLICIES:
        payload = json.loads(_get(f"{MAMIP}/{name}"))
        document = payload["PolicyVersion"]["Document"]
        if not isinstance(document, dict):
            raise SystemExit(f"{name}: PolicyVersion.Document is not an object")
        documents[name] = document
    return documents


def _role(
    name: str,
    *,
    inline: dict[str, object] | None,
    policy_arn: str | None,
) -> dict[str, object]:
    body: dict[str, object] = {
        "Path": "/",
        "RoleName": name,
        "RoleId": "AROAEXAMPLE000000001",
        "Arn": f"arn:aws:iam::123456789012:role/{name}",
        "CreateDate": "2026-12-01T00:00:00Z",
        "RoleLastUsed": {"LastUsedDate": "2026-12-10T00:00:00Z", "Region": "us-east-1"},
        "Tags": [{"Key": "Owner", "Value": "Vivek A"}],
    }
    if inline is not None:
        body["RolePolicyList"] = [{"PolicyName": name, "PolicyDocument": inline}]
        body["AttachedManagedPolicies"] = []
    else:
        body["RolePolicyList"] = []
        body["AttachedManagedPolicies"] = [{"PolicyName": name, "PolicyArn": policy_arn}]
    return body


def _score(documents: dict[str, dict[str, object]]) -> list[tuple[str, str, str]]:
    roles: list[dict[str, object]] = []
    for name, document in documents.items():
        roles.append(_role(f"viveka-{name.lower()}-doc", inline=document, policy_arn=None))
        roles.append(
            _role(
                f"viveka-{name.lower()}-arn",
                inline=None,
                policy_arn=f"arn:aws:iam::aws:policy/{name}",
            )
        )
    payload = {"AccountAlias": "viveka-lab", "RoleDetailList": roles, "UserDetailList": []}
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        path = root / "authorization-details.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        out = root / "out"
        completed = subprocess.run(
            [
                "python3",
                "-m",
                "nhi_sprawl_audit",
                "audit",
                "--aws-authorization-details",
                str(path),
                "--reference-time",
                "2026-12-15T00:00:00Z",
                "--format",
                "json",
                "--output-dir",
                str(out),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            raise SystemExit(completed.stderr or completed.stdout)
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    by_name: dict[str, list[dict[str, object]]] = {}
    for finding in report["findings"]:
        by_name.setdefault(str(finding["display_name"]), []).append(finding)
    rows: list[tuple[str, str, str]] = []
    for name, findings in sorted(by_name.items()):
        if len(findings) != 1 or findings[0]["rule_id"] != "NHI-OVERBROAD-PERMISSION":
            raise SystemExit(f"{name}: unexpected findings {findings}")
        kind = "aws_inline" if name.endswith("-doc") else "aws_arn"
        rows.append((kind, name, str(findings[0]["severity"])))
    return rows


def _expect(rows: list[tuple[str, str, str]]) -> None:
    expected: dict[str, str] = {}
    for name, severity in INLINE_SEVERITY.items():
        expected[f"viveka-{name.lower()}-doc"] = severity
    for name, severity in ARN_SEVERITY.items():
        expected[f"viveka-{name.lower()}-arn"] = severity
    got = {name: severity for _kind, name, severity in rows}
    if got != expected:
        raise SystemExit(f"policy severities changed: {got}")


def _pages() -> None:
    graph = _get(GRAPH_PERMISSIONS).lower()
    entra = _get(ENTRA_ROLES).lower()
    for permission_id in GRAPH_APPLICATION_PERMISSIONS:
        if permission_id not in graph:
            raise SystemExit(f"Graph permissions page is missing {permission_id}")
    if DELEGATED_DIRECTORY_READWRITE_ALL not in graph:
        raise SystemExit(
            "Graph permissions page is missing the delegated Directory.ReadWrite.All id"
        )
    if DELEGATED_DIRECTORY_READWRITE_ALL in GRAPH_APPLICATION_PERMISSIONS:
        raise SystemExit("delegated Directory.ReadWrite.All was added to the flagged set")
    for role_id in ENTRA_PRIVILEGED_ROLES:
        if role_id not in entra:
            raise SystemExit(f"Entra roles page is missing {role_id}")
    if GLOBAL_READER not in entra:
        raise SystemExit("Entra roles page is missing Global Reader")
    if GLOBAL_READER in ENTRA_PRIVILEGED_ROLES:
        raise SystemExit("Global Reader was added to the flagged role set")
    principal = _get(SERVICE_PRINCIPAL)
    missing = [name for name in SP_PROPERTIES if name not in principal]
    if missing:
        raise SystemExit(f"servicePrincipal page is missing {missing}")
    signin = _get(SIGNIN)
    if "appId" not in signin or "lastSignIn" not in signin:
        raise SystemExit("servicePrincipalSignInActivity page did not mention appId and lastSignIn")


def main() -> None:
    documents = _policy_documents()
    rows = _score(documents)
    _expect(rows)
    _pages()
    for kind, name, severity in rows:
        print(f"{kind} {name} {severity}")
    print("graph_permissions ok")
    print("entra_roles ok")
    print("service_principal_properties ok")


if __name__ == "__main__":
    main()
