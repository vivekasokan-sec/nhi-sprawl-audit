"""Shared builders for parser and rule tests."""

from __future__ import annotations

import csv
import json
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.constants import CREDENTIAL_REPORT_COLUMNS
from nhi_sprawl_audit.load import load_all
from nhi_sprawl_audit.models import Finding, Identity
from nhi_sprawl_audit.rules.engine import run_rules

REFERENCE = datetime(2026, 12, 15, tzinfo=UTC)
ACCOUNT = "123456789012"
OWNER = "CN=Vivek A,OU=People,DC=viveka,DC=lab"

AD_FIELDS = [
    "SamAccountName",
    "Name",
    "Enabled",
    "ObjectClass",
    "WhenCreated",
    "PasswordLastSet",
    "PasswordNeverExpires",
    "LastLogonDate",
    "ServicePrincipalName",
    "MemberOf",
    "SmartcardLogonRequired",
    "LogonWorkstations",
    "ManagedBy",
    "userAccountControl",
    "AdminCount",
]


def audit(tmp: Path, **paths: Path) -> tuple[list[Identity], list[Finding], list[str]]:
    config = AuditConfig(reference_time=REFERENCE)
    listed = {key: [value] for key, value in paths.items()}
    identities, warnings = load_all(config, **listed)
    return identities, run_rules(identities, config), warnings


def keys(findings: list[Finding]) -> set[tuple[str, str, str]]:
    return {(item.rule_id, item.identity_id, item.credential) for item in findings}


def write_ad(path: Path, rows: list[dict[str, str]]) -> Path:
    defaults = {
        "Name": "",
        "Enabled": "True",
        "ObjectClass": "user",
        "WhenCreated": "2026-06-01T00:00:00Z",
        "PasswordLastSet": "2026-11-20T00:00:00Z",
        "PasswordNeverExpires": "False",
        "LastLogonDate": "2026-12-01T00:00:00Z",
        "ServicePrincipalName": "HTTP/app.viveka.lab",
        "MemberOf": "CN=App Readers,OU=Groups,DC=viveka,DC=lab",
        "SmartcardLogonRequired": "False",
        "LogonWorkstations": "APPHOST01",
        "ManagedBy": OWNER,
        "userAccountControl": "512",
        "AdminCount": "0",
    }
    prepared: list[dict[str, str]] = []
    for row in rows:
        full = dict(defaults)
        full.update(row)
        if not full["Name"]:
            full["Name"] = full["SamAccountName"]
        prepared.append(full)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=AD_FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(prepared)
    return path


def cred_row(user: str, **overrides: str) -> dict[str, str]:
    row = {name: "N/A" for name in CREDENTIAL_REPORT_COLUMNS}
    row.update(
        {
            "user": user,
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}",
            "user_creation_time": "2026-11-01T00:00:00+00:00",
            "password_enabled": "false",
            "access_key_1_active": "false",
            "access_key_2_active": "false",
            "cert_1_active": "false",
            "cert_2_active": "false",
        }
    )
    row.update(overrides)
    return row


def write_credentials(path: Path, rows: list[dict[str, str]], extra: bool = False) -> Path:
    fields = list(CREDENTIAL_REPORT_COLUMNS)
    if extra:
        fields.append("additional_credentials_info")
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=fields,
            lineterminator="\n",
            extrasaction="ignore",
        )
        writer.writeheader()
        for row in rows:
            prepared = dict(row)
            if extra and "additional_credentials_info" not in prepared:
                prepared["additional_credentials_info"] = "N/A"
            writer.writerow(prepared)
    return path


def allow(action: str | list[str], resource: str) -> dict[str, object]:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
    }


def write_auth(path: Path, document: dict[str, object]) -> Path:
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


def user_auth(
    name: str,
    document: object | None,
    *,
    attached: list[tuple[str, str]] | None = None,
    boundary: str = "",
    tags: list[dict[str, str]] | None = None,
    truncated: bool = False,
) -> dict[str, object]:
    if tags is None:
        tags = [{"Key": "Owner", "Value": "Vivek A"}]
    user: dict[str, object] = {
        "UserName": name,
        "UserId": "AIDAEXAMPLEUSER0001",
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "CreateDate": "2026-06-01T00:00:00+00:00",
        "UserPolicyList": [],
        "GroupList": [],
        "AttachedManagedPolicies": [
            {"PolicyName": policy_name, "PolicyArn": policy_arn}
            for policy_name, policy_arn in (attached or [])
        ],
        "Tags": tags,
    }
    if document is not None:
        user["UserPolicyList"] = [{"PolicyName": "Inline", "PolicyDocument": document}]
    if boundary:
        user["PermissionsBoundary"] = {"PermissionsBoundaryArn": boundary}
    return {
        "UserDetailList": [user],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [],
        "IsTruncated": truncated,
    }


def encoded_admin_policy() -> str:
    payload = allow("*", "*")
    return quote(json.dumps(payload))


def sp_document(
    name: str,
    *,
    owners: list[dict[str, str]] | None = None,
    include_owners: bool = True,
    assignments: list[dict[str, object]] | None = None,
    app_roles: list[dict[str, str]] | None = None,
    secret_text: str | None = None,
    next_link: str = "",
) -> dict[str, object]:
    principal: dict[str, object] = {
        "id": "00000000-0000-4000-8000-000000000099",
        "appId": "00000000-0000-4000-8000-000000000199",
        "displayName": name,
        "accountEnabled": True,
        "servicePrincipalType": "Application",
        "createdDateTime": "2026-06-01T00:00:00Z",
        "passwordCredentials": [
            {
                "keyId": "00000000-0000-4000-8000-000000000299",
                "startDateTime": "2026-11-01T00:00:00Z",
                "endDateTime": "2027-11-01T00:00:00Z",
                "secretText": secret_text,
            }
        ],
        "keyCredentials": [],
        "appRoleAssignments": assignments or [],
    }
    if app_roles is not None:
        principal["appRoles"] = app_roles
    if include_owners:
        principal["owners"] = (
            owners
            if owners is not None
            else [
                {
                    "id": "00000000-0000-4000-8000-000000000170",
                    "displayName": "Vivek A",
                    "userPrincipalName": "viveka.admin@viveka.lab",
                }
            ]
        )
    body: dict[str, object] = {"value": [principal]}
    if next_link:
        body["@odata.nextLink"] = next_link
    return body


def write_json(path: Path, document: dict[str, object]) -> Path:
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path
