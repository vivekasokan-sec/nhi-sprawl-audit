"""IAM GetAccountAuthorizationDetails JSON, as returned by the AWS CLI.

Users, groups, roles, and customer managed policies are joined in memory.
AWS managed policies are recognized by ARN because their documents are not
included in an account authorization-details export. Trust policies
(AssumeRolePolicyDocument) are not scored.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from nhi_sprawl_audit.constants import AWS_MANAGED_POLICIES, OWNER_TAG_KEYS
from nhi_sprawl_audit.errors import ParseError
from nhi_sprawl_audit.models import Grant, Identity, Membership
from nhi_sprawl_audit.parsers.jsonutil import (
    as_dict,
    as_object_list,
    as_str,
    load_json,
    parse_policy_document,
    string_list,
)
from nhi_sprawl_audit.timeparse import parse_time


@dataclass
class AuthzIndex:
    users: dict[str, Identity] = field(default_factory=dict)
    roles: dict[str, Identity] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def parse_authorization_details(path: Path) -> AuthzIndex:
    payload = as_dict(load_json(path), path, "authorization details")
    if "UserDetailList" not in payload and "RoleDetailList" not in payload:
        raise ParseError(
            "JSON has neither UserDetailList nor RoleDetailList; "
            "expected aws iam get-account-authorization-details output",
            path,
        )
    index = AuthzIndex()
    documents = _policy_documents(payload, path, index.warnings)
    groups = _groups(payload, path, documents, index.warnings)
    for user in as_object_list(payload.get("UserDetailList", []), path, "UserDetailList"):
        identity = _user(user, path, documents, groups, index.warnings)
        index.users[identity.identity_id] = identity
    for role in as_object_list(payload.get("RoleDetailList", []), path, "RoleDetailList"):
        identity = _role(role, path, documents, index.warnings)
        index.roles[identity.identity_id] = identity
    if payload.get("IsTruncated") is True:
        index.warnings.append(
            f"{path}: IsTruncated is true. Pass each further page with another "
            "--aws-authorization-details flag. v0.1 does not call IAM."
        )
    return index


def _policy_documents(
    payload: dict[str, object],
    path: Path,
    warnings: list[str],
) -> dict[str, dict[str, object]]:
    documents: dict[str, dict[str, object]] = {}
    for policy in as_object_list(payload.get("Policies", []), path, "Policies"):
        arn = as_str(policy.get("Arn"))
        versions = policy.get("PolicyVersionList")
        if not isinstance(versions, list):
            continue
        chosen: dict[str, object] | None = None
        for version in versions:
            if not isinstance(version, dict):
                continue
            item = as_dict(version, path, "PolicyVersion")
            if item.get("IsDefaultVersion") is True or chosen is None:
                document = item.get("Document")
                if document is not None:
                    chosen = parse_policy_document(document, path, arn or "policy")
            if item.get("IsDefaultVersion") is True:
                break
        if arn and chosen is not None:
            documents[arn] = chosen
        elif arn:
            warnings.append(f"{path}: managed policy {arn} has no readable default version")
    return documents


def _groups(
    payload: dict[str, object],
    path: Path,
    documents: dict[str, dict[str, object]],
    warnings: list[str],
) -> dict[str, tuple[list[Grant], str]]:
    found: dict[str, tuple[list[Grant], str]] = {}
    for group in as_object_list(payload.get("GroupDetailList", []), path, "GroupDetailList"):
        name = as_str(group.get("GroupName"))
        if name == "":
            continue
        grants = _attached_and_inline(
            group.get("GroupPolicyList"),
            group.get("AttachedManagedPolicies"),
            documents,
            path,
            via=f"group {name}",
            warnings=warnings,
        )
        tier = _max_tier(grant.tier for grant in grants)
        found[name] = (grants, tier)
    return found


def _user(
    user: dict[str, object],
    path: Path,
    documents: dict[str, dict[str, object]],
    groups: dict[str, tuple[list[Grant], str]],
    warnings: list[str],
) -> Identity:
    arn = as_str(user.get("Arn"))
    name = as_str(user.get("UserName"))
    if arn == "" or name == "":
        raise ParseError("UserDetailList entry needs Arn and UserName", path)
    identity = Identity(
        platform="aws",
        identity_id=arn,
        display_name=name,
        kind="aws_root" if name == "<root_account>" or arn.endswith(":root") else "iam_user",
        created=_optional_time(user.get("CreateDate"), path),
        source_file=str(path),
    )
    _apply_owner(identity, user.get("Tags"))
    identity.grants.extend(
        _attached_and_inline(
            user.get("UserPolicyList"),
            user.get("AttachedManagedPolicies"),
            documents,
            path,
            via=name,
            warnings=warnings,
        )
    )
    for group_name in string_list(user.get("GroupList")):
        identity.memberships.append(
            Membership(name=group_name, kind="iam_group", identifier=group_name)
        )
        grouped = groups.get(group_name)
        if grouped is None:
            warnings.append(
                f"{arn}: GroupList contains {group_name!r}, which is not in GroupDetailList"
            )
            continue
        grants, tier = grouped
        for grant in grants:
            identity.grants.append(
                Grant(
                    name=grant.name,
                    kind=grant.kind,
                    severity=grant.severity,
                    tier=tier if tier != "none" else grant.tier,
                    detail=f"{grant.detail} (via group {group_name})",
                )
            )
        for membership in identity.memberships:
            if membership.identifier == group_name:
                membership.tier = tier
    _note_boundary(identity, user, path)
    return identity


def _role(
    role: dict[str, object],
    path: Path,
    documents: dict[str, dict[str, object]],
    warnings: list[str],
) -> Identity:
    arn = as_str(role.get("Arn"))
    name = as_str(role.get("RoleName"))
    if arn == "" or name == "":
        raise ParseError("RoleDetailList entry needs Arn and RoleName", path)
    identity = Identity(
        platform="aws",
        identity_id=arn,
        display_name=name,
        kind="iam_role",
        enabled=True,
        created=_optional_time(role.get("CreateDate"), path),
        source_file=str(path),
    )
    _apply_owner(identity, role.get("Tags"))
    last_used = role.get("RoleLastUsed")
    if isinstance(last_used, dict):
        raw_date = as_dict(last_used, path, "RoleLastUsed").get("LastUsedDate")
        if isinstance(raw_date, str) and raw_date.strip():
            identity.last_used = parse_time(raw_date, path=path)
            identity.usage = "timestamp"
        else:
            identity.usage = "never"
            identity.usage_note = (
                "RoleLastUsed.LastUsedDate is null. IAM reports role use for the "
                "trailing 400 days; a null date means no use was recorded in that window."
            )
    else:
        identity.usage = "unknown"
        identity.usage_note = "RoleLastUsed was not in the authorization details."
    identity.grants.extend(
        _attached_and_inline(
            role.get("RolePolicyList"),
            role.get("AttachedManagedPolicies"),
            documents,
            path,
            via=name,
            warnings=warnings,
        )
    )
    _note_boundary(identity, role, path)
    return identity


def _note_boundary(identity: Identity, body: dict[str, object], path: Path) -> None:
    boundary = body.get("PermissionsBoundary")
    if not isinstance(boundary, dict):
        return
    boundary_arn = as_str(
        as_dict(boundary, path, "PermissionsBoundary").get("PermissionsBoundaryArn")
    )
    if boundary_arn:
        identity.warnings.append(
            f"permissions boundary {boundary_arn} is present and was not applied; "
            "v0.1 does not evaluate boundaries"
        )


def _attached_and_inline(
    inline_value: object,
    attached_value: object,
    documents: dict[str, dict[str, object]],
    path: Path,
    *,
    via: str,
    warnings: list[str],
) -> list[Grant]:
    grants: list[Grant] = []
    if isinstance(inline_value, list):
        for item in inline_value:
            if not isinstance(item, dict):
                continue
            policy = as_dict(item, path, "inline policy")
            name = as_str(policy.get("PolicyName")) or "inline"
            document = policy.get("PolicyDocument")
            if document is None:
                warnings.append(f"{via}: inline policy {name} has no PolicyDocument")
                continue
            parsed = parse_policy_document(document, path, name)
            grants.extend(grants_from_document(parsed, name))
    if isinstance(attached_value, list):
        for item in attached_value:
            if not isinstance(item, dict):
                continue
            attached = as_dict(item, path, "attached policy")
            arn = as_str(attached.get("PolicyArn"))
            label = as_str(attached.get("PolicyName")) or arn
            grants.extend(_grants_for_arn(arn, label, documents, path, warnings))
    return grants


def _grants_for_arn(
    arn: str,
    label: str,
    documents: dict[str, dict[str, object]],
    path: Path,
    warnings: list[str],
) -> list[Grant]:
    known = AWS_MANAGED_POLICIES.get(arn)
    if known is not None:
        severity, tier, detail = known
        return [
            Grant(
                name=label or arn, kind="aws_managed", severity=severity, tier=tier, detail=detail
            )
        ]
    document = documents.get(arn)
    if document is None:
        if arn:
            warnings.append(
                f"{path.name}: attached policy {arn} has no document in Policies "
                "and is not a recognized AWS managed admin policy; not scored"
            )
        return []
    return grants_from_document(document, label or arn)


def grants_from_document(document: dict[str, object], name: str) -> list[Grant]:
    statements = document.get("Statement")
    items: list[object]
    if isinstance(statements, dict):
        items = [statements]
    elif isinstance(statements, list):
        items = list(statements)
    else:
        return []
    grants: list[Grant] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        statement = as_dict(item, Path(name), "Statement")
        grant = _statement_grant(statement, name)
        if grant is not None:
            grants.append(grant)
    return grants


def _statement_grant(statement: dict[str, object], name: str) -> Grant | None:
    effect = as_str(statement.get("Effect"))
    if effect.casefold() != "allow":
        return None
    actions = [item.casefold() for item in string_list(statement.get("Action"))]
    not_actions = string_list(statement.get("NotAction"))
    resources = string_list(statement.get("Resource"))
    if not any(resource == "*" for resource in resources):
        return None
    if any(action in {"*", "*:*"} for action in actions):
        return Grant(
            name=name,
            kind="wildcard",
            severity="critical",
            tier="top",
            detail=f"inline or customer policy {name} allows Action * on Resource *",
        )
    if any(action == "iam:*" for action in actions):
        return Grant(
            name=name,
            kind="iam_wildcard",
            severity="high",
            tier="high",
            detail=f"policy {name} allows iam:* on Resource *",
        )
    if not_actions:
        listed = ", ".join(not_actions)
        return Grant(
            name=name,
            kind="not_action",
            severity="high",
            tier="high",
            detail=(
                f"policy {name} uses NotAction ({listed}) with Resource *; "
                "v0.1 treats that as broadly permissive"
            ),
        )
    return None


def _apply_owner(identity: Identity, tags: object) -> None:
    if tags is None:
        identity.owner_state = "unknown"
        return
    if not isinstance(tags, list):
        identity.owner_state = "unknown"
        return
    identity.owner_state = "missing"
    for item in tags:
        if not isinstance(item, dict):
            continue
        key = as_str(item.get("Key"))
        value = as_str(item.get("Value")).strip()
        if key.casefold() in OWNER_TAG_KEYS and value:
            identity.owner = value
            identity.owner_state = "present"
            return


def _optional_time(value: object, path: Path) -> datetime | None:
    if not isinstance(value, str) or value.strip() == "":
        return None
    return parse_time(value, path=path)


def _max_tier(tiers: Iterable[str]) -> str:
    best = "none"
    rank = {"none": 0, "medium": 1, "high": 2, "top": 3}
    for tier in tiers:
        if rank.get(tier, 0) > rank[best]:
            best = tier
    return best
