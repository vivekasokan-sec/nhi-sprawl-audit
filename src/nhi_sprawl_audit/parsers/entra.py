"""Microsoft Graph servicePrincipal collection and servicePrincipalSignInActivity.

servicePrincipal properties follow Graph v1.0. Sign-in activity follows the beta
report resource, which is the export that actually carries a last-used time for
service principals. Navigation properties ``owners``, ``memberOf``, and
``appRoleAssignments`` are read when the export includes them and ignored when
it does not. ``secretText`` and key material are discarded and never copied
into findings.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from nhi_sprawl_audit.constants import (
    ENTRA_PRIVILEGED_ROLES,
    ENTRA_ROLE_NAMES,
    GRAPH_APPLICATION_PERMISSION_NAMES,
    GRAPH_APPLICATION_PERMISSIONS,
)
from nhi_sprawl_audit.errors import ParseError
from nhi_sprawl_audit.models import Credential, Grant, Identity, Membership, Usage
from nhi_sprawl_audit.parsers.jsonutil import as_dict, as_object_list, as_str, load_json
from nhi_sprawl_audit.timeparse import parse_time

_GRAPH_IDS = {key.casefold(): value for key, value in GRAPH_APPLICATION_PERMISSIONS.items()}
_SIGNIN_NOTE = (
    "Last-used time is servicePrincipalSignInActivity (Microsoft Graph beta). "
    "Microsoft notes that a timestamp can include partial sign-ins and is not "
    "proof that a token was issued."
)


@dataclass(frozen=True)
class SignInRecord:
    last_used: datetime | None
    usage: Usage
    note: str


def parse_service_principals(path: Path) -> tuple[list[Identity], list[str]]:
    payload = load_json(path)
    warnings: list[str] = []
    values, next_link = _collection(payload, path, "servicePrincipals")
    if next_link:
        warnings.append(
            f"{path}: @odata.nextLink is set, so this page is incomplete. "
            "Concatenate every page into one file or pass each page separately. "
            "v0.1 does not call Graph."
        )
    role_names = _app_role_index(values, path)
    identities = [_service_principal(item, path, role_names) for item in values]
    return identities, warnings


def parse_signin_activities(path: Path) -> tuple[dict[str, SignInRecord], list[str]]:
    payload = load_json(path)
    warnings: list[str] = []
    values, next_link = _collection(payload, path, "servicePrincipalSignInActivities")
    if next_link:
        warnings.append(f"{path}: sign-in activity export has @odata.nextLink and is incomplete")
    found: dict[str, SignInRecord] = {}
    for item in values:
        app_id = as_str(item.get("appId")).casefold()
        if app_id == "":
            raise ParseError("servicePrincipalSignInActivity entry has no appId", path)
        found[app_id] = _sign_in(item, path)
    return found, warnings


def apply_signin(identities: list[Identity], records: dict[str, SignInRecord]) -> None:
    for identity in identities:
        record = records.get(identity.app_id.casefold())
        if record is None:
            continue
        identity.last_used = record.last_used
        identity.usage = record.usage
        identity.usage_note = record.note


def _collection(
    payload: object,
    path: Path,
    what: str,
) -> tuple[list[dict[str, object]], bool]:
    if isinstance(payload, list):
        return as_object_list(payload, path, what), False
    document = as_dict(payload, path, what)
    if "value" not in document:
        raise ParseError(
            f"{what} JSON must be a Graph collection with a value array, or a bare array",
            path,
        )
    next_link = bool(as_str(document.get("@odata.nextLink")))
    return as_object_list(document.get("value"), path, f"{what}.value"), next_link


def _app_role_index(values: list[dict[str, object]], path: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for item in values:
        roles = item.get("appRoles")
        if not isinstance(roles, list):
            continue
        for role in roles:
            if not isinstance(role, dict):
                continue
            body = as_dict(role, path, "appRole")
            role_id = as_str(body.get("id")).casefold()
            value = as_str(body.get("value"))
            if role_id and value:
                found[role_id] = value
    return found


def _service_principal(
    item: dict[str, object],
    path: Path,
    role_names: dict[str, str],
) -> Identity:
    object_id = as_str(item.get("id"))
    if object_id == "":
        raise ParseError("servicePrincipal has no id", path)
    app_id = as_str(item.get("appId"))
    display = as_str(item.get("displayName")) or app_id or object_id
    principal_type = as_str(item.get("servicePrincipalType"))
    kind = "managed_identity" if principal_type == "ManagedIdentity" else "service_principal"
    enabled_raw = item.get("accountEnabled")
    enabled = enabled_raw if isinstance(enabled_raw, bool) else None
    created_raw = item.get("createdDateTime")
    created = (
        parse_time(created_raw, path=path) if isinstance(created_raw, str) and created_raw else None
    )
    identity = Identity(
        platform="entra",
        identity_id=object_id,
        display_name=display,
        kind=kind,
        enabled=enabled,
        created=created,
        app_id=app_id,
        source_file=str(path),
        usage="unknown",
        usage_note="No servicePrincipalSignInActivity row was provided for this appId.",
    )
    _secrets(identity, item, path)
    _owners(identity, item, path)
    _memberships(identity, item, path)
    _assignments(identity, item, path, role_names)
    return identity


def _secrets(identity: Identity, item: dict[str, object], path: Path) -> None:
    _discarded_secret(item.get("passwordCredentials"), path, identity)
    _discarded_secret(item.get("keyCredentials"), path, identity)
    for index, credential in enumerate(_credential_list(item.get("passwordCredentials"), path)):
        key_id = as_str(credential.get("keyId")) or str(index)
        identity.credentials.append(
            Credential(
                slot=f"password_credential:{key_id}",
                kind="password_credential",
                active=True,
                rotated_at=_dt(credential.get("startDateTime"), path),
                last_used=None,
                usage="unknown",
                expires_at=_dt(credential.get("endDateTime"), path),
            )
        )
    for index, credential in enumerate(_credential_list(item.get("keyCredentials"), path)):
        key_id = as_str(credential.get("keyId")) or str(index)
        identity.credentials.append(
            Credential(
                slot=f"key_credential:{key_id}",
                kind="key_credential",
                active=True,
                rotated_at=_dt(credential.get("startDateTime"), path),
                last_used=None,
                usage="unknown",
                expires_at=_dt(credential.get("endDateTime"), path),
            )
        )


def _discarded_secret(value: object, path: Path, identity: Identity) -> None:
    if not isinstance(value, list):
        return
    for item in value:
        if not isinstance(item, dict):
            continue
        secret = item.get("secretText")
        key = item.get("key")
        if (isinstance(secret, str) and secret) or (isinstance(key, str) and key):
            identity.warnings.append(
                "export included secretText or key material; those values were discarded "
                "and are not written to reports"
            )
            return


def _credential_list(value: object, path: Path) -> list[dict[str, object]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ParseError("credential collection must be an array", path)
    return [as_dict(item, path, "credential") for item in value if isinstance(item, dict)]


def _owners(identity: Identity, item: dict[str, object], path: Path) -> None:
    if "owners" not in item:
        identity.owner_state = "unknown"
        return
    owners = item.get("owners")
    if owners is None:
        identity.owner_state = "missing"
        return
    if not isinstance(owners, list):
        raise ParseError("owners must be an array when it is present", path)
    names: list[str] = []
    for owner in owners:
        if not isinstance(owner, dict):
            continue
        body = as_dict(owner, path, "owner")
        label = (
            as_str(body.get("userPrincipalName"))
            or as_str(body.get("displayName"))
            or as_str(body.get("id"))
        )
        if label:
            names.append(label)
    if names:
        identity.owner = ", ".join(names)
        identity.owner_state = "present"
    else:
        identity.owner_state = "missing"


def _memberships(identity: Identity, item: dict[str, object], path: Path) -> None:
    raw = item.get("memberOf")
    if not isinstance(raw, list):
        return
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        body = as_dict(entry, path, "memberOf")
        odata = as_str(body.get("@odata.type")).casefold()
        if "group" in odata and "directoryrole" not in odata:
            continue
        template = as_str(body.get("roleTemplateId")).casefold()
        display = as_str(body.get("displayName"))
        matched = ENTRA_PRIVILEGED_ROLES.get(template)
        tier = "none"
        label = display
        if matched is not None:
            label, tier = matched
        elif display.casefold() in ENTRA_ROLE_NAMES and "group" not in odata:
            tier = ENTRA_ROLE_NAMES[display.casefold()]
            label = display
        if tier == "none":
            continue
        identity.memberships.append(
            Membership(
                name=label,
                kind="entra_role",
                identifier=template or display.casefold(),
                tier=tier,
            )
        )


def _assignments(
    identity: Identity,
    item: dict[str, object],
    path: Path,
    role_names: dict[str, str],
) -> None:
    raw = item.get("appRoleAssignments")
    if not isinstance(raw, list):
        return
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        body = as_dict(entry, path, "appRoleAssignment")
        role_id = as_str(body.get("appRoleId")).casefold()
        value = role_names.get(role_id) or _GRAPH_IDS.get(role_id, "")
        if value not in GRAPH_APPLICATION_PERMISSION_NAMES:
            continue
        resource = as_str(body.get("resourceDisplayName")) or "resource service principal"
        identity.grants.append(
            Grant(
                name=value,
                kind="graph_app_role",
                severity="high",
                tier="high",
                detail=f"application permission {value} on {resource}",
            )
        )


def _sign_in(item: dict[str, object], path: Path) -> SignInRecord:
    stamps: list[datetime] = []
    for key in (
        "lastSignInActivity",
        "applicationAuthenticationClientSignInActivity",
        "applicationAuthenticationResourceSignInActivity",
        "delegatedClientSignInActivity",
        "delegatedResourceSignInActivity",
    ):
        nested = item.get(key)
        if not isinstance(nested, dict):
            continue
        body = as_dict(nested, path, key)
        for field in ("lastSuccessfulSignInDateTime", "lastSignInDateTime"):
            raw = body.get(field)
            if isinstance(raw, str) and raw.strip():
                parsed = parse_time(raw, path=path)
                if parsed is not None:
                    stamps.append(parsed)
    if stamps:
        return SignInRecord(max(stamps), "timestamp", _SIGNIN_NOTE)
    return SignInRecord(None, "never", _SIGNIN_NOTE)


def _dt(value: object, path: Path) -> datetime | None:
    if not isinstance(value, str) or value.strip() == "":
        return None
    return parse_time(value, path=path)
