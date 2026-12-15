"""Scope, privilege tier, and cross-file merge. Rules run only on finalized identities."""

from __future__ import annotations

from nhi_sprawl_audit.constants import AD_PRIVILEGED_GROUPS, DEFAULT_SERVICE_PREFIXES, TIER_RANK
from nhi_sprawl_audit.models import Credential, Grant, Identity


def merge_identities(existing: list[Identity], incoming: list[Identity]) -> list[Identity]:
    by_key: dict[tuple[str, str], Identity] = {
        (item.platform, item.identity_id): item for item in existing
    }
    for item in incoming:
        key = (item.platform, item.identity_id)
        current = by_key.get(key)
        if current is None:
            by_key[key] = item
            continue
        _merge_into(current, item)
    return list(by_key.values())


def finalize(identity: Identity, prefixes: tuple[str, ...], extra_groups: frozenset[str]) -> None:
    _resolve_ad_groups(identity, extra_groups)
    _root_keys(identity)
    privileged = [item.name for item in identity.memberships if item.tier != "none"]
    identity.privileged_groups = _unique(privileged)
    tier = "none"
    for item in identity.memberships:
        if TIER_RANK.get(item.tier, 0) > TIER_RANK[tier]:
            tier = item.tier
    for grant in identity.grants:
        if TIER_RANK.get(grant.tier, 0) > TIER_RANK[tier]:
            tier = grant.tier
    identity.privilege_tier = tier
    _mark_scope(identity, prefixes or DEFAULT_SERVICE_PREFIXES)


def _resolve_ad_groups(identity: Identity, extra_groups: frozenset[str]) -> None:
    extras = {name.casefold() for name in extra_groups}
    for membership in identity.memberships:
        if membership.kind != "ad_group":
            continue
        key = membership.name.casefold()
        if key in AD_PRIVILEGED_GROUPS:
            membership.tier = AD_PRIVILEGED_GROUPS[key]
        elif key in extras:
            membership.tier = "high"


def _root_keys(identity: Identity) -> None:
    if identity.kind != "aws_root":
        return
    existing = {grant.name for grant in identity.grants if grant.kind == "root_key"}
    for credential in identity.credentials:
        if (
            credential.kind == "access_key"
            and credential.active
            and credential.slot not in existing
        ):
            identity.grants.append(
                Grant(
                    name=credential.slot,
                    kind="root_key",
                    severity="critical",
                    tier="top",
                    detail=f"active access key {credential.slot} on the account root",
                )
            )


def _mark_scope(identity: Identity, prefixes: tuple[str, ...]) -> None:
    if identity.platform == "ad":
        if identity.kind in {"gmsa", "smsa"}:
            identity.in_scope = True
            identity.scope_reason = identity.kind
            return
        if identity.kind == "computer":
            identity.in_scope = False
            identity.scope_reason = "computer account"
            return
        if identity.spns:
            identity.in_scope = True
            identity.scope_reason = "servicePrincipalName is set"
            return
        folded = identity.identity_id.casefold()
        if any(folded.startswith(prefix.casefold()) for prefix in prefixes):
            identity.in_scope = True
            identity.scope_reason = "account name uses a service-account prefix"
            return
        identity.in_scope = False
        identity.scope_reason = "no service principal name and no service-account prefix"
        return
    if identity.kind == "computer":
        identity.in_scope = False
        identity.scope_reason = "computer account"
        return
    identity.in_scope = True
    identity.scope_reason = identity.kind


def _merge_into(target: Identity, source: Identity) -> None:
    if target.created is None:
        target.created = source.created
    if source.last_used is not None and (
        target.last_used is None or source.last_used > target.last_used
    ):
        target.last_used = source.last_used
        target.usage = source.usage
        target.usage_note = source.usage_note
    elif target.usage == "unknown" and source.usage != "unknown":
        target.usage = source.usage
        target.usage_note = source.usage_note
    target.spns = _unique(target.spns + source.spns)
    seen = {(item.kind, item.identifier.casefold()) for item in target.memberships}
    for membership in source.memberships:
        key = (membership.kind, membership.identifier.casefold())
        if key not in seen:
            target.memberships.append(membership)
            seen.add(key)
    seen_grants = {(item.kind, item.detail) for item in target.grants}
    for grant in source.grants:
        key = (grant.kind, grant.detail)
        if key not in seen_grants:
            target.grants.append(grant)
            seen_grants.add(key)
    seen_slots = {item.slot for item in target.credentials}
    for credential in source.credentials:
        if credential.slot not in seen_slots:
            target.credentials.append(credential)
            seen_slots.add(credential.slot)
        else:
            _fill_credential(target, credential)
    if target.owner_state != "present" and source.owner_state == "present":
        target.owner = source.owner
        target.owner_state = "present"
    elif target.owner_state == "unknown" and source.owner_state == "missing":
        target.owner_state = "missing"
    if target.enabled is None:
        target.enabled = source.enabled
    if target.workstation_state == "unknown":
        target.workstation_state = source.workstation_state
    if target.smartcard is None:
        target.smartcard = source.smartcard
    if source.source_file and source.source_file not in target.source_file.split("; "):
        target.source_file = f"{target.source_file}; {source.source_file}"
    target.warnings.extend(source.warnings)
    if target.kind == "user" and source.kind in {"gmsa", "smsa"}:
        target.kind = source.kind


def _fill_credential(target: Identity, source_credential: Credential) -> None:
    for current in target.credentials:
        if current.slot != source_credential.slot:
            continue
        if current.rotated_at is None:
            current.rotated_at = source_credential.rotated_at
        if current.last_used is None and source_credential.last_used is not None:
            current.last_used = source_credential.last_used
            current.usage = source_credential.usage
        if current.never_expires is None:
            current.never_expires = source_credential.never_expires
        if current.expires_at is None:
            current.expires_at = source_credential.expires_at


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        key = value.casefold()
        if key in seen:
            continue
        seen.add(key)
        result.append(value)
    return result
