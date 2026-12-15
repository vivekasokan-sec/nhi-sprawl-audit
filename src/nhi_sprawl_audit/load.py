"""Load one or more offline exports into finalized identities."""

from __future__ import annotations

from pathlib import Path

from nhi_sprawl_audit.config import AuditConfig
from nhi_sprawl_audit.models import Identity
from nhi_sprawl_audit.normalize import finalize, merge_identities
from nhi_sprawl_audit.parsers.ad_csv import parse_ad_csv
from nhi_sprawl_audit.parsers.ad_ldif import parse_ad_ldif
from nhi_sprawl_audit.parsers.aws_authz import parse_authorization_details
from nhi_sprawl_audit.parsers.aws_credentials import parse_credential_report
from nhi_sprawl_audit.parsers.entra import (
    SignInRecord,
    apply_signin,
    parse_service_principals,
    parse_signin_activities,
)


def load_all(
    config: AuditConfig,
    *,
    ad_csv: list[Path] | None = None,
    ad_ldif: list[Path] | None = None,
    aws_credential_report: list[Path] | None = None,
    aws_authorization_details: list[Path] | None = None,
    entra_service_principals: list[Path] | None = None,
    entra_signin_activities: list[Path] | None = None,
) -> tuple[list[Identity], list[str]]:
    identities: list[Identity] = []
    warnings: list[str] = []
    for path in ad_csv or []:
        found, notes = parse_ad_csv(path)
        identities = merge_identities(identities, found)
        warnings.extend(notes)
    for path in ad_ldif or []:
        found, notes = parse_ad_ldif(path)
        identities = merge_identities(identities, found)
        warnings.extend(notes)
    for path in aws_credential_report or []:
        found, notes = parse_credential_report(path)
        identities = merge_identities(identities, found)
        warnings.extend(notes)
    for path in aws_authorization_details or []:
        index = parse_authorization_details(path)
        warnings.extend(index.warnings)
        identities = merge_identities(identities, list(index.users.values()))
        identities = merge_identities(identities, list(index.roles.values()))
    signins: dict[str, SignInRecord] = {}
    for path in entra_signin_activities or []:
        records, notes = parse_signin_activities(path)
        warnings.extend(notes)
        signins.update(records)
    entra: list[Identity] = []
    for path in entra_service_principals or []:
        found, notes = parse_service_principals(path)
        warnings.extend(notes)
        entra.extend(found)
    if signins:
        apply_signin(entra, signins)
    identities = merge_identities(identities, entra)
    for identity in identities:
        finalize(identity, config.service_prefixes, config.extra_privileged_groups)
        warnings.extend(f"{identity.identity_id}: {note}" for note in identity.warnings)
    return identities, warnings
