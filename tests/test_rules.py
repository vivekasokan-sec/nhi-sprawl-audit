"""One good and one bad case for each rule, plus the edges the sample set does not isolate."""

from pathlib import Path

from tests.helpers import (
    ACCOUNT,
    allow,
    audit,
    cred_row,
    encoded_admin_policy,
    keys,
    sp_document,
    user_auth,
    write_ad,
    write_auth,
    write_credentials,
    write_json,
)


def test_password_never_set_is_never_rotated(tmp_path: Path) -> None:
    path = write_ad(
        tmp_path / "ad.csv",
        [
            {
                "SamAccountName": "svc-unset",
                "WhenCreated": "2024-01-01T00:00:00Z",
                "PasswordLastSet": "0",
            }
        ],
    )
    _identities, findings, _warnings = audit(tmp_path, ad_csv=path)
    assert keys(findings) == {("NHI-NEVER-ROTATED", "svc-unset", "password")}


def test_young_key_created_with_the_user_is_not_never_rotated(tmp_path: Path) -> None:
    path = write_credentials(
        tmp_path / "report.csv",
        [
            cred_row(
                "ci-young",
                access_key_1_active="true",
                access_key_1_last_rotated="2026-11-01T00:00:00+00:00",
                access_key_1_last_used_date="2026-12-01T00:00:00+00:00",
            )
        ],
    )
    _identities, findings, _warnings = audit(tmp_path, aws_credential_report=path)
    assert findings == []


def test_inactive_ancient_key_is_ignored(tmp_path: Path) -> None:
    path = write_credentials(
        tmp_path / "report.csv",
        [
            cred_row(
                "ci-old",
                access_key_1_active="false",
                access_key_1_last_rotated="2014-01-01T00:00:00+00:00",
                access_key_1_last_used_date="2014-06-01T00:00:00+00:00",
            )
        ],
    )
    _identities, findings, _warnings = audit(tmp_path, aws_credential_report=path)
    assert findings == []


def test_disabled_stale_account_is_not_stale(tmp_path: Path) -> None:
    path = write_ad(
        tmp_path / "ad.csv",
        [
            {
                "SamAccountName": "svc-off",
                "Enabled": "False",
                "WhenCreated": "2020-01-01T00:00:00Z",
                "LastLogonDate": "2020-06-01T00:00:00Z",
                "userAccountControl": "514",
            }
        ],
    )
    _identities, findings, _warnings = audit(tmp_path, ad_csv=path)
    assert findings == []


def test_substring_group_and_admin_count_are_not_privileged(tmp_path: Path) -> None:
    path = write_ad(
        tmp_path / "ad.csv",
        [
            {
                "SamAccountName": "svc-almost",
                "MemberOf": "CN=Domain Admins Backup,OU=Groups,DC=viveka,DC=lab",
                "AdminCount": "1",
            },
            {
                "SamAccountName": "svc-admincount",
                "MemberOf": "CN=Helpdesk,OU=Groups,DC=viveka,DC=lab",
                "AdminCount": "1",
            },
        ],
    )
    _identities, findings, _warnings = audit(tmp_path, ad_csv=path)
    assert findings == []


def test_gmsa_that_is_also_a_computer_stays_in_scope(tmp_path: Path) -> None:
    path = write_ad(
        tmp_path / "ad.csv",
        [
            {
                "SamAccountName": "gmsa-both$",
                "ObjectClass": "msDS-GroupManagedServiceAccount;computer",
                "WhenCreated": "2024-01-01T00:00:00Z",
                "PasswordLastSet": "2024-01-01T00:00:00Z",
                "ServicePrincipalName": "MSSQLSvc/gmsa.viveka.lab:1433",
                "MemberOf": "CN=Backup Operators,CN=Builtin,DC=viveka,DC=lab",
                "LogonWorkstations": "",
                "userAccountControl": "4096",
            }
        ],
    )
    identities, findings, _warnings = audit(tmp_path, ad_csv=path)
    assert identities[0].kind == "gmsa"
    assert identities[0].in_scope is True
    assert keys(findings) == {("NHI-PRIVILEGED-GROUP", "gmsa-both$", "")}
    assert findings[0].severity == "medium"


def test_computer_named_like_a_service_is_out_of_scope(tmp_path: Path) -> None:
    path = write_ad(
        tmp_path / "ad.csv",
        [{"SamAccountName": "svc-host", "ObjectClass": "computer", "userAccountControl": "4096"}],
    )
    identities, findings, _warnings = audit(tmp_path, ad_csv=path)
    assert identities[0].in_scope is False
    assert findings == []


def test_ldif_without_any_logon_attribute_is_not_stale(tmp_path: Path) -> None:
    text = """dn: CN=svc-nologon,OU=Service Accounts,DC=viveka,DC=lab
objectClass: user
sAMAccountName: svc-nologon
userAccountControl: 512
whenCreated: 20200101000000.0Z
pwdLastSet: 134396064000000000
servicePrincipalName: HTTP/nologon.viveka.lab
userWorkstations: NOLOGON1
managedBy: CN=Vivek A,OU=People,DC=viveka,DC=lab
"""
    path = tmp_path / "dir.ldif"
    path.write_text(text, encoding="utf-8")
    identities, findings, _warnings = audit(tmp_path, ad_ldif=path)
    assert identities[0].usage == "unknown"
    assert findings == []


def test_csv_owner_and_ldif_spn_merge(tmp_path: Path) -> None:
    csv_path = write_ad(
        tmp_path / "ad.csv",
        [{"SamAccountName": "svc-merge", "ServicePrincipalName": ""}],
    )
    ldif = """dn: CN=svc-merge,OU=Service Accounts,DC=viveka,DC=lab
objectClass: user
sAMAccountName: svc-merge
userAccountControl: 512
servicePrincipalName: HTTP/merged.viveka.lab
userWorkstations: MERGEHOST1
"""
    ldif_path = tmp_path / "dir.ldif"
    ldif_path.write_text(ldif, encoding="utf-8")
    identities, findings, _warnings = audit(tmp_path, ad_csv=csv_path, ad_ldif=ldif_path)
    assert len(identities) == 1
    assert identities[0].spns == ["HTTP/merged.viveka.lab"]
    assert identities[0].owner_state == "present"
    assert identities[0].owner == "Vivek A"
    assert findings == []


def test_s3_star_and_deny_star_are_not_overbroad(tmp_path: Path) -> None:
    path = write_auth(
        tmp_path / "auth.json",
        {
            "UserDetailList": [
                user_auth("scoped-user", allow("s3:*", "*"))["UserDetailList"][0],
                user_auth(
                    "deny-user",
                    {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
                    },
                )["UserDetailList"][0],
            ],
            "GroupDetailList": [],
            "RoleDetailList": [],
            "Policies": [],
            "IsTruncated": False,
        },
    )
    _identities, findings, _warnings = audit(tmp_path, aws_authorization_details=path)
    assert findings == []


def test_not_action_on_star_is_high(tmp_path: Path) -> None:
    document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}],
    }
    path = write_auth(tmp_path / "auth.json", user_auth("not-action", document))
    _identities, findings, _warnings = audit(tmp_path, aws_authorization_details=path)
    assert keys(findings) == {
        ("NHI-OVERBROAD-PERMISSION", f"arn:aws:iam::{ACCOUNT}:user/not-action", "")
    }
    assert findings[0].severity == "high"


def test_url_encoded_admin_policy_is_critical(tmp_path: Path) -> None:
    path = write_auth(tmp_path / "auth.json", user_auth("encoded", encoded_admin_policy()))
    _identities, findings, _warnings = audit(tmp_path, aws_authorization_details=path)
    assert findings[0].rule_id == "NHI-OVERBROAD-PERMISSION"
    assert findings[0].severity == "critical"


def test_permissions_boundary_does_not_clear_admin(tmp_path: Path) -> None:
    path = write_auth(
        tmp_path / "auth.json",
        user_auth(
            "bounded",
            None,
            attached=[("AdministratorAccess", "arn:aws:iam::aws:policy/AdministratorAccess")],
            boundary=f"arn:aws:iam::{ACCOUNT}:policy/Boundary",
        ),
    )
    _identities, findings, warnings = audit(tmp_path, aws_authorization_details=path)
    assert findings[0].severity == "critical"
    assert any("permissions boundary" in note for note in warnings)


def test_truncated_authorization_details_warns(tmp_path: Path) -> None:
    document = user_auth(
        "plain",
        allow("s3:GetObject", "arn:aws:s3:::viveka-lab-reports/reports/*"),
        truncated=True,
    )
    path = write_auth(tmp_path / "auth.json", document)
    _identities, findings, warnings = audit(tmp_path, aws_authorization_details=path)
    assert findings == []
    assert any("IsTruncated" in note for note in warnings)


def test_root_access_key_is_overbroad_and_the_console_password_is_not(tmp_path: Path) -> None:
    path = write_credentials(
        tmp_path / "report.csv",
        [
            cred_row(
                "<root_account>",
                arn=f"arn:aws:iam::{ACCOUNT}:root",
                user_creation_time="2020-01-01T00:00:00+00:00",
                password_enabled="not_supported",
                password_last_used="2026-12-01T00:00:00+00:00",
                password_last_changed="not_supported",
                password_next_rotation="not_supported",
                access_key_1_active="true",
                access_key_1_last_rotated="2026-11-01T00:00:00+00:00",
                access_key_1_last_used_date="2026-12-01T00:00:00+00:00",
            )
        ],
    )
    _identities, findings, _warnings = audit(tmp_path, aws_credential_report=path)
    assert keys(findings) == {("NHI-OVERBROAD-PERMISSION", f"arn:aws:iam::{ACCOUNT}:root", "")}
    assert findings[0].severity == "critical"


def test_hidden_extra_credentials_are_a_warning(tmp_path: Path) -> None:
    path = write_credentials(
        tmp_path / "report.csv",
        [cred_row("ci-extra", additional_credentials_info="1")],
        extra=True,
    )
    _identities, findings, warnings = audit(tmp_path, aws_credential_report=path)
    assert findings == []
    assert any("additional_credentials_info" in note for note in warnings)


def test_owned_by_and_delegated_graph_permissions_are_not_overbroad(tmp_path: Path) -> None:
    owned = "11111111-1111-4111-8111-111111111111"
    delegated = "c5366453-9fb0-48a5-a156-24f0c49a4b84"
    document = sp_document(
        "sp-owned",
        app_roles=[{"id": owned, "value": "Application.ReadWrite.OwnedBy"}],
        assignments=[
            {"appRoleId": owned, "resourceDisplayName": "Microsoft Graph"},
            {"appRoleId": delegated, "resourceDisplayName": "Microsoft Graph"},
        ],
    )
    path = write_json(tmp_path / "sp.json", document)
    _identities, findings, _warnings = audit(tmp_path, entra_service_principals=path)
    assert findings == []


def test_graph_next_link_warns_and_does_not_fetch(tmp_path: Path) -> None:
    document = sp_document(
        "sp-page",
        next_link="https://graph.microsoft.com/v1.0/servicePrincipals?$skiptoken=synthetic",
    )
    path = write_json(tmp_path / "sp.json", document)
    _identities, findings, warnings = audit(tmp_path, entra_service_principals=path)
    assert findings == []
    assert any("@odata.nextLink" in note for note in warnings)
    assert all("skiptoken" not in note for note in warnings)
