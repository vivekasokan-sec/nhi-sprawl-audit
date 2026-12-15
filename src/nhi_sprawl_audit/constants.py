"""Fixed lists taken from vendor documentation. See frameworks.py for the other IDs.

AD group names: Microsoft, Appendix B, privileged accounts and groups.
https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory

userAccountControl flags:
https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties

Entra role template IDs:
https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference

Microsoft Graph application permission IDs (Application column, not Delegated):
https://learn.microsoft.com/en-us/graph/permissions-reference
Graph appId 00000003-0000-0000-c000-000000000000 is the id used on that page.

AWS managed policy ARNs:
https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AdministratorAccess.html
https://docs.aws.amazon.com/aws-managed-policy/latest/reference/IAMFullAccess.html
https://docs.aws.amazon.com/aws-managed-policy/latest/reference/PowerUserAccess.html
"""

from __future__ import annotations

from typing import Literal

from nhi_sprawl_audit.models import Severity

Tier = Literal["top", "high", "medium"]

# casefold name -> tier. "Administrators" is the built-in domain-local group.
AD_PRIVILEGED_GROUPS: dict[str, Tier] = {
    "enterprise admins": "top",
    "domain admins": "top",
    "administrators": "top",
    "schema admins": "top",
    "account operators": "medium",
    "backup operators": "medium",
    "server operators": "medium",
    "print operators": "medium",
    "dnsadmins": "medium",
    "group policy creator owners": "medium",
}

# templateId -> (display name, tier). Ids are from the Entra built-in roles page.
ENTRA_PRIVILEGED_ROLES: dict[str, tuple[str, Tier]] = {
    "62e90394-69f5-4237-9190-012177145e10": ("Global Administrator", "top"),
    "e8611ab8-c189-46e8-94e1-60213ab1f814": ("Privileged Role Administrator", "top"),
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": ("Privileged Authentication Administrator", "top"),
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": ("Application Administrator", "high"),
    "158c047a-c907-4556-b7ef-446551a6b5f7": ("Cloud Application Administrator", "high"),
    "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2": ("Hybrid Identity Administrator", "high"),
}

ENTRA_ROLE_NAMES: dict[str, Tier] = {
    name.casefold(): tier for name, tier in ENTRA_PRIVILEGED_ROLES.values()
}

# Application permission ids. Delegated ids are different and are not listed.
GRAPH_APPLICATION_PERMISSIONS: dict[str, str] = {
    "19dbc75e-c2e2-444c-a770-ec69d8559fc7": "Directory.ReadWrite.All",
    "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9": "Application.ReadWrite.All",
    "06b708a9-e830-4db3-a914-8e69da51d44f": "AppRoleAssignment.ReadWrite.All",
    "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": "RoleManagement.ReadWrite.Directory",
}
GRAPH_APPLICATION_PERMISSION_NAMES = frozenset(GRAPH_APPLICATION_PERMISSIONS.values())

AWS_MANAGED_POLICIES: dict[str, tuple[Severity, Tier, str]] = {
    "arn:aws:iam::aws:policy/AdministratorAccess": (
        "critical",
        "top",
        "AdministratorAccess allows every action on every resource",
    ),
    "arn:aws:iam::aws:policy/IAMFullAccess": (
        "high",
        "high",
        "IAMFullAccess allows iam:* plus organization read actions",
    ),
    "arn:aws:iam::aws:policy/PowerUserAccess": (
        "medium",
        "medium",
        "PowerUserAccess allows every action except IAM, Organizations, and account management",
    ),
}

# userAccountControl bits, decimal values from Microsoft's flag table.
UAC_ACCOUNTDISABLE = 0x0002
UAC_NORMAL_ACCOUNT = 0x0200
UAC_WORKSTATION_TRUST = 0x1000
UAC_SERVER_TRUST = 0x2000
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_SMARTCARD_REQUIRED = 0x40000

DEFAULT_SERVICE_PREFIXES: tuple[str, ...] = ("svc-", "svc_", "sa-", "gmsa-", "msa-")
OWNER_TAG_KEYS = frozenset({"owner", "applicationowner", "application-owner"})

TIER_RANK = {"none": 0, "medium": 1, "high": 2, "top": 3}

CREDENTIAL_REPORT_COLUMNS: tuple[str, ...] = (
    "user",
    "arn",
    "user_creation_time",
    "password_enabled",
    "password_last_used",
    "password_last_changed",
    "password_next_rotation",
    "access_key_1_active",
    "access_key_1_last_rotated",
    "access_key_1_last_used_date",
    "access_key_2_active",
    "access_key_2_last_rotated",
    "access_key_2_last_used_date",
    "cert_1_active",
    "cert_1_last_rotated",
    "cert_2_active",
    "cert_2_last_rotated",
)
