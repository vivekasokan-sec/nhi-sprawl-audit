# How it works

## Beginner explanation

You already have files from Active Directory, AWS, and Entra. This program reads those files, turns them into one list of accounts, and runs nine checks. It writes a report. It does not log on to anything.

The path is:

1. A parser reads one export format.
2. Normalization decides which accounts are in scope, and fills "unknown" when a column was not in the file.
3. Each rule looks only at that normalized account.
4. A reporter writes Markdown, CSV, JSON, and [SARIF](sarif.md).

## A simple example

`samples/ad-users.csv` has a row for `svc-stale`. The last logon is 2026-01-01. The sample clock is 2026-12-15. That is more than 90 days, so the stale rule fires. The command and the expected summary are in the [README](../../README.md).

## Why it matters

Keeping the rules away from the file format means a renamed CSV column does not silently change a rule. A missing column stays unknown instead of becoming a false "ownerless" or "never logged on".

## What version 0.1 does not do

- It does not call Active Directory, IAM, or Graph. `IsTruncated` and `@odata.nextLink` become warnings. You concatenate the pages yourself.
- It does not compute effective IAM permissions. Service control policies, permissions boundaries, session policies, and `Deny` are not applied. A boundary is named in a warning and then ignored. Trust policies (`AssumeRolePolicyDocument`) are not scored.
- It does not read Group Policy user rights. See [Interactive logon](interactive-logon.md).
- It does not treat `adminCount` as privilege. Microsoft does not clear that attribute when the membership is removed.
- It does not flag a human directory account with no service principal name and no service-account prefix.
- It does not detect secret leakage, third-party application trust, OIDC federation, credential reuse, or delegated Graph permissions.

## The nine rules

| Rule | What the export showed | Severity | ATT&CK | OWASP NHI | CWE | NIST |
| --- | --- | --- | --- | --- | --- | --- |
| `NHI-STALE-UNUSED` | Last use is older than the window, or never used and old enough | medium, high if privileged | T1078.002 or T1078.004 | NHI1:2025 | | AC-2(3) |
| `NHI-NEVER-ROTATED` | `pwdLastSet` is 0, or the rotation time is within 24 hours of creation, and the credential is older than the window | medium, high if privileged | T1078.002 or T1078.004 | NHI7:2025 | | IA-5 |
| `NHI-LONG-LIVED-SECRET` | Rotation time is older than the window and is not the creation time | low, medium if privileged | T1078.002 or T1078.004 | NHI7:2025 | | IA-5 |
| `NHI-PASSWORD-NEVER-EXPIRES` | AD "password never expires", IAM `password_next_rotation=not_supported` on a user password, or an Entra client secret that ends in 2099 or later or lives longer than the maximum | medium, high if privileged | T1078.002 or T1078.004 | NHI7:2025 | CWE-262 | IA-5 |
| `NHI-PRIVILEGED-GROUP` | Member of a listed AD group, Entra directory role, or an IAM group whose policies are themselves over-broad | high for top and high tiers, medium otherwise | T1078.002 or T1078.004 | NHI5:2025 | CWE-250 | AC-6 |
| `NHI-SPN-ON-PRIVILEGED` | A user (not a gMSA or sMSA) has a service principal name and a privileged membership | critical if any membership is top tier, otherwise high | T1558.003, T1078.002 | NHI5:2025 | CWE-250 | AC-6 |
| `NHI-INTERACTIVE-SERVICE-ACCOUNT` | Enabled AD user, no smart-card requirement, empty workstation list | medium, high if privileged | T1078.002 | NHI10:2025 | CWE-250 | AC-6 |
| `NHI-OWNERLESS` | `managedBy`, an Owner tag, or `owners` is present and empty | low, medium if privileged | | | | AC-2 |
| `NHI-OVERBROAD-PERMISSION` | A grant on the explicit over-broad list | the grant's severity | T1078.004 | NHI5:2025 | CWE-250 | AC-6 |

Identifiers were checked on 2026-12-15 against the pages named in `src/nhi_sprawl_audit/frameworks.py` and `src/nhi_sprawl_audit/constants.py`. [ATT&CK](attack.md). [OWASP NHI](owasp-nhi.md). The ATT&CK, CWE, and OWASP credits are in [NOTICE](../../NOTICE) and [THIRD_PARTY.md](../../THIRD_PARTY.md). NIST entries are control ids from SP 800-53 Rev. 5.

## Inputs

Active Directory CSV uses `Get-ADUser` names or LDAP names. `SamAccountName` is required. Multi-valued fields are joined with `;` or `|`. `userAccountControl` 66048 means enabled and "password never expires".

Active Directory LDIF is an RFC 2849 subset: folded lines, `::` base64, `version:` ignored. Referral and result trailers from `ldapsearch` are ignored. Bad base64 is an error.

The IAM credential report is the CSV from "Generate credential reports for your AWS account". The JSON API envelope is rejected. Roles are not in that file.

IAM authorization details are the CLI JSON from `aws iam get-account-authorization-details`. Customer managed policies are joined by ARN. AWS managed policies are recognized by ARN because their documents are not in that export.

Microsoft Graph service principals are a `value` array or a bare array. Sign-in activity is the beta collection joined on `appId`.

## Defaults

Stale window 90 days. Rotation window 90 days. Creation skew 24 hours. Maximum client-secret lifetime 730 days. Service prefixes start as `svc-`, `svc_`, `sa-`, `gmsa-`, and `msa-`. `--service-prefix` adds to that list.
