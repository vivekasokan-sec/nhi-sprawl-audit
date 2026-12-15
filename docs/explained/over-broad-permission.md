# Over-broad permission

## Beginner explanation

Over-broad means the export shows a permission that can change almost anything, from a short list this tool actually checks. It is not a full IAM simulator. The rule id is `NHI-OVERBROAD-PERMISSION`.

What is flagged:

- An Allow statement whose `Resource` contains `*` and whose `Action` is `*` or `*:*` (critical), or `iam:*` (high).
- An Allow statement with a non-empty `NotAction` and `Resource *` (high).
- These AWS managed policy ARNs, even when the document is not in the file: `AdministratorAccess` (critical), `IAMFullAccess` (high), `PowerUserAccess` (medium).
- Four Microsoft Graph application permissions, by id: Directory.ReadWrite.All, Application.ReadWrite.All, AppRoleAssignment.ReadWrite.All, and RoleManagement.ReadWrite.Directory. Delegated Directory.ReadWrite.All is a different id and is not flagged. Application.ReadWrite.OwnedBy is not flagged.
- An active access key on the AWS account root (critical).

What is not flagged: `Deny`, `s3:*` on `*`, a trust policy, a permissions boundary (it becomes a warning), and a customer managed policy whose document was not in the file (a warning). `IsTruncated` is a warning. The tool does not fetch the next page.

## A simple example

The first sample finding is the inline policy on `wildcard-role`: `Action *` on `Resource *`, critical.

The public-policy check downloads AdministratorAccess, IAMFullAccess, and PowerUserAccess and runs them through the tool. AdministratorAccess is critical both as a document and as an ARN. PowerUserAccess is high as a document, because the published JSON uses `NotAction`, and medium as an ARN, because the managed-policy table says medium. Both numbers are in [VALIDATION.md](../../VALIDATION.md).

## Why it matters

OWASP NHI5:2025 is Overprivileged NHI. CWE-250 and NIST AC-6 apply. ATT&CK T1078.004 is Cloud Accounts. A star action on a star resource is the permission that turns a leaked key into control of the account. The report names the statement. It does not tell you how to use it.
