# NHI sprawl audit

Authorized use: only review exports from systems you own or are explicitly authorized to assess. This report was produced offline from files you supplied.

Reference time: 2026-12-15T00:00:00Z
Stale after: 90 days
Rotation window: 90 days
Maximum client-secret lifetime: 730 days

## Summary

In-scope identities: 42
Excluded identities: 1
Findings: 33

| Severity | Count |
| --- | ---: |
| critical | 4 |
| high | 7 |
| medium | 17 |
| low | 5 |

## Findings

### 1. critical — NHI-OVERBROAD-PERMISSION — wildcard-role

Cloud identity has an unbounded or admin-equivalent permission

- Identity: `arn:aws:iam::123456789012:role/wildcard-role`
- Platform: aws
- Owner: Vivek A
- Evidence: wildcard-role: inline or customer policy AdminStar allows Action * on Resource *.
- Remediation: Replace AdministratorAccess, IAMFullAccess, PowerUserAccess, wildcard Allow statements, and the directory-wide Microsoft Graph application permissions listed by this tool with permissions limited to the actions and resources the workload uses. Delete active access keys on the AWS account root.
- ATT&CK: T1078.004
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/aws-authorization-details.json

### 2. critical — NHI-OVERBROAD-PERMISSION — app-admin

Cloud identity has an unbounded or admin-equivalent permission

- Identity: `arn:aws:iam::123456789012:user/app-admin`
- Platform: aws
- Owner: none recorded
- Evidence: app-admin: AdministratorAccess allows every action on every resource (via group Admins).
- Remediation: Replace AdministratorAccess, IAMFullAccess, PowerUserAccess, wildcard Allow statements, and the directory-wide Microsoft Graph application permissions listed by this tool with permissions limited to the actions and resources the workload uses. Delete active access keys on the AWS account root.
- ATT&CK: T1078.004
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/aws-credential-report.csv; samples/aws-authorization-details.json:6

### 3. critical — NHI-SPN-ON-PRIVILEGED — app-sql

Privileged account has a service principal name

- Identity: `app-sql`
- Platform: ad
- Owner: Vivek A
- Evidence: app-sql has service principal name MSSQLSvc/app-sql.viveka.lab:1433 and is a member of Enterprise Admins.
- Remediation: Remove the service principal name from the privileged account. Run the service as a dedicated account or a group managed service account that is not a member of a privileged group. Keep the privileged account for administration.
- ATT&CK: T1558.003, T1078.002
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/ad-users.csv:12

### 4. critical — NHI-SPN-ON-PRIVILEGED — svc-kerb

Privileged account has a service principal name

- Identity: `svc-kerb`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-kerb has service principal name MSSQLSvc/sql.viveka.lab:1433 and is a member of Domain Admins.
- Remediation: Remove the service principal name from the privileged account. Run the service as a dedicated account or a group managed service account that is not a member of a privileged group. Keep the privileged account for administration.
- ATT&CK: T1558.003, T1078.002
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/ad-users.csv:4

### 5. high — NHI-INTERACTIVE-SERVICE-ACCOUNT — svc-kerb

Service account is not restricted to non-interactive logon

- Identity: `svc-kerb`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-kerb is an in-scope service account with no LogonWorkstations value. The export does not show GPO user rights, so a deny-interactive policy would not clear this finding.
- Remediation: Set LogonWorkstations to the hosts that run the service, and deny interactive and Remote Desktop logon for the account in the user-rights policy that applies to those hosts. Prefer a group managed service account, which is not used for interactive logon.
- ATT&CK: T1078.002
- OWASP NHI: NHI10:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/ad-users.csv:4

### 6. high — NHI-NEVER-ROTATED — svc-kerb (password)

Credential shows no rotation after the identity was created

- Identity: `svc-kerb`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-kerb password was last set 2024-01-01T00:00:00Z, within 24 hours of identity creation 2024-01-01T00:00:00Z, and is older than 90 days.
- Remediation: Replace the credential. Prefer a short-lived mechanism (an IAM role, an Entra federated credential, or a group managed service account) over another long-lived secret. If a static credential must remain, rotate it and record the owner and the next rotation date.
- ATT&CK: T1078.002
- OWASP NHI: NHI7:2025
- CWE: none
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/ad-users.csv:4

### 7. high — NHI-OVERBROAD-PERMISSION — sp-graph-admin

Cloud identity has an unbounded or admin-equivalent permission

- Identity: `00000000-0000-4000-8000-000000000009`
- Platform: entra
- Owner: viveka.admin@viveka.lab
- Evidence: sp-graph-admin: application permission Directory.ReadWrite.All on Microsoft Graph.
- Remediation: Replace AdministratorAccess, IAMFullAccess, PowerUserAccess, wildcard Allow statements, and the directory-wide Microsoft Graph application permissions listed by this tool with permissions limited to the actions and resources the workload uses. Delete active access keys on the AWS account root.
- ATT&CK: T1078.004
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/entra-service-principals.json

### 8. high — NHI-PRIVILEGED-GROUP — sp-global-admin

Non-human identity is a member of a privileged group or directory role

- Identity: `00000000-0000-4000-8000-000000000008`
- Platform: entra
- Owner: viveka.admin@viveka.lab
- Evidence: sp-global-admin is a member of Global Administrator.
- Remediation: Remove the identity from the privileged group or directory role. If it must administer something, give it a narrower role and keep privileged administration on a separate account that a service does not use.
- ATT&CK: T1078.004
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/entra-service-principals.json

### 9. high — NHI-PRIVILEGED-GROUP — app-sql

Non-human identity is a member of a privileged group or directory role

- Identity: `app-sql`
- Platform: ad
- Owner: Vivek A
- Evidence: app-sql is a member of Enterprise Admins.
- Remediation: Remove the identity from the privileged group or directory role. If it must administer something, give it a narrower role and keep privileged administration on a separate account that a service does not use.
- ATT&CK: T1078.002
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/ad-users.csv:12

### 10. high — NHI-PRIVILEGED-GROUP — app-admin

Non-human identity is a member of a privileged group or directory role

- Identity: `arn:aws:iam::123456789012:user/app-admin`
- Platform: aws
- Owner: none recorded
- Evidence: app-admin is a member of Admins.
- Remediation: Remove the identity from the privileged group or directory role. If it must administer something, give it a narrower role and keep privileged administration on a separate account that a service does not use.
- ATT&CK: T1078.004
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/aws-credential-report.csv; samples/aws-authorization-details.json:6

### 11. high — NHI-PRIVILEGED-GROUP — svc-kerb

Non-human identity is a member of a privileged group or directory role

- Identity: `svc-kerb`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-kerb is a member of Domain Admins.
- Remediation: Remove the identity from the privileged group or directory role. If it must administer something, give it a narrower role and keep privileged administration on a separate account that a service does not use.
- ATT&CK: T1078.002
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/ad-users.csv:4

### 12. medium — NHI-INTERACTIVE-SERVICE-ACCOUNT — svc-gpo-deny

Service account is not restricted to non-interactive logon

- Identity: `svc-gpo-deny`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-gpo-deny is an in-scope service account with no LogonWorkstations value. The export does not show GPO user rights, so a deny-interactive policy would not clear this finding.
- Remediation: Set LogonWorkstations to the hosts that run the service, and deny interactive and Remote Desktop logon for the account in the user-rights policy that applies to those hosts. Prefer a group managed service account, which is not used for interactive logon.
- ATT&CK: T1078.002
- OWASP NHI: NHI10:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/ad-directory.ldif:34

### 13. medium — NHI-NEVER-ROTATED — sp-never-rotated (password_credential:00000000-0000-4000-8000-000000000203)

Credential shows no rotation after the identity was created

- Identity: `00000000-0000-4000-8000-000000000003`
- Platform: entra
- Owner: viveka.admin@viveka.lab
- Evidence: sp-never-rotated password_credential:00000000-0000-4000-8000-000000000203 was last set 2024-01-01T00:00:00Z, within 24 hours of identity creation 2024-01-01T00:00:00Z, and is older than 90 days.
- Remediation: Replace the credential. Prefer a short-lived mechanism (an IAM role, an Entra federated credential, or a group managed service account) over another long-lived secret. If a static credential must remain, rotate it and record the owner and the next rotation date.
- ATT&CK: T1078.004
- OWASP NHI: NHI7:2025
- CWE: none
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/entra-service-principals.json

### 14. medium — NHI-NEVER-ROTATED — ci-deploy (access_key_1)

Credential shows no rotation after the identity was created

- Identity: `arn:aws:iam::123456789012:user/ci-deploy`
- Platform: aws
- Owner: Vivek A
- Evidence: ci-deploy access_key_1 was last set 2024-01-01T00:00:00Z, within 24 hours of identity creation 2024-01-01T00:00:00Z, and is older than 90 days.
- Remediation: Replace the credential. Prefer a short-lived mechanism (an IAM role, an Entra federated credential, or a group managed service account) over another long-lived secret. If a static credential must remain, rotate it and record the owner and the next rotation date.
- ATT&CK: T1078.004
- OWASP NHI: NHI7:2025
- CWE: none
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/aws-credential-report.csv; samples/aws-authorization-details.json:2

### 15. medium — NHI-NEVER-ROTATED — svc-cert (cert_1)

Credential shows no rotation after the identity was created

- Identity: `arn:aws:iam::123456789012:user/svc-cert`
- Platform: aws
- Owner: Vivek A
- Evidence: svc-cert cert_1 was last set 2024-01-01T00:00:00Z, within 24 hours of identity creation 2024-01-01T00:00:00Z, and is older than 90 days.
- Remediation: Replace the credential. Prefer a short-lived mechanism (an IAM role, an Entra federated credential, or a group managed service account) over another long-lived secret. If a static credential must remain, rotate it and record the owner and the next rotation date.
- ATT&CK: T1078.004
- OWASP NHI: NHI7:2025
- CWE: none
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/aws-credential-report.csv; samples/aws-authorization-details.json:9

### 16. medium — NHI-OVERBROAD-PERMISSION — power-role

Cloud identity has an unbounded or admin-equivalent permission

- Identity: `arn:aws:iam::123456789012:role/power-role`
- Platform: aws
- Owner: Vivek A
- Evidence: power-role: PowerUserAccess allows every action except IAM, Organizations, and account management.
- Remediation: Replace AdministratorAccess, IAMFullAccess, PowerUserAccess, wildcard Allow statements, and the directory-wide Microsoft Graph application permissions listed by this tool with permissions limited to the actions and resources the workload uses. Delete active access keys on the AWS account root.
- ATT&CK: T1078.004
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/aws-authorization-details.json

### 17. medium — NHI-OWNERLESS — app-admin

In-scope identity has no recorded owner

- Identity: `arn:aws:iam::123456789012:user/app-admin`
- Platform: aws
- Owner: none recorded
- Evidence: app-admin: no Owner, owner, or ApplicationOwner tag is set.
- Remediation: Assign an owner before the next review: managedBy in Active Directory, an Owner tag on the IAM user or role, or an owner on the Entra service principal.
- ATT&CK: none
- OWASP NHI: none
- CWE: none
- NIST SP 800-53 Rev. 5: AC-2
- Source: samples/aws-credential-report.csv; samples/aws-authorization-details.json:6

### 18. medium — NHI-PASSWORD-NEVER-EXPIRES — sp-never-rotated (password_credential:00000000-0000-4000-8000-000000000203)

Password or client secret is set not to expire

- Identity: `00000000-0000-4000-8000-000000000003`
- Platform: entra
- Owner: viveka.admin@viveka.lab
- Evidence: sp-never-rotated password_credential:00000000-0000-4000-8000-000000000203 starts 2024-01-01T00:00:00Z and ends 2027-01-01T00:00:00Z. That is a sentinel expiry (year &gt;= 2099) or a lifetime longer than 730 days.
- Remediation: Turn on expiration for the account password, or replace the account with a managed credential that rotates. Shorten client secrets that remain valid well past the Entra portal maximum. A secret that does not expire stays valid after the people who handled it have left.
- ATT&CK: T1078.004
- OWASP NHI: NHI7:2025
- CWE: CWE-262
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/entra-service-principals.json

### 19. medium — NHI-PASSWORD-NEVER-EXPIRES — sp-no-expiry (password_credential:00000000-0000-4000-8000-000000000205)

Password or client secret is set not to expire

- Identity: `00000000-0000-4000-8000-000000000005`
- Platform: entra
- Owner: viveka.admin@viveka.lab
- Evidence: sp-no-expiry password_credential:00000000-0000-4000-8000-000000000205 starts 2026-11-01T00:00:00Z and ends 2299-12-31T00:00:00Z. That is a sentinel expiry (year &gt;= 2099) or a lifetime longer than 730 days.
- Remediation: Turn on expiration for the account password, or replace the account with a managed credential that rotates. Shorten client secrets that remain valid well past the Entra portal maximum. A secret that does not expire stays valid after the people who handled it have left.
- ATT&CK: T1078.004
- OWASP NHI: NHI7:2025
- CWE: CWE-262
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/entra-service-principals.json

### 20. medium — NHI-PASSWORD-NEVER-EXPIRES — console-user (password)

Password or client secret is set not to expire

- Identity: `arn:aws:iam::123456789012:user/console-user`
- Platform: aws
- Owner: Vivek A
- Evidence: console-user has a console password and password_next_rotation is not_supported, which is what the credential report shows when the account password policy does not require rotation.
- Remediation: Turn on expiration for the account password, or replace the account with a managed credential that rotates. Shorten client secrets that remain valid well past the Entra portal maximum. A secret that does not expire stays valid after the people who handled it have left.
- ATT&CK: T1078.004
- OWASP NHI: NHI7:2025
- CWE: CWE-262
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/aws-credential-report.csv; samples/aws-authorization-details.json:4

### 21. medium — NHI-PASSWORD-NEVER-EXPIRES — svc-ldif-stale (password)

Password or client secret is set not to expire

- Identity: `svc-ldif-stale`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-ldif-stale has PasswordNeverExpires set, or userAccountControl includes DONT_EXPIRE_PASSWORD (0x10000).
- Remediation: Turn on expiration for the account password, or replace the account with a managed credential that rotates. Shorten client secrets that remain valid well past the Entra portal maximum. A secret that does not expire stays valid after the people who handled it have left.
- ATT&CK: T1078.002
- OWASP NHI: NHI7:2025
- CWE: CWE-262
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/ad-directory.ldif:2

### 22. medium — NHI-PASSWORD-NEVER-EXPIRES — svc-never-expire (password)

Password or client secret is set not to expire

- Identity: `svc-never-expire`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-never-expire has PasswordNeverExpires set, or userAccountControl includes DONT_EXPIRE_PASSWORD (0x10000).
- Remediation: Turn on expiration for the account password, or replace the account with a managed credential that rotates. Shorten client secrets that remain valid well past the Entra portal maximum. A secret that does not expire stays valid after the people who handled it have left.
- ATT&CK: T1078.002
- OWASP NHI: NHI7:2025
- CWE: CWE-262
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/ad-users.csv:6

### 23. medium — NHI-PRIVILEGED-GROUP — gmsa-backup$

Non-human identity is a member of a privileged group or directory role

- Identity: `gmsa-backup$`
- Platform: ad
- Owner: Vivek A
- Evidence: gmsa-backup$ is a member of Backup Operators.
- Remediation: Remove the identity from the privileged group or directory role. If it must administer something, give it a narrower role and keep privileged administration on a separate account that a service does not use.
- ATT&CK: T1078.002
- OWASP NHI: NHI5:2025
- CWE: CWE-250
- NIST SP 800-53 Rev. 5: AC-6
- Source: samples/ad-users.csv:8

### 24. medium — NHI-STALE-UNUSED — sp-stale

Stale or unused non-human identity

- Identity: `00000000-0000-4000-8000-000000000002`
- Platform: entra
- Owner: viveka.admin@viveka.lab
- Evidence: sp-stale identity last used 2025-06-01T00:00:00Z, which is more than 90 days before 2026-12-15T00:00:00Z. Last-used time is servicePrincipalSignInActivity (Microsoft Graph beta). Microsoft notes that a timestamp can include partial sign-ins and is not proof that a token was issued.
- Remediation: Disable or delete the identity if the recorded owner cannot show a current dependency. Remove unused access keys and client secrets. Confirm the last-used timestamp in the source export before disabling a production workload.
- ATT&CK: T1078.004
- OWASP NHI: NHI1:2025
- CWE: none
- NIST SP 800-53 Rev. 5: AC-2(3)
- Source: samples/entra-service-principals.json

### 25. medium — NHI-STALE-UNUSED — stale-role

Stale or unused non-human identity

- Identity: `arn:aws:iam::123456789012:role/stale-role`
- Platform: aws
- Owner: Vivek A
- Evidence: stale-role identity last used 2025-06-01T00:00:00Z, which is more than 90 days before 2026-12-15T00:00:00Z.
- Remediation: Disable or delete the identity if the recorded owner cannot show a current dependency. Remove unused access keys and client secrets. Confirm the last-used timestamp in the source export before disabling a production workload.
- ATT&CK: T1078.004
- OWASP NHI: NHI1:2025
- CWE: none
- NIST SP 800-53 Rev. 5: AC-2(3)
- Source: samples/aws-authorization-details.json

### 26. medium — NHI-STALE-UNUSED — legacy-reader (access_key_1)

Stale or unused non-human identity

- Identity: `arn:aws:iam::123456789012:user/legacy-reader`
- Platform: aws
- Owner: Vivek A
- Evidence: legacy-reader access_key_1 last used 2025-01-20T00:00:00Z, which is more than 90 days before 2026-12-15T00:00:00Z.
- Remediation: Disable or delete the identity if the recorded owner cannot show a current dependency. Remove unused access keys and client secrets. Confirm the last-used timestamp in the source export before disabling a production workload.
- ATT&CK: T1078.004
- OWASP NHI: NHI1:2025
- CWE: none
- NIST SP 800-53 Rev. 5: AC-2(3)
- Source: samples/aws-credential-report.csv; samples/aws-authorization-details.json:3

### 27. medium — NHI-STALE-UNUSED — svc-ldif-stale

Stale or unused non-human identity

- Identity: `svc-ldif-stale`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-ldif-stale identity last used 2026-01-01T00:00:00Z, which is more than 90 days before 2026-12-15T00:00:00Z.
- Remediation: Disable or delete the identity if the recorded owner cannot show a current dependency. Remove unused access keys and client secrets. Confirm the last-used timestamp in the source export before disabling a production workload.
- ATT&CK: T1078.002
- OWASP NHI: NHI1:2025
- CWE: none
- NIST SP 800-53 Rev. 5: AC-2(3)
- Source: samples/ad-directory.ldif:2

### 28. medium — NHI-STALE-UNUSED — svc-stale

Stale or unused non-human identity

- Identity: `svc-stale`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-stale identity last used 2026-01-01T00:00:00Z, which is more than 90 days before 2026-12-15T00:00:00Z.
- Remediation: Disable or delete the identity if the recorded owner cannot show a current dependency. Remove unused access keys and client secrets. Confirm the last-used timestamp in the source export before disabling a production workload.
- ATT&CK: T1078.002
- OWASP NHI: NHI1:2025
- CWE: none
- NIST SP 800-53 Rev. 5: AC-2(3)
- Source: samples/ad-users.csv:2

### 29. low — NHI-LONG-LIVED-SECRET — sp-long-lived (password_credential:00000000-0000-4000-8000-000000000204)

Credential older than the rotation window

- Identity: `00000000-0000-4000-8000-000000000004`
- Platform: entra
- Owner: viveka.admin@viveka.lab
- Evidence: sp-long-lived password_credential:00000000-0000-4000-8000-000000000204 was last set 2025-06-01T00:00:00Z, which is more than 90 days before 2026-12-15T00:00:00Z. The export does not show whether that timestamp was a creation or a rotation.
- Remediation: Rotate the credential. The export stores only the latest rotation time, so this credential is older than the window even if it was rotated once. Move the workload to a short-lived credential where the platform allows it.
- ATT&CK: T1078.004
- OWASP NHI: NHI7:2025
- CWE: none
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/entra-service-principals.json

### 30. low — NHI-LONG-LIVED-SECRET — legacy-reader (access_key_1)

Credential older than the rotation window

- Identity: `arn:aws:iam::123456789012:user/legacy-reader`
- Platform: aws
- Owner: Vivek A
- Evidence: legacy-reader access_key_1 was last set 2025-01-15T00:00:00Z, which is more than 90 days before 2026-12-15T00:00:00Z. The export does not show whether that timestamp was a creation or a rotation.
- Remediation: Rotate the credential. The export stores only the latest rotation time, so this credential is older than the window even if it was rotated once. Move the workload to a short-lived credential where the platform allows it.
- ATT&CK: T1078.004
- OWASP NHI: NHI7:2025
- CWE: none
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/aws-credential-report.csv; samples/aws-authorization-details.json:3

### 31. low — NHI-LONG-LIVED-SECRET — svc-long-lived (password)

Credential older than the rotation window

- Identity: `svc-long-lived`
- Platform: ad
- Owner: Vivek A
- Evidence: svc-long-lived password was last set 2025-06-01T00:00:00Z, which is more than 90 days before 2026-12-15T00:00:00Z. The export does not show whether that timestamp was a creation or a rotation.
- Remediation: Rotate the credential. The export stores only the latest rotation time, so this credential is older than the window even if it was rotated once. Move the workload to a short-lived credential where the platform allows it.
- ATT&CK: T1078.002
- OWASP NHI: NHI7:2025
- CWE: none
- NIST SP 800-53 Rev. 5: IA-5
- Source: samples/ad-users.csv:7

### 32. low — NHI-OWNERLESS — sp-ownerless

In-scope identity has no recorded owner

- Identity: `00000000-0000-4000-8000-000000000006`
- Platform: entra
- Owner: none recorded
- Evidence: sp-ownerless: the owners collection is empty.
- Remediation: Assign an owner before the next review: managedBy in Active Directory, an Owner tag on the IAM user or role, or an owner on the Entra service principal.
- ATT&CK: none
- OWASP NHI: none
- CWE: none
- NIST SP 800-53 Rev. 5: AC-2
- Source: samples/entra-service-principals.json

### 33. low — NHI-OWNERLESS — svc-ownerless

In-scope identity has no recorded owner

- Identity: `svc-ownerless`
- Platform: ad
- Owner: none recorded
- Evidence: svc-ownerless: managedBy is empty.
- Remediation: Assign an owner before the next review: managedBy in Active Directory, an Owner tag on the IAM user or role, or an owner on the Entra service principal.
- ATT&CK: none
- OWASP NHI: none
- CWE: none
- NIST SP 800-53 Rev. 5: AC-2
- Source: samples/ad-users.csv:5


## Inventory

| Identity | Kind | Owner | Last used | Privilege | Findings | Highest |
| --- | --- | --- | --- | --- | ---: | --- |
| svc-kerb | user | Vivek A | 2026-12-10T00:00:00Z | top | 4 | critical |
| arn:aws:iam::123456789012:user/app-admin | iam_user | missing | 2026-12-14T00:00:00Z | top | 3 | critical |
| 00000000-0000-4000-8000-000000000003 | service_principal | viveka.admin@viveka.lab | 2026-12-01T00:00:00Z | none | 2 | medium |
| app-sql | user | Vivek A | 2026-12-10T00:00:00Z | top | 2 | critical |
| arn:aws:iam::123456789012:user/legacy-reader | iam_user | Vivek A | 2025-01-20T00:00:00Z | none | 2 | medium |
| svc-ldif-stale | user | Vivek A | 2026-01-01T00:00:00Z | none | 2 | medium |
| 00000000-0000-4000-8000-000000000002 | service_principal | viveka.admin@viveka.lab | 2025-06-01T00:00:00Z | none | 1 | medium |
| 00000000-0000-4000-8000-000000000004 | service_principal | viveka.admin@viveka.lab | 2026-12-01T00:00:00Z | none | 1 | low |
| 00000000-0000-4000-8000-000000000005 | service_principal | viveka.admin@viveka.lab | 2026-12-01T00:00:00Z | none | 1 | medium |
| 00000000-0000-4000-8000-000000000006 | service_principal | missing | 2026-12-01T00:00:00Z | none | 1 | low |
| 00000000-0000-4000-8000-000000000008 | service_principal | viveka.admin@viveka.lab | 2026-12-01T00:00:00Z | top | 1 | high |
| 00000000-0000-4000-8000-000000000009 | service_principal | viveka.admin@viveka.lab | 2026-12-01T00:00:00Z | high | 1 | high |
| arn:aws:iam::123456789012:role/power-role | iam_role | Vivek A | 2026-12-01T00:00:00Z | medium | 1 | medium |
| arn:aws:iam::123456789012:role/stale-role | iam_role | Vivek A | 2025-06-01T00:00:00Z | none | 1 | medium |
| arn:aws:iam::123456789012:role/wildcard-role | iam_role | Vivek A | 2026-12-10T00:00:00Z | top | 1 | critical |
| arn:aws:iam::123456789012:user/ci-deploy | iam_user | Vivek A | 2026-12-01T00:00:00Z | none | 1 | medium |
| arn:aws:iam::123456789012:user/console-user | iam_user | Vivek A | 2026-12-10T00:00:00Z | none | 1 | medium |
| arn:aws:iam::123456789012:user/svc-cert | iam_user | Vivek A | unknown | none | 1 | medium |
| gmsa-backup$ | gmsa | Vivek A | 2026-12-01T00:00:00Z | medium | 1 | medium |
| svc-gpo-deny | user | Vivek A | 2026-12-01T00:00:00Z | none | 1 | medium |
| svc-long-lived | user | Vivek A | 2026-12-10T00:00:00Z | none | 1 | low |
| svc-never-expire | user | Vivek A | 2026-12-10T00:00:00Z | none | 1 | medium |
| svc-ownerless | user | missing | 2026-12-01T00:00:00Z | none | 1 | low |
| svc-stale | user | Vivek A | 2026-01-01T00:00:00Z | none | 1 | medium |
| 00000000-0000-4000-8000-000000000001 | service_principal | viveka.admin@viveka.lab | 2026-12-01T00:00:00Z | none | 0 | none |
| 00000000-0000-4000-8000-000000000007 | service_principal | unknown | 2026-12-01T00:00:00Z | none | 0 | none |
| 00000000-0000-4000-8000-000000000010 | service_principal | viveka.admin@viveka.lab | 2026-12-01T00:00:00Z | none | 0 | none |
| 00000000-0000-4000-8000-000000000011 | service_principal | viveka.admin@viveka.lab | 2025-01-01T00:00:00Z | none | 0 | none |
| 00000000-0000-4000-8000-000000000012 | service_principal | viveka.admin@viveka.lab | unknown | none | 0 | none |
| 00000000-0000-4000-8000-000000000013 | managed_identity | viveka.admin@viveka.lab | 2026-12-01T00:00:00Z | none | 0 | none |
| 00000000-0000-4000-8000-000000000014 | service_principal | viveka.admin@viveka.lab | 2026-12-01T00:00:00Z | none | 0 | none |
| arn:aws:iam::123456789012:role/young-role | iam_role | Vivek A | never | none | 0 | none |
| arn:aws:iam::123456789012:root | aws_root | unknown | unknown | none | 0 | none |
| arn:aws:iam::123456789012:user/audit-bot | iam_user | Vivek A | 2026-12-01T00:00:00Z | none | 0 | none |
| arn:aws:iam::123456789012:user/console-rotating | iam_user | Vivek A | 2026-12-10T00:00:00Z | none | 0 | none |
| arn:aws:iam::123456789012:user/scoped-user | iam_user | Vivek A | 2026-12-01T00:00:00Z | none | 0 | none |
| svc-admincount | user | Vivek A | 2026-12-01T00:00:00Z | none | 0 | none |
| svc-almost | user | Vivek A | 2026-12-01T00:00:00Z | none | 0 | none |
| svc-disabled | user | Vivek A | 2024-06-01T00:00:00Z | none | 0 | none |
| svc-healthy | user | Vivek A | 2026-12-01T00:00:00Z | none | 0 | none |
| svc-ldif-clean | user | Vivek A | 2026-12-01T00:00:00Z | none | 0 | none |
| svc-smartcard | user | Vivek A | 2026-12-01T00:00:00Z | none | 0 | none |

## Excluded

| Identity | Platform | Reason |
| --- | --- | --- |
| svetlana | ad | no service principal name and no service-account prefix |

## Warnings

- arn:aws:iam::123456789012:user/legacy-reader: additional_credentials_info='1'. The credential report only describes two access keys and two signing certificates; further credentials are not visible to v0.1.
