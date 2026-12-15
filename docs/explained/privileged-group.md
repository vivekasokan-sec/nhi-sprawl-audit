# Privileged group

## Beginner explanation

A privileged group is a directory group or a cloud role that can administer other accounts. This tool flags membership. It does not flag a direct permission by itself under this rule. Direct admin permissions are the [over-broad](over-broad-permission.md) rule.

The match is the exact group CN or the exact Entra role template id. A group named "Domain Admins Backup" is not Domain Admins. `adminCount` is ignored.

## A simple example

In the lab, `svc-viveka-krb` is in Domain Admins. That is top tier, so `NHI-PRIVILEGED-GROUP` is high. `svc-viveka-backup` is in Backup Operators. That is medium tier, so the same rule is medium.

Top tier Active Directory groups: Enterprise Admins, Domain Admins, Administrators, Schema Admins.

Medium tier: Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins, Group Policy Creator Owners.

Entra roles that are flagged: Global Administrator, Privileged Role Administrator, Privileged Authentication Administrator, Application Administrator, Cloud Application Administrator, Hybrid Identity Administrator. Global Reader is on the same Microsoft page and is not flagged.

Add another name with `--privileged-group`. That flag records the extra group at the high tier.

## Why it matters

OWASP NHI5:2025 is Overprivileged NHI. CWE-250 is Execution with Unnecessary Privileges. NIST AC-6 is Least Privilege. A service account in Domain Admins can change the directory, which is more than a backup job needs.
