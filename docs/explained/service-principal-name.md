# Service principal name

## Beginner explanation

A service principal name, or SPN, is a label on an Active Directory account that says which service the account runs. An example is `MSSQLSvc/sql.viveka.lab:1433` or `HTTP/stale.viveka.lab`. Kerberos uses that label.

The rule `NHI-SPN-ON-PRIVILEGED` fires when a user account has an SPN and is also in a privileged group. Group managed service accounts, standalone managed service accounts, and computer accounts are not flagged by this rule.

## A simple example

`svc-viveka-krb` is in Domain Admins and has `MSSQLSvc/sql.viveka.lab:1433`. That name is a service label on the account. The lab did not run a machine called `VIVEKA-SQL`. The lab report shows `NHI-SPN-ON-PRIVILEGED` at critical, because Domain Admins is top tier. `svc-viveka-backup` is in Backup Operators (medium tier) and has `HTTP/backup.viveka.lab`, so the same rule is high, not critical.

## Why it matters

ATT&CK T1558.003 is Kerberoasting. The finding does not mean Kerberoasting happened. It means a privileged account still has an SPN, which is the condition that technique uses. T1078.002 (Domain Accounts) is cited with it. The remediation is to take the privileged membership off the service account, or to move the SPN to an account that is not privileged. The report does not describe how to request a ticket.
