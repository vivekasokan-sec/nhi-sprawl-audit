# ATT&CK

## Beginner explanation

MITRE ATT&CK is a public catalog of attacker techniques. This tool cites a technique when the condition in the export makes that technique easier. The citation is not a claim that the technique was observed, and the report does not describe the technique's steps. The names are used under the ATT&CK terms recorded in [NOTICE](../../NOTICE) and [THIRD_PARTY.md](../../THIRD_PARTY.md).

The ids used here:

| Id | Name | Where it is used |
| --- | --- | --- |
| T1078.002 | Valid Accounts: Domain Accounts | Active Directory findings |
| T1078.004 | Valid Accounts: Cloud Accounts | AWS and Entra findings |
| T1558.003 | Steal or Forge Kerberos Tickets: Kerberoasting | Only `NHI-SPN-ON-PRIVILEGED` |

T1078.001 and T1078.003 are not used. `NHI-OWNERLESS` has no ATT&CK id.

## A simple example

A stale domain service account is cited as T1078.002 because a valid domain account that nobody uses is still a valid account. The finding's evidence is the old logon timestamp, not a logon from an attacker.

## Why it matters

A reader who already speaks ATT&CK can see which condition maps to which technique. The mapping was checked on 2026-12-15 against the pages named in `src/nhi_sprawl_audit/frameworks.py`. If a page and this table disagree, the page wins and the code should change.
