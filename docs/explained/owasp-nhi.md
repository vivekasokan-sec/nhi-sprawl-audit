# OWASP Non-Human Identities Top 10

## Beginner explanation

The OWASP Non-Human Identities Top 10 (2025) is a public list of the main ways non-human accounts go wrong. This tool uses four of those categories, and only where the category matches the evidence in the export. The four short titles are used under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The sentences on this page were written for this project. Credit is in [NOTICE](../../NOTICE) and [THIRD_PARTY.md](../../THIRD_PARTY.md).

| Id | Category | Rule |
| --- | --- | --- |
| NHI1:2025 | Improper Offboarding | Stale or unused |
| NHI5:2025 | Overprivileged NHI | Privileged membership, SPN on a privileged account, over-broad permission |
| NHI7:2025 | Long-Lived Secrets | Never rotated, long-lived secret, password or client secret set not to expire |
| NHI10:2025 | Human Use of NHI | Interactive-logon-capable service account |

NHI10 here means the account can be used interactively. The export does not show that a person did so.

NHI2, NHI3, NHI4, NHI6, NHI8, and NHI9 are not mapped. Ownerless identities are NIST AC-2 and are not forced onto NHI1. NHI1 is only the stale rule.

There is no "LLM 2026" id in this tool. The NHI 2025 ids above are the ones that match these rules.

## A simple example

`svc-viveka-stale` is NHI1 because the directory says the account has not logged on since 2026-01-01. `svc-viveka-krb` is NHI5 because it is in Domain Admins and still has a service principal name.

## Why it matters

A finding that names NHI7 is talking about a credential that stays valid too long. A finding that names NHI5 is talking about privilege. Mixing those up hides which problem to fix first. The pages that were checked are listed in `src/nhi_sprawl_audit/frameworks.py`.
