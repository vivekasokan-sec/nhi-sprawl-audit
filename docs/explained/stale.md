# Stale or unused

## Beginner explanation

Stale means the export shows that the account or the key has not been used for longer than the window. The default window is 90 days. "Never used" counts only when the export says that, and the account is also old enough.

The rule id is `NHI-STALE-UNUSED`. Severity is medium, or high if the account is privileged.

## A simple example

`svc-stale` last logged on at 2026-01-01. The sample clock is 2026-12-15. That is more than 90 days, so the finding fires. `svc-healthy` logged on recently, so it does not.

In the lab, `svc-viveka-stale` has `lastLogonTimestamp` set to 2026-01-01. The client export produced `NHI-STALE-UNUSED` at medium.

## Why it matters

An unused service account is still a valid credential. OWASP NHI1:2025 (Improper Offboarding) is the category used here. NIST AC-2(3) is Disable Accounts. ATT&CK T1078.002 (Domain Accounts) or T1078.004 (Cloud Accounts) names the later abuse of a valid account. The finding does not mean that abuse was seen.

`lastLogonTimestamp` can lag by about 14 days. Do not set `--stale-days` below that lag and then treat the result as exact. An Entra service principal with no sign-in row is unknown, not stale.
