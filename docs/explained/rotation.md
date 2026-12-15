# Rotation and secrets that do not expire

## Beginner explanation

Rotation means the password or key was replaced. This tool looks at timestamps. It cannot see a rotation that the export does not record.

Two different findings:

- `NHI-NEVER-ROTATED`: the password was never set after creation (`pwdLastSet` is 0 or empty), or the rotation time is within 24 hours of the account's creation, and the credential is older than 90 days.
- `NHI-LONG-LIVED-SECRET`: the credential was rotated at least once, but that rotation is still older than 90 days.

A third finding, `NHI-PASSWORD-NEVER-EXPIRES`, is not about age. It means the export says the password or client secret is set so that it does not expire. On Active Directory that is the "password never expires" flag (`userAccountControl` bit 0x10000, so 66048 is a normal account with that flag). On AWS it is a console password whose `password_next_rotation` is `not_supported`. The root account is not treated that way. On Entra it is a password credential (not a key credential) whose end date is in 2099 or later, or whose lifetime is longer than 730 days.

Group managed service accounts and standalone managed service accounts are skipped for rotation, expiry, interactive logon, and "SPN on a privileged account". They are assumed to be rotating. Privileged membership is still reported.

## A simple example

In the samples, one account has `pwdLastSet` at creation and is old enough, so it is never-rotated. Another was rotated once, long ago, so it is long-lived. `svc-viveka-exp` in the lab was set with `samba-tool user setexpiry --noexpiry`, and the export produced `NHI-PASSWORD-NEVER-EXPIRES`.

## Why it matters

OWASP NHI7:2025 is Long-Lived Secrets. NIST IA-5 is Authenticator Management, the requirement to change or refresh authenticators. IA-5(1) is password composition and is not cited. CWE-262 (Not Using Password Aging) is used only for the never-expires rule. An access key is not a password, so it does not get CWE-262.

The lab could not plant a years-old `pwdLastSet`. Samba 4.19 only accepts `0` or `-1`. The samples still cover those two rules. See [VALIDATION.md](../../VALIDATION.md).
