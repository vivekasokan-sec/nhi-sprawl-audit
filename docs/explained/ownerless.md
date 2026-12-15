# Ownerless

## Beginner explanation

Ownerless means the export has a place to name an owner, and that place is empty. It does not mean "we did not ask".

- Active Directory: the `managedBy` column or attribute must appear somewhere in the file. A blank value is then missing. If the column appears nowhere, the owner is unknown and there is no finding.
- AWS: if `Tags` is absent or is not a list, the owner is unknown. An empty list is missing. Owner keys are `Owner`, `owner`, `ApplicationOwner`, and `application-owner`.
- Entra: if the `owners` property is absent, the owner is unknown. An empty array is missing.

The rule id is `NHI-OWNERLESS`. There is no ATT&CK id and no OWASP NHI id. NIST AC-2 (assign account managers) is the mapping. Severity is low, or medium if the account is privileged.

## A simple example

`svc-viveka-own` in the lab has no `managedBy`. Other users in the same LDIF do. The finding is `NHI-OWNERLESS` at low. The built-in `krbtgt` account is the same shape, so it is reported too.

## Why it matters

If nobody is named, nobody rotates the credential or removes the account when the job ends. That is the gap the Midnight Blizzard guidance points at when it says to review who still has access. The finding tells you the export recorded no owner. It does not tell you who the owner should be.
