# Changelog

## Unreleased

## 0.1.1 - 2026-12-26

- Updated the development dependencies `ruff` to 0.17.8 and `mypy` to 2.5.0.

Documentation and licence notices. The README now leads with the problem, why it matters, the gap, and the measured results. `NOTICE` and `THIRD_PARTY.md` credit the OWASP Non-Human Identities Top 10 (CC BY-SA 4.0) and reproduce the MITRE ATT&CK and CWE notices. Those files ship in the sdist and the wheel. `make verify` no longer installs packages; use `make install`.

## 0.1.0 — 2026-12-15

First release. Offline audit of Active Directory CSV and LDIF, the IAM credential report, `get-account-authorization-details` JSON, and Microsoft Graph service-principal JSON.

Nine rules: stale or unused, never rotated, long-lived secret, password or client secret set not to expire, privileged membership, service principal name on a privileged account, interactive-logon-capable service account, missing owner, and over-broad cloud permission.

Reports: Markdown, CSV, JSON, and SARIF 2.1.0. CSV formula prefixes and Markdown markup from exports are escaped. No live API calls.

Labelled samples use the `viveka.lab` names. `make verify` repeats the sample rates, the public AWS and Entra checks, and the three-machine lab when Samba is available.
