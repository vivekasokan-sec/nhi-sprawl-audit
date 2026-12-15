# Security

`nhi-sprawl-audit` is an offline reader. Version 0.1 does not open a network connection and does not call Active Directory, AWS, or Microsoft Graph. It writes only the files you ask it to write.

CSV cells that start with `=`, `+`, `-`, `@`, a tab, or a carriage return are prefixed with a quote. Markdown text from an export is escaped so a name cannot close a table or be read as HTML. `secretText` and key material from an Entra export are discarded and are not written into the warning.

GitHub Actions are pinned by commit SHA. The tag workflow's build job (`contents: read`) installs, builds the distributions, and writes a CycloneDX SBOM. A separate attest job downloads those artifacts and is the only job with `id-token: write` and `attestations: write`. It runs only on tags. pytest is locked at 9.2.0, above the 9.0.3 fix for CVE-2025-71176. setuptools is locked at 84.2.1.

Authorized use: run it only on exports from systems you own or are explicitly authorized to assess.

## Reporting

Report a vulnerability by opening a private security advisory on the repository, or by contacting the author, Vivek Asokan, through the contact published on that repository. Do not file a public issue that contains an export, a credential, a tenant identifier, or an account name from a real environment.

Please include the version (`nhi-sprawl-audit --version`), the command line with paths removed, and a synthetic export that reproduces the problem.

## What a report should not include

Do not send live credential reports, LDIF dumps, or Graph exports. The sample files under `samples/` are synthetic. If a parser crash needs a fixture, replace every name, ARN, object id, and timestamp with obviously fake values before you attach it.

## Scope of this file

This policy covers the tool itself: parsing, report generation, and the published repository. It does not cover the identity systems you choose to export.
