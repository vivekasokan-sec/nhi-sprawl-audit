# nhi-sprawl-audit

Offline audit of [non-human identity](docs/explained/non-human-identity.md) sprawl in Active Directory, AWS IAM, and Microsoft Entra exports.

![Terminal demo: hostnames VIVEKA-DC, VIVEKA-WEB, and VIVEKA-CL1, then the sample audit](docs/demo/audit.gif)

Authorized use: only run it on exports from systems you own or are explicitly authorized to assess. The tool reads the files you pass it. It does not connect to Active Directory, AWS, Microsoft Graph, or any other API.

## The problem

A non-human identity is an account that a program uses: a service account, a cloud key, or an app registration. They pile up after the job that needed them is gone. The password still works. The key still signs requests. Nobody can name the owner.

In January 2024 Microsoft reported that Midnight Blizzard signed in to a legacy test-tenant account that had no multi-factor authentication, then used a legacy test OAuth application that already had broad access, including full access to Exchange Online mailboxes. Microsoft's responder guidance says to review the privileges of identities, users, service principals, and Microsoft Graph applications.

Source: [Midnight Blizzard: Guidance for responders on nation-state attack](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/), Microsoft Security Blog, 25 January 2024.

## Why it matters now

In August 2025 Google Threat Intelligence Group reported widespread theft of OAuth tokens from the Salesloft Drift integration, used to pull data from many Salesforce instances: a non-human credential, not a stolen password. Source: [Data theft from Salesforce instances via Salesloft Drift](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift), 26 August 2025.

On 14 March 2025 CISA published eviction countermeasures for service accounts: [CM0028](https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0028) (reset service-account passwords) and [CM0041](https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0041) (disable interactive logon for service accounts). In 2025 OWASP published the [Non-Human Identities Top 10](https://owasp.org/www-project-non-human-identities-top-10/2025/), a public list of the ways these accounts go wrong.

## The gap

Those reviews still start from a live system, or from one product's export at a time. A file you already downloaded is a different job. A column that was never in the export is not the same thing as an empty owner. [How it works](docs/explained/how-it-works.md).

## Where this fits

This complements a review that connects to the directory or the cloud. It answers a different question: from Active Directory, AWS IAM, and Entra exports you already hold, which non-human identities are [stale](docs/explained/stale.md), [not rotated](docs/explained/rotation.md), set not to expire, [highly privileged](docs/explained/privileged-group.md), [missing an owner](docs/explained/ownerless.md), carrying an [over-broad permission](docs/explained/over-broad-permission.md), or able to be used for [interactive logon](docs/explained/interactive-logon.md). A missing column stays "unknown". It is not treated as a finding. See [What it does not do](docs/explained/how-it-works.md#what-version-01-does-not-do).

## Findings

Measured on 15 December 2026. The full tables are in [VALIDATION.md](VALIDATION.md).

Labelled synthetic samples, `nhi-sprawl-audit evaluate --samples samples`:

```text
labelled_positives=32
true_positives=32
false_negatives=0
labelled_negatives=45
false_positives=0
true_negatives=45
detection_rate=1.0000
false_positive_rate=0.0000
unlabelled_findings=0
limitation_cases=1
limitation_mismatches=0
```

The same files at `--reference-time 2026-12-15T00:00:00Z` produce `findings=33 critical=4 high=7 medium=17 low=5`. Those rates are agreement with labels written for these fake files. They are not a field false-positive rate. One labelled case, `svc-gpo-deny`, is left out of both rates because a Group Policy deny is not in the LDIF. More answers are in the [FAQ](docs/faq.md).

Vivek A built a 3-machine lab: `VIVEKA-DC` (a Samba domain controller for `viveka.lab`), `VIVEKA-WEB` (an HTTP server), and `VIVEKA-CL1` (the client that exports the directory and runs this tool). On each machine, `hostname` prints that machine's name. That export produced 9 findings (`critical=1 high=3 medium=3 low=2`): 8 conditions planted on purpose, plus the built-in `krbtgt` account, which has a [service principal name](docs/explained/service-principal-name.md) and no owner. The lab could not plant a years-old password timestamp, because this Samba version refuses it. The synthetic samples still cover that rule. Rebuild steps are in [Lab setup](docs/lab-setup.md).

Published AWS managed policies, downloaded at verify time and not stored: AdministratorAccess critical, IAMFullAccess high, PowerUserAccess high on the inline document and medium on the managed ARN.

Sample report summary (`docs/sample-output/report.md`):

```text
In-scope identities: 42
Excluded identities: 1
Findings: 33
critical 4 / high 7 / medium 17 / low 5
```

The report opens with `NHI-OVERBROAD-PERMISSION` on `wildcard-role` (`Action *` on `Resource *`, critical).

## Quick start

You need Python 3.11 or newer. The sample files under `samples/` are fake. The cloud account alias is `viveka-lab`. Host names use `viveka.lab`.

1. Download this repository and enter the directory.
2. Install the tool and the pinned development tools. `make verify` does not do this step.

```bash
python3 -m pip install --require-hashes -r requirements-dev.lock
python3 -m pip install --no-deps -e .
```

The same two commands are `make install`. `requirements-dev.lock` pins pytest at 9.2.0. That is above the 9.0.3 fix for CVE-2025-71176. Do not install pytest 9.0.2 or earlier.

3. Check the install:

```bash
nhi-sprawl-audit --version
```

Expected output:

```text
nhi-sprawl-audit 0.1.0
```

4. Run the audit at the fixed clock the samples were labelled with:

```bash
nhi-sprawl-audit audit \
  --ad-csv samples/ad-users.csv \
  --ad-ldif samples/ad-directory.ldif \
  --aws-credential-report samples/aws-credential-report.csv \
  --aws-authorization-details samples/aws-authorization-details.json \
  --entra-service-principals samples/entra-service-principals.json \
  --entra-signin-activities samples/entra-signin-activities.json \
  --reference-time 2026-12-15T00:00:00Z \
  --output-dir ./nhi-sprawl-audit-out
```

Expected summary line:

```text
findings=33 critical=4 high=7 medium=17 low=5
```

5. Open `nhi-sprawl-audit-out/report.md`. A copy is in [docs/sample-output/report.md](docs/sample-output/report.md). Exit status is 0 when the files are written, 2 when an export cannot be parsed, and 1 when you pass `--fail-on` and a finding is at least that severe. If the command fails or a report looks empty, start with [Troubleshooting](docs/troubleshooting.md).

| File | What it is |
| --- | --- |
| `report.md` | The review you read |
| `findings.csv` | One row per finding, safe to open in a spreadsheet |
| `inventory.csv` | One row per identity |
| `report.json` | The same report for another program |
| `report.sarif` | [What is a SARIF file?](docs/explained/sarif.md) |

Each finding has a severity (critical, high, medium, or low), a rule id such as `NHI-STALE-UNUSED`, the account it applies to, the evidence from the export, and a short remediation. Rank is severity, then score, then rule id.

## Problem background

- Microsoft Security Blog, "Midnight Blizzard: Guidance for responders on nation-state attack", 25 Jan 2024. https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/
- Google Threat Intelligence Group, Salesloft Drift OAuth token theft, 26 Aug 2025. https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift
- OWASP Non-Human Identities Top 10 (2025). https://owasp.org/www-project-non-human-identities-top-10/2025/
- MITRE ATT&CK, Valid Accounts: Cloud Accounts (T1078.004). https://attack.mitre.org/techniques/T1078/004/
- Marios Gyftos and Nikos Vourdas, "May the Least Privilege Be With You: Exposing the Dark Side of Azure Service Principal Permissions", Cloud Village, DEF CON 33, 8–10 August 2025. https://www.cloud-village.org/dc33

## Our approach

Reads exports that you already have (AD LDIF and CSV, AWS credential and authorization reports, Entra service principals and sign-in activity) and flags non-human identities that are stale, ownerless, over-privileged, unrotated or used for interactive sign-in, each with the rule that fired.

## Third-party components and data

- OWASP NHI Top 10 titles NHI1, NHI5, NHI7 and NHI10, CC BY-SA 4.0, credited in [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md).
- MITRE ATT&CK and CWE ids and names, used under the MITRE terms ([NOTICE](NOTICE)).
- No runtime dependencies. Public AWS and Microsoft Graph data used for validation is downloaded at verify time and not stored.

## Related open-source tools

[Prowler](https://github.com/prowler-cloud/prowler) (Apache-2.0), [Cloudsplaining](https://github.com/salesforce/cloudsplaining) (BSD-3-Clause), [PMapper](https://github.com/nccgroup/PMapper) (AGPL-3.0), [ROADtools](https://github.com/dirkjanm/ROADtools) (MIT), [AzureHound](https://github.com/SpecterOps/AzureHound) (GPL-3.0).

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

## Known limits

- The `false_positive_rate=0.0000` figure above is agreement with the labelled samples. A production export will not look like that.
- The tool does not read Group Policy user rights, so an interactive-logon deny that exists only in a GPO is invisible. See [Interactive logon](docs/explained/interactive-logon.md).
- It does not compute effective cloud permissions. `s3:*` on `*` is not flagged. A permissions boundary is named in a warning and then ignored.
- `lastLogonTimestamp` can be up to about 14 days behind. The default stale window is 90 days.
- Entra sign-in is a separate beta export. A service principal with no row is "unknown", not stale.

[![CI](https://github.com/vivekasokan-sec/nhi-sprawl-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/nhi-sprawl-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[CHANGELOG](CHANGELOG.md) · [CITATION](CITATION.cff) · [CONTRIBUTING](CONTRIBUTING.md) · [ROADMAP](ROADMAP.md) · [SECURITY](SECURITY.md)

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.
