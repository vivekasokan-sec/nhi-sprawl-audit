# Validation

Date: 2026-12-15.

This file records what was actually run. Synthetic sample rates are in the README. They did not change when the sample host names were renamed to `viveka.lab`.

## Environment

| Item | Version |
| --- | --- |
| Host | Ubuntu 24.04.5 LTS |
| Python | 3.12.3 |
| Samba AD DC | 2:4.19.5+dfsg-4ubuntu9.10 |
| iproute2 | 6.1.0-1ubuntu6.4 |
| ldap-utils | 2.6.10+dfsg-0ubuntu0.24.04.1 |
| Tool | nhi-sprawl-audit 0.1.0 |
| Reference clock | 2026-12-15T00:00:00Z |

Docker is not installed. LocalStack was not run. No container was started. `VIVEKA-FTS`, `VIVEKA-CL2`, `VIVEKA-CA`, and `VIVEKA-SQL` were not built. `VIVEKA-WEB` is the HTTP server, not a file-transfer server.

## Test lab

Vivek A built a 3-machine lab: a domain controller, a web server, and a client. Each machine is a Linux network namespace on a bridge, plus its own hostname namespace. `hostname` inside the machine prints `VIVEKA-DC`, `VIVEKA-WEB`, or `VIVEKA-CL1`. The VM that runs the script keeps its own hostname. Addresses are from the documentation range 192.0.2.0/24 (RFC 5737). The lab password is generated into a mode-600 file, used for provisioning and the LDAPS bind, checked so that it does not appear in the export, and shredded at the end. It is not in this repository.

```mermaid
flowchart LR
  CL1["VIVEKA-CL1<br/>192.0.2.12<br/>ldapsearch and the audit"]
  WEB["VIVEKA-WEB<br/>192.0.2.11<br/>HTTP :8080"]
  DC["VIVEKA-DC<br/>192.0.2.10<br/>Samba AD<br/>viveka.lab"]
  CL1 -->|"LDAPS export"| DC
  CL1 -->|"HTTP GET README"| WEB
```

| Name | Role | OS / image | What was planted |
| --- | --- | --- | --- |
| `VIVEKA-DC` (`viveka-dc`) | Domain controller. DNS `viveka.lab`, NetBIOS `VIVEKA`, function level 2008 R2 | Samba 2:4.19.5+dfsg-4ubuntu9.10. `hostname` prints `VIVEKA-DC`. Address 192.0.2.10 | The accounts below. `managedBy` was added to the User class because Samba does not allow it on users until the schema says so |
| `VIVEKA-WEB` (`viveka-web`) | Web server. A small Python 3.12.3 socket program bound to 192.0.2.11:8080. Not Samba, and not `python -m http.server` | `hostname` on that process prints `VIVEKA-WEB`. Computer account `VIVEKA-WEB` | A README whose text is `viveka.lab web page. No secrets.` |
| `VIVEKA-CL1` (`viveka-cl1`) | Client | ldap-utils 2.6.10. `hostname` prints `VIVEKA-CL1`. Address 192.0.2.12. Computer account `VIVEKA-CL1` | `ldapsearch` over LDAPS, then `nhi-sprawl-audit` on that export |

The bridge address is 192.0.2.1 (`br-viveka`). Host bridge netfilter was turned off for the run so the namespaces could reach each other, and restored afterwards.

| Account | What was set | Result |
| --- | --- | --- |
| `svc-viveka-stale` | Last logon 2026-01-01, workstation `VIVEKA-WEB`, owner set, SPN `HTTP/stale.viveka.lab` | `NHI-STALE-UNUSED` medium |
| `svc-viveka-ok` | Last logon 2026-12-10, workstation, owner, SPN | No finding |
| `svc-viveka-krb` | Domain Admins, SPN `MSSQLSvc/sql.viveka.lab:1433`, no workstation list, owner set, recent logon | `NHI-PRIVILEGED-GROUP` high, `NHI-SPN-ON-PRIVILEGED` critical, `NHI-INTERACTIVE-SERVICE-ACCOUNT` high |
| `svc-viveka-own` | No `managedBy`, workstation set, recent logon, SPN | `NHI-OWNERLESS` low |
| `svc-viveka-exp` | Password set not to expire, workstation, owner, recent logon, SPN | `NHI-PASSWORD-NEVER-EXPIRES` medium |
| `svc-viveka-old` | Meant to be a long-lived password. Samba refused a historical `pwdLastSet`. Recent logon, owner, workstation | No finding. This is a miss |
| `svc-viveka-backup` | Backup Operators, SPN `HTTP/backup.viveka.lab`, workstation `VIVEKA-WEB`, owner, recent logon | `NHI-PRIVILEGED-GROUP` medium, `NHI-SPN-ON-PRIVILEGED` high |
| `viveka.admin` | Domain Admins, display name Vivek A, no SPN, name does not use a service prefix | Excluded. Out of scope |
| `krbtgt` | Built in. SPN `kadmin/changepw`. No `managedBy` while other users have it | `NHI-OWNERLESS` low. Not planted |

Also excluded, as intended: `Administrator`, `Guest`, `viveka.admin`, and the computer accounts `VIVEKA-DC$`, `VIVEKA-WEB$`, and `VIVEKA-CL1$`.

As each machine started, the script printed:

```text
lab: hostname VIVEKA-DC
lab: hostname VIVEKA-WEB
lab: hostname VIVEKA-CL1
```

After the web server answered, it printed the name it asked for and the name `hostname` returned. The web line is the web server process. The other two are the hostname namespace that machine's commands run in:

```text
VIVEKA-DC VIVEKA-DC
VIVEKA-WEB VIVEKA-WEB
VIVEKA-CL1 VIVEKA-CL1
```

`sql.viveka.lab` in an SPN is a service label. No machine named `VIVEKA-SQL` was running.

Command:

```bash
bash validation/build_lab.sh
```

Measured on 2026-12-15:

| | |
| --- | --- |
| In scope | 8 |
| Excluded | 6 |
| Findings | 9 |
| Planted conditions detected | 8 of 8 |
| Planted conditions missed | 1 (`svc-viveka-old` rotation, Samba limitation below) |
| Findings on `svc-viveka-ok` | 0 |

Summary line from the client:

```text
findings=9 critical=1 high=3 medium=3 low=2
```

### What the lab could not show

Samba 4.19 accepts `pwdLastSet` only as `0` or `-1` (`password_hash.c`). A historical filetime is rejected. `whenCreated` is system-only, so the account age cannot be backdated. A brand-new account with `pwdLastSet` 0 is not "never rotated" under the 90-day rule, because the account itself is not 90 days old. `NHI-NEVER-ROTATED` and `NHI-LONG-LIVED-SECRET` are therefore not demonstrated here. The labelled samples still cover both rules.

`NHI-OVERBROAD-PERMISSION` is not an AD rule. It is covered by the AWS check below and by the samples.

The built-in `krbtgt` finding is real for this export: the account has a service principal name, so it is in scope, and `managedBy` is missing. It is not one of the planted cases.

## Published AWS policies

Downloaded at verify time from the MAMIP mirror of AWS managed policies and not stored in this repository. The mirror's repository license is GPL-3.0. The check feeds each document to `nhi-sprawl-audit` as an inline policy, and also attaches the AWS managed ARN with no document. The synthetic account id is `123456789012` and the alias is `viveka-lab`. Each role has an owner tag `Vivek A` and a last-used date of 2026-12-10, so the only finding is the permission finding.

Command: `python3 validation/check_public.py`

| Policy | Inline document | Managed ARN |
| --- | --- | --- |
| AdministratorAccess | critical (`Action *` on `Resource *`) | critical |
| IAMFullAccess | high (the document includes `iam:*` on `Resource *`) | high |
| PowerUserAccess | high (the document uses `NotAction` on `Resource *`) | medium |

The ARN row for PowerUserAccess is medium because the fixed managed-policy table says so. The inline row is high because the statement rule treats any `NotAction` on `Resource *` as high. Both numbers came out of the same run. This is a limit of the two code paths, not a second policy.

## Microsoft Graph and Entra pages

Downloaded at verify time and not stored here. License of the Graph metadata repository is MIT. The check uses the public documentation pages.

| Check | Result |
| --- | --- |
| Graph application permission ids `19dbc75e-c2e2-444c-a770-ec69d8559fc7`, `1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9`, `06b708a9-e830-4db3-a914-8e69da51d44f`, `9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8` | Present on the permissions reference |
| Delegated Directory.ReadWrite.All `c5366453-9fb0-48a5-a156-24f0c49a4b84` | Present on that page, and not in the flagged set |
| Entra role template ids for Global Administrator, Privileged Role Administrator, Privileged Authentication Administrator, Application Administrator, Cloud Application Administrator, Hybrid Identity Administrator | Present on the Entra built-in roles page |
| Global Reader `f2ef992c-3afb-46b9-b7cf-a126ee74c451` | Present on that page, and not in the flagged set |
| `servicePrincipal` properties `appId`, `passwordCredentials`, `keyCredentials`, `accountEnabled`, `servicePrincipalType`, `owners`, `appRoleAssignments` | Present on the Graph resource page |
| `servicePrincipalSignInActivity` | The beta page mentions `appId` and `lastSignIn` |

`createdDateTime` was not in the HTML of the servicePrincipal resource page. The parser still accepts it when an export includes it. That property was not confirmed from this HTML download.

## Sample rates

`nhi-sprawl-audit evaluate --samples samples` still prints `detection_rate=1.0000` and `false_positive_rate=0.0000` with `labelled_positives=32` and `labelled_negatives=45`. Renaming sample host names to `viveka.lab` did not change those counts. The sample measurement is agreement with labels, not a production false-positive study.
