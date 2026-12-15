# Interactive logon

## Beginner explanation

Interactive logon means a person can sign in at a keyboard, or with a remote desktop, using that account. A service account does not need that. This tool cannot see logon events. It only reads the account's workstation list.

The rule `NHI-INTERACTIVE-SERVICE-ACCOUNT` fires for an enabled Active Directory user that does not require a smart card, when the export shows an empty workstation list. If the workstation attribute is missing from the whole file, the result is unknown and there is no finding. If some accounts have a workstation list and this one does not, the list is empty and the finding fires.

A Group Policy that denies interactive logon is not in an LDIF or a user CSV. The sample account `svc-gpo-deny` is that case. It is labelled and left out of the detection rate and the false-positive rate.

Disabled accounts are skipped for this rule. Group managed service accounts are skipped.

## A simple example

In the lab, every planted service account except `svc-viveka-krb` has `userWorkstations` set to `VIVEKA-WEB` (the web server that was actually running) or, for `viveka.admin`, `VIVEKA-CL1`. `svc-viveka-krb` has no workstation list. The export produced `NHI-INTERACTIVE-SERVICE-ACCOUNT` at high, because the account is also privileged.

## Why it matters

OWASP NHI10:2025 is Human Use of NHI. Here it means the account can be used interactively. The export does not show that a person did so. CWE-250 and NIST AC-6 apply. ATT&CK T1078.002 names domain-account abuse, not a completed logon.
