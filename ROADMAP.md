# Roadmap

Version 0.1 reads offline exports and writes a ranked report. The next three versions stay on that job. None of them adds a live directory, IAM, or Graph client, and none of them becomes an effective-permission engine.

## 0.2.0

Accept an optional export of user-rights assignments so a Group Policy deny of interactive logon can be counted. When that export is absent, keep today's behaviour: an empty workstation list on an enabled user is the interactive-logon finding, and `svc-gpo-deny` stays a labelled limitation.

## 0.3.0

Read more than the two access keys in the credential report when the caller supplies the extra pages that `additional_credentials_info` only summarizes. Until those pages are supplied, keep the warning and do not invent the missing keys. Service-specific credentials stay out of scope until an export that actually contains them is defined.

## 0.4.0

State ignored permissions boundaries and service control policies more clearly in the report, so a reviewer can see that a finding is an attached policy and not an effective grant. Do not evaluate the boundary. Do not add an attack-path or policy-simulation mode.

Samba's refusal to store a historical `pwdLastSet` is a lab limit, not a tool limit. A later lab note can record a directory that does allow it. The rule itself already handles a real LDIF that contains an old timestamp.
