# Third-party notices

This file credits material that is actually used in this repository.
Explanations elsewhere in the tree are original. Public AWS managed-policy
documents and Microsoft Graph metadata are downloaded by
`validation/check_public.py` into a temporary directory and are not stored here.

## OWASP Non-Human Identities Top 10

Identifiers and short titles from OWASP lists are used with credit to OWASP. The OWASP Non-Human Identities Top 10 is licensed under CC BY-SA 4.0, https://creativecommons.org/licenses/by-sa/4.0/. No OWASP descriptive text is copied.

The titles used are NHI1:2025 Improper Offboarding, NHI5:2025 Overprivileged NHI, NHI7:2025 Long-Lived Secrets, and NHI10:2025 Human Use of NHI, as named on the [2025 list](https://owasp.org/www-project-non-human-identities-top-10/2025/). The other six entries are not included. The mapping from those four titles to this tool's rules was written for this project.

Source page checked on 2026-12-15: https://owasp.github.io/www-project-non-human-identities-top-10/2025/top-10-2025/

## MITRE ATT&CK

MITRE ATT&CK® is used under the ATT&CK Terms of Use, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/. The MITRE Corporation grants a non-exclusive, royalty-free license to use ATT&CK for research, development, and commercial purposes. Any copy made for such purposes is authorized provided that MITRE's copyright designation and this license are reproduced in the copy. "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

Identifiers and names used: T1078 Valid Accounts, T1078.002 Valid Accounts: Domain Accounts, T1078.004 Valid Accounts: Cloud Accounts, T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting.

## CWE

CWE™ names and identifiers are used under the CWE Terms of Use, https://cwe.mitre.org/about/termsofuse.html: free to use for research, development and commercial purposes, on the condition that MITRE's copyright designation and the license are reproduced in any copy.

Copyright © 2006–2026, The MITRE Corporation.

Identifiers and names used: CWE-250 Execution with Unnecessary Privileges, CWE-262 Not Using Password Aging.

## NIST SP 800-53

Control identifiers AC-2, AC-2(3), AC-6, and IA-5, from NIST SP 800-53 Rev. 5, https://doi.org/10.6028/NIST.SP.800-53r5. The short names next to those ids in `src/nhi_sprawl_audit/frameworks.py` are the control names. The control catalog text is not copied.

## Runtime and development packages

There are no runtime dependencies. Development tools are installed from PyPI by `requirements-dev.lock`. They are not copied into this repository.

## Samples

Files under `samples/` are synthetic lab data, including the account alias `viveka-lab` and the AWS example account `123456789012`. They are not copies of a customer export or of an AWS managed-policy document.
