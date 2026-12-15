# Contributing

Authorized use applies to development too. Fixtures stay synthetic. Do not add a live directory, IAM, or Graph client in a patch that claims to be a bugfix of 0.1.

## Checks

Python 3.11 or newer.

```bash
python3 -m pip install --require-hashes -r requirements-dev.lock
python3 -m pip install --no-deps -e .
make verify
```

`make verify` runs lint, types, tests, the sample-rate compare, the public AWS and Entra checks, and the Samba lab. The lab needs root and Samba. The public checks download documentation and do not commit it.

A rule change needs a counted positive and a counted negative in `samples/manifest.json`, or an explicit `counts: false` limitation with a reason. Run:

```bash
nhi-sprawl-audit evaluate --samples samples
```

If the detection rate or the false-positive rate changes, update the measured block in `README.md` from that command's output. Do not round it and do not replace it with a hand-written estimate.

## Framework identifiers

MITRE ATT&CK, OWASP Non-Human Identities Top 10, CWE, and NIST SP 800-53 identifiers live in `src/nhi_sprawl_audit/frameworks.py`. Add one only after you have opened the current public page and copied the id and title from it. A comment in that file should name the page. Do not add an id because a similar finding "usually" maps to it.

## Reports

Remediation text tells an owner what to change. It does not describe how to abuse the condition. Parser warnings must not echo secret material from an export.
