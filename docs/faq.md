# FAQ

## Does `make verify` install the tool?

No. `make install` installs the locked development tools and this package. `make verify` runs lint, types, tests, the sample-rate check, the public documentation checks, and the lab. It does not install into the active environment. Install first, or the commands will not be on `PATH`.

## Does this connect to my domain, AWS account, or Entra tenant?

No. Version 0.1 only reads files you already exported. There is no network client in the tool. `make verify` does download public documentation so the checks in [VALIDATION.md](../VALIDATION.md) can be repeated. That download is the verify script, not the audit command.

## Is the 0% false-positive rate true for a real directory?

No. `false_positive_rate=0.0000` means every labelled negative in `samples/` stayed quiet, and `detection_rate=1.0000` means every labelled positive was found. The labels were written for those files. Quote the command `nhi-sprawl-audit evaluate --samples samples` if you quote the number, and say it is a regression check.

## Why did a person in Domain Admins not appear?

An Active Directory user is in scope only when the account has a service principal name or the name starts with a service prefix (`svc-`, `svc_`, `sa-`, `gmsa-`, `msa-`, plus any `--service-prefix` you add). A person with no service principal name is excluded, even in Domain Admins. Cloud IAM users are in scope, including a person who only has a console password. Use `--exclude` for accounts you do not want in that review.

## Why was `s3:*` on every bucket not flagged?

[Over-broad permission](explained/over-broad-permission.md) is a short list. A service wildcard such as `s3:*` is not on it. `Action *` and `iam:*` on `Resource *` are. The tool does not compute effective permissions.

## What is the reference time?

Findings that depend on age use a clock. The default clock is "now", so the same file can change result tomorrow. `--reference-time 2026-12-15T00:00:00Z` pins the clock. The samples and the lab both use that instant.

## What does exit code 1 mean? What about 2?

Exit 0 means the reports were written. Exit 2 means an export could not be parsed or the command line was wrong. Exit 1 means you set `--fail-on` and a finding is at least that severe, or `evaluate` disagreed with the labels.

## Will the report contain passwords from my export?

The Entra parser drops `secretText` and key material and writes a warning that it did so. The warning does not include the secret. Do not send a real export to anyone. See [SECURITY.md](../SECURITY.md).

## Why is the HTTP machine called VIVEKA-WEB, not VIVEKA-FTS?

It answers HTTP on port 8080. It is not an SMB or FTP file server, so the file-server name would be the wrong role. `VIVEKA-FTS` was not built. `VIVEKA-DC` is the machine that runs Samba as a domain controller. `VIVEKA-CL1` is the machine that runs `ldapsearch`.

## Why does `ip netns exec viveka-dc hostname` show the wrong name?

A network namespace does not have a hostname. The lab also creates a hostname namespace for each machine. Enter it with:

```bash
validation/lab-host.sh viveka-dc hostname
```

Expected output, while the lab is still up (`KEEP_LAB=1`):

```text
VIVEKA-DC
```

The same command with `viveka-web` prints `VIVEKA-WEB`, and with `viveka-cl1` prints `VIVEKA-CL1`.

## Why did the lab miss the old-password case?

Samba 4.19 will not store a historical `pwdLastSet`, and it will not let you edit `whenCreated`. `svc-viveka-old` is the miss. The labelled samples still cover never-rotated and long-lived secrets. Details are in [VALIDATION.md](../VALIDATION.md).

## Why is `krbtgt` in the lab report?

The built-in `krbtgt` account has a service principal name (`kadmin/changepw`), so it is in scope. Other users in that export have `managedBy` and `krbtgt` does not, so the ownerless rule fires. It was not one of the planted accounts.

## What is a SARIF file, an SPN, or ATT&CK?

[What is a SARIF file?](explained/sarif.md). [Service principal name](explained/service-principal-name.md). [ATT&CK](explained/attack.md).

## Can I add a live API in a small patch?

Not in a patch that claims to fix 0.1. A live client is a different product. See [CONTRIBUTING.md](../CONTRIBUTING.md) and [ROADMAP.md](../ROADMAP.md).
