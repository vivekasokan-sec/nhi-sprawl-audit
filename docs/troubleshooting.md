# Troubleshooting

Run the failing command again and read the first error line. Exit code 2 is a parse or usage problem. Exit code 1 from `evaluate` means a label no longer matches. The lab issues below are ones that showed up while building the `viveka.lab` machines.

## `LDIF attribute appears before dn`

`ldapsearch` adds referral lines (`ref:`) and a result trailer (`search:`, `result:`) after the entries. Version 0.1 ignores those three when they are not inside an entry. If you still see this error, the line is some other attribute before the first `dn:`. Delete the banner, or re-export with `ldapsearch -LLL`.

## `Can't contact LDAP server` in the lab

The domain controller was not listening yet, or the namespaces could not reach each other.

1. Wait until `lab: starting VIVEKA-DC` has had a few seconds. The script already retries for about 20 seconds.
2. If it still fails, check that `iproute2` is installed (`ip` is on the path for root, usually `/usr/sbin/ip`).
3. Use `ldaps://192.0.2.10`. A plain `ldap://` bind gets `Strong(er) authentication required` (`BindSimple: Transport encryption required`). Samba 4.19 refused simple binds on port 389 in this lab.

## The client can ping nothing, or every packet is lost

The links can be up and the addresses correct, and traffic still dies on the bridge. On this host, `net.bridge.bridge-nf-call-iptables` was `1`, so bridge traffic was sent through iptables and dropped. The symptom was 100% packet loss between `192.0.2.10`, `192.0.2.11`, and `192.0.2.12`.

The lab script sets that sysctl to `0` before it creates the bridge, and restores the previous value when it exits. If you built the namespaces by hand:

```bash
sudo sysctl -w net.bridge.bridge-nf-call-iptables=0
```

Put the old value back when you are finished. This is a host firewall quirk, not an Active Directory error.

## `hostname` prints the VM name instead of `VIVEKA-DC`

`ip netns exec` changes only the network. The hostname lives in a different namespace (the UTS namespace). The lab starts a long-lived process in a new one and sets the name there, after checking that the new namespace is not the VM's. Setting the name too early would rename the VM. The script stops if the VM hostname changes.

Enter the machine with:

```bash
validation/lab-host.sh viveka-dc hostname
```

Expected:

```text
VIVEKA-DC
```

`viveka-web` prints `VIVEKA-WEB`. `viveka-cl1` prints `VIVEKA-CL1`. If the pid file is missing, the lab is not running. Start it with `KEEP_LAB=1 bash validation/build_lab.sh`. The default run deletes the namespaces at the end, so `lab-host.sh` will not find them after `lab: done`.

## The web server line never says `web server answered`

`VIVEKA-WEB` binds 192.0.2.11:8080 inside its own network and hostname namespaces. The first fetch can fail while the process starts. The script retries. If all retries fail, read `/tmp/lab-web-debug.txt`.

Two causes showed up here:

1. The namespace or the address was not up yet, or bridge netfilter was still dropping packets. See the packet-loss section above.
2. `python3 -m http.server` in that namespace did not accept connections from `VIVEKA-CL1`. A short program that uses the `socket` module and binds `192.0.2.11` did accept them. The lab runs that program (`validation/build_lab.sh` writes it to `/tmp/viveka-lab/web_server.py`). Its log must contain `hostname VIVEKA-WEB` and then `listening`.

Docker is not used. There is no container log to read.

## The report is empty, or every account looks stale

The clock is probably "now" and the export is old, or the other way around. Pass the same `--reference-time` you used when you labelled the files. For the samples:

```bash
nhi-sprawl-audit audit --ad-csv samples/ad-users.csv --reference-time 2026-12-15T00:00:00Z
```

Expected shape of the summary (the full sample set, not this one-file example):

```text
findings=33 critical=4 high=7 medium=17 low=5
```

A one-file run prints a smaller number. That is not a failure.

## An account I know is ownerless was not reported

"Unknown" is not "missing". If the export has no `managedBy` column, no `owners` property, and no tag list at all, the tool does not invent an empty owner. Add the column, even when the cells are blank. See [Ownerless](explained/ownerless.md).

On Samba 4.19 the User class does not list `managedBy` until you add it. The lab script does that with `ldbmodify` and `dsdb:schema update allowed=true`. Without that step the owner attribute cannot be stored, and the ownerless rule cannot tell "empty" from "not in this export".

## `evaluate` says `unexpected` or `missing`

A rule result changed and the label in `samples/manifest.json` did not. Read the line. Update the manifest only when the new result is the one you meant, and update the measured block in the README from the command output. Do not type the rates by hand.

## Spreadsheet opens a finding as a formula

Cells that start with `=`, `+`, `-`, `@`, a tab, or a carriage return are prefixed with a quote. If a spreadsheet still evaluates a cell, the file was edited after the tool wrote it. Re-export `findings.csv`.

## `make verify` cannot find `nhi-sprawl-audit`

Install first, from the repository root:

```bash
python3 -m pip install --require-hashes -r requirements-dev.lock
python3 -m pip install --no-deps -e .
```

Expected: `nhi-sprawl-audit --version` prints `nhi-sprawl-audit 0.1.0`.

## The lab script says the findings changed

Samba or the account script no longer matches the table in [VALIDATION.md](../VALIDATION.md). Read the JSON the script prints before it exits. Do not edit the expected set until you have re-run the export and you understand which account moved.

## The lab did not report a years-old password

Samba 4.19 accepts `pwdLastSet` only as `0` or `-1`. A historical timestamp is rejected, and `whenCreated` cannot be edited. `svc-viveka-old` is the miss. The labelled samples still cover that rule. Details are in [VALIDATION.md](../VALIDATION.md).
