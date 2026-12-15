# Lab setup

This rebuilds the three machines that were actually run: `VIVEKA-DC`, `VIVEKA-WEB`, and `VIVEKA-CL1`.

| Name | What it is |
| --- | --- |
| `VIVEKA-DC` | Samba domain controller for DNS `viveka.lab`, NetBIOS `VIVEKA` |
| `VIVEKA-WEB` | HTTP server on 192.0.2.11 port 8080 |
| `VIVEKA-CL1` | Client. It runs `ldapsearch` and the audit |

`VIVEKA-FTS`, `VIVEKA-CL2`, `VIVEKA-CA`, and `VIVEKA-SQL` are not part of this lab. No container is started. Docker is not required.

Each machine is a network namespace and a separate hostname namespace. `hostname` inside the machine prints that machine's name. `ip netns exec viveka-dc hostname` does not: a network namespace has no hostname of its own. Use `validation/lab-host.sh`.

You need a Linux host where you can use `sudo`, plus Samba AD DC, `iproute2` (`ip`, `nsenter`, `unshare`), `ldap-utils`, `curl`, and Python 3.11 or newer. The run on 15 December 2026 used Ubuntu 24.04.5, Samba 2:4.19.5+dfsg-4ubuntu9.10, iproute2 6.1.0, and ldap-utils 2.6.10.

The script generates an administrator password, writes it to a mode-600 file under `/tmp/viveka-lab/`, and shreds that file at the end. It never prints the password. If the export contains the password, the script stops.

## Steps

1. From the repository root, start the build:

```bash
bash validation/build_lab.sh
```

Expected first lines:

```text
lab: removing a previous lab
lab: network: bridge 192.0.2.0/24 and three namespaces
lab: hostname VIVEKA-DC
lab: hostname VIVEKA-WEB
lab: hostname VIVEKA-CL1
lab: provisioning VIVEKA-DC (samba 2:4.19.5+dfsg-4ubuntu9.10)
```

Samba prints a lot of forest-update lines. That is the domain being created.

2. Wait for the account lines. Expected:

```text
lab: planting accounts
User 'svc-viveka-ok' added successfully
User 'svc-viveka-stale' added successfully
User 'svc-viveka-krb' added successfully
User 'svc-viveka-own' added successfully
User 'svc-viveka-exp' added successfully
User 'svc-viveka-old' added successfully
User 'svc-viveka-backup' added successfully
User 'viveka.admin' added successfully
```

`viveka.admin` is the lab administrator. Given name Vivek, surname A. The service accounts are the `svc-viveka-*` users.

3. The script starts the domain controller, then the web server, then asks `VIVEKA-CL1` for the README.

Expected:

```text
lab: starting VIVEKA-DC
lab: starting VIVEKA-WEB on 192.0.2.11:8080
lab: web server answered
VIVEKA-DC VIVEKA-DC
VIVEKA-WEB VIVEKA-WEB
VIVEKA-CL1 VIVEKA-CL1
```

The second word on each of those last three lines is the output of `hostname` on that machine. The README body is `viveka.lab web page. No secrets.`

4. The client exports the directory over LDAPS and runs the audit. Expected end of the JSON summary:

```text
"in_scope": 8,
"excluded": 6,
"findings": 9
```

And the script's last line:

```text
lab: done
```

The script exits with an error if the finding set changes. The expected set is in `validation/build_lab.sh`.

5. Optional: leave the machines up and enter one.

```bash
KEEP_LAB=1 bash validation/build_lab.sh
validation/lab-host.sh viveka-dc hostname
validation/lab-host.sh viveka-web hostname
validation/lab-host.sh viveka-cl1 hostname
validation/lab-host.sh viveka-cl1 curl -fsS --max-time 2 http://192.0.2.11:8080/README.txt
```

Expected:

```text
VIVEKA-DC
VIVEKA-WEB
VIVEKA-CL1
viveka.lab web page. No secrets.
```

The script's last line in this mode is `lab: hosts left running`, not `lab: done`. Remove the lab later with `bash validation/build_lab.sh` (it deletes a previous lab at the start) or by deleting the namespaces yourself. See [Troubleshooting](troubleshooting.md).

## What each machine proves

- `VIVEKA-DC` is a real Samba directory. The planted users, groups, and service principal names are created with `samba-tool`, not written by hand into an LDIF. Samba was started inside that machine, and `hostname` on the Samba process is `VIVEKA-DC`.
- `VIVEKA-WEB` answers an HTTP fetch of its README from the client. The process prints `hostname VIVEKA-WEB` before it listens. The computer account `VIVEKA-WEB` exists in the directory. This host is not a domain-joined file server.
- `VIVEKA-CL1` is where the export is taken. It binds to `ldaps://192.0.2.10` as `Administrator@viveka.lab` and writes the LDIF before the tool reads it. `hostname` there is `VIVEKA-CL1`.

## Samba limits you will hit

A historical `pwdLastSet` is rejected. Only `0` and `-1` are accepted. `whenCreated` cannot be edited. Because of that, `svc-viveka-old` does not produce a rotation finding. See [VALIDATION.md](../VALIDATION.md).

Simple LDAP binds are refused (`Transport encryption required`). The client uses LDAPS and does not verify the lab certificate (`LDAPTLS_REQCERT=never`). That setting is for this isolated lab only.

If the client cannot reach the domain controller, the host's bridge netfilter is the usual cause. With `net.bridge.bridge-nf-call-iptables=1`, pings between these namespaces were lost even though the links were up. The script sets that sysctl to `0` and restores the previous value on exit.

`python3 -m http.server` inside the web namespace did not accept the client's connection. The lab uses a short socket program that binds `192.0.2.11:8080` directly. That program did answer.

## Addresses

| Host | Address |
| --- | --- |
| bridge `br-viveka` | 192.0.2.1/24 |
| `VIVEKA-DC` | 192.0.2.10 |
| `VIVEKA-WEB` | 192.0.2.11 |
| `VIVEKA-CL1` | 192.0.2.12 |
