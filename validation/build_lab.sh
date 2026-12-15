#!/usr/bin/env bash
# Build Vivek A's three-host lab and audit the directory export.
# Hosts: VIVEKA-DC (Samba AD domain controller), VIVEKA-WEB (HTTP server),
# VIVEKA-CL1 (LDAP client). Each host is a network namespace plus its own
# hostname namespace, so `hostname` inside the host prints that name.
# Addresses are RFC 5737 TEST-NET-1. The admin password stays in a mode-600 file
# under the lab directory and is never printed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LAB="${LAB_DIR:-/tmp/viveka-lab}"
DC_DIR="$LAB/dc"
WEB_SHARE="$LAB/web-share"
OUT="$LAB/export"
REF="2026-12-15T00:00:00Z"
DOMAIN="VIVEKA"
REALM="viveka.lab"
BASE="DC=viveka,DC=lab"
CONF="$DC_DIR/etc/smb.conf"
SAM="$DC_DIR/private/sam.ldb"

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -E bash "$0" "$@"
fi

log() { printf 'lab: %s\n' "$*" >&2; }

VM_HOSTNAME="$(hostname)"

cleanup_net() {
  local ns
  for ns in viveka-dc viveka-web viveka-cl1; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "$ns" 2>/dev/null || true
  done
  ip link del br-viveka 2>/dev/null || true
  ip link del v-dc 2>/dev/null || true
  ip link del v-web 2>/dev/null || true
  ip link del v-cl1 2>/dev/null || true
  if [[ -n "${BRIDGE_NF:-}" ]]; then
    sysctl -w net.bridge.bridge-nf-call-iptables="$BRIDGE_NF" >/dev/null || true
  fi
}

trap cleanup_net EXIT

log "removing a previous lab"
cleanup_net
rm -rf "$LAB"
install -d -m 700 "$LAB" "$OUT" "$WEB_SHARE"
python3 - <<'PY'
import secrets
from pathlib import Path
lab = Path("/tmp/viveka-lab")
password = "Va-" + secrets.token_hex(12) + "aA1"
(lab / "admin.pass").write_text(password)
(lab / "admin.pass").chmod(0o600)
PY
PASS="$(cat "$LAB/admin.pass")"

log "network: bridge 192.0.2.0/24 and three namespaces"
BRIDGE_NF="$(sysctl -n net.bridge.bridge-nf-call-iptables 2>/dev/null || echo 0)"
sysctl -w net.bridge.bridge-nf-call-iptables=0 >/dev/null
ip link add br-viveka type bridge
ip addr add 192.0.2.1/24 dev br-viveka
ip link set br-viveka up

# A network namespace does not have its own hostname. `unshare --uts` does.
# Wait until that namespace is not the VM's, then set the name, then check the
# VM hostname is unchanged. Setting it too early would rename this machine.
wait_holder() {
  local ns="$1" host_uts pid uts
  host_uts="$(readlink /proc/1/ns/uts)"
  local _
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    for pid in $(ip netns pids "$ns" 2>/dev/null); do
      uts="$(readlink "/proc/$pid/ns/uts" 2>/dev/null || true)"
      if [[ -n "$uts" && "$uts" != "$host_uts" ]]; then
        printf '%s\n' "$pid"
        return 0
      fi
    done
    sleep 0.05
  done
  return 1
}

host_exec() {
  local ns="$1"
  shift
  nsenter -t "$(cat "$LAB/$ns.pid")" -n -u -- "$@"
}

# Background entry. `exec` replaces the function subshell so $! is the command.
host_start() {
  local ns="$1"
  shift
  exec nsenter -t "$(cat "$LAB/$ns.pid")" -n -u -- "$@"
}

add_host() {
  local ns="$1" addr="$2" hostveth="$3" name="$4"
  local holder got vm
  ip netns add "$ns"
  ip link add "$hostveth" type veth peer name "${hostveth}-ns"
  ip link set "$hostveth" master br-viveka
  ip link set "$hostveth" up
  ip link set "${hostveth}-ns" netns "$ns"
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip link set "${hostveth}-ns" up
  ip netns exec "$ns" ip addr add "${addr}/24" dev "${hostveth}-ns"
  ip netns exec "$ns" ip route add default via 192.0.2.1 || true
  ip netns exec "$ns" unshare --uts sleep infinity >/dev/null 2>&1 &
  holder="$(wait_holder "$ns")" || {
    log "could not start a hostname namespace for $name"
    exit 1
  }
  nsenter -t "$holder" -u hostname "$name"
  got="$(nsenter -t "$holder" -u hostname)"
  vm="$(hostname)"
  if [[ "$vm" != "$VM_HOSTNAME" ]]; then
    hostname "$VM_HOSTNAME" || true
    log "refusing to rename the VM (was $VM_HOSTNAME, became $vm)"
    exit 1
  fi
  if [[ "$got" != "$name" ]]; then
    log "hostname inside $ns is '$got', expected '$name'"
    exit 1
  fi
  printf '%s\n' "$holder" > "$LAB/$ns.pid"
  log "hostname $name"
}

add_host viveka-dc 192.0.2.10 v-dc VIVEKA-DC
add_host viveka-web 192.0.2.11 v-web VIVEKA-WEB
add_host viveka-cl1 192.0.2.12 v-cl1 VIVEKA-CL1

log "provisioning VIVEKA-DC (samba $(dpkg-query -W -f '${Version}' samba-ad-dc))"
samba-tool domain provision \
  --domain="$DOMAIN" \
  --realm="$REALM" \
  --host-name=VIVEKA-DC \
  --host-ip=192.0.2.10 \
  --server-role=dc \
  --dns-backend=SAMBA_INTERNAL \
  --function-level=2008_R2 \
  --adminpass="$PASS" \
  --use-rfc2307 \
  --targetdir="$DC_DIR" \
  --quiet

python3 - <<PY
from pathlib import Path
path = Path("$CONF")
text = path.read_text()
extra = """
        interfaces = 192.0.2.10
        bind interfaces only = yes
"""
if "bind interfaces only" not in text:
    text = text.replace("[global]", "[global]\\n" + extra, 1)
    path.write_text(text)
PY

st() { samba-tool "$@" -H "$SAM"; }

log "planting accounts"
create_user() {
  local name="$1"
  st user create "$name" "$PASS" \
    --use-username-as-cn \
    --given-name="Lab" \
    --surname="Account" \
    --description="Synthetic service account on viveka.lab" \
    --mail-address="${name}@viveka.lab"
}

create_user svc-viveka-ok
create_user svc-viveka-stale
create_user svc-viveka-krb
create_user svc-viveka-own
create_user svc-viveka-exp
create_user svc-viveka-old
create_user svc-viveka-backup
st user create viveka.admin "$PASS" \
  --use-username-as-cn \
  --given-name="Vivek" \
  --surname="A" \
  --description="Lab administrator account" \
  --mail-address="viveka.admin@viveka.lab"

st group addmembers "Domain Admins" svc-viveka-krb
st group addmembers "Domain Admins" viveka.admin
st group addmembers "Backup Operators" svc-viveka-backup

st spn add "HTTP/ok.viveka.lab" svc-viveka-ok
st spn add "HTTP/stale.viveka.lab" svc-viveka-stale
st spn add "MSSQLSvc/sql.viveka.lab:1433" svc-viveka-krb
st spn add "HTTP/own.viveka.lab" svc-viveka-own
st spn add "HTTP/exp.viveka.lab" svc-viveka-exp
st spn add "HTTP/old.viveka.lab" svc-viveka-old
st spn add "HTTP/backup.viveka.lab" svc-viveka-backup

st user setexpiry svc-viveka-exp --noexpiry
st computer create VIVEKA-WEB
st computer create VIVEKA-CL1

# FILETIME and generalized-time values for the fixed reference clock.
# 2024-01-01, 2025-06-01, 2026-01-01, 2026-11-20, 2026-12-10.
python3 - <<'PY'
# Samba 4.19 rejects a historical pwdLastSet (only 0 or -1) and whenCreated is
# systemOnly, so this lab cannot backdate password age. Logon time, owner, and
# workstation restriction can be set.
owner = "CN=viveka.admin,CN=Users,DC=viveka,DC=lab"
recent = "134413344000000000"  # 2026-12-10
stale_logon = "134116992000000000"  # 2026-01-01
records = {
    "svc-viveka-ok": {
        "lastLogonTimestamp": recent,
        "userWorkstations": "VIVEKA-WEB",
        "managedBy": owner,
    },
    "svc-viveka-stale": {
        "lastLogonTimestamp": stale_logon,
        "userWorkstations": "VIVEKA-WEB",
        "managedBy": owner,
    },
    "svc-viveka-krb": {
        "lastLogonTimestamp": recent,
        "managedBy": owner,
    },
    "svc-viveka-own": {
        "lastLogonTimestamp": recent,
        "userWorkstations": "VIVEKA-WEB",
    },
    "svc-viveka-exp": {
        "lastLogonTimestamp": recent,
        "userWorkstations": "VIVEKA-WEB",
        "managedBy": owner,
    },
    "svc-viveka-old": {
        "lastLogonTimestamp": recent,
        "userWorkstations": "VIVEKA-WEB",
        "managedBy": owner,
    },
    "svc-viveka-backup": {
        "lastLogonTimestamp": recent,
        "userWorkstations": "VIVEKA-WEB",
        "managedBy": owner,
    },
    "viveka.admin": {
        "lastLogonTimestamp": recent,
        "userWorkstations": "VIVEKA-CL1",
        "managedBy": owner,
    },
}
lines = []
for name, attrs in records.items():
    lines.append(f"dn: CN={name},CN=Users,{ 'DC=viveka,DC=lab' }")
    lines.append("changetype: modify")
    first = True
    for key, value in attrs.items():
        if not first:
            lines.append("-")
        first = False
        lines.append(f"replace: {key}")
        lines.append(f"{key}: {value}")
    lines.append("-")
    lines.append("")
Path = __import__("pathlib").Path
Path("/tmp/viveka-lab/attrs.ldif").write_text("\n".join(lines))
PY

cat > "$LAB/schema-managedby.ldif" <<EOF
dn: CN=User,CN=Schema,CN=Configuration,${BASE}
changetype: modify
add: mayContain
mayContain: managedBy
EOF
# Samba 4.19's user class does not list managedBy. Windows does. Add it so the
# export can carry an owner, which is what the ownerless rule reads.
ldbmodify -H "$SAM" --option="dsdb:schema update allowed=true" "$LAB/schema-managedby.ldif"
ldbmodify -H "$SAM" "$LAB/attrs.ldif"

log "starting VIVEKA-DC"
host_start viveka-dc samba -F -s "$CONF" >"$LAB/samba.log" 2>&1 &
SAMBA_PID=$!
export LDAPTLS_REQCERT=never
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if host_exec viveka-cl1 env LDAPTLS_REQCERT=never ldapsearch -o nettimeout=2 -x \
      -H ldaps://192.0.2.10 -D "Administrator@${REALM}" -y "$LAB/admin.pass" \
      -b "$BASE" -s base dn >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
host_exec viveka-cl1 env LDAPTLS_REQCERT=never ldapsearch -o nettimeout=5 -x \
  -H ldaps://192.0.2.10 -D "Administrator@${REALM}" -y "$LAB/admin.pass" \
  -b "$BASE" -s base dn >/dev/null
if [[ "$(nsenter -t "$SAMBA_PID" -u hostname)" != "VIVEKA-DC" ]]; then
  log "Samba is not running with hostname VIVEKA-DC"
  exit 1
fi

log "starting VIVEKA-WEB on 192.0.2.11:8080"
printf 'viveka.lab web page. No secrets.\n' > "$WEB_SHARE/README.txt"
cat > "$LAB/web_server.py" <<'PY'
import os
import socket
from pathlib import Path

root = Path(os.environ["WEB_SHARE"])
print("hostname", socket.gethostname(), flush=True)
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("192.0.2.11", 8080))
server.listen(5)
print("listening", flush=True)
while True:
    conn, _addr = server.accept()
    with conn:
        data = conn.recv(2048).decode(errors="replace")
        target = "README.txt"
        if data:
            parts = data.split("\r\n", 1)[0].split(" ")
            if len(parts) >= 2 and parts[1] not in ("/", ""):
                target = parts[1].lstrip("/")
        if "/" in target or target.startswith("."):
            target = "README.txt"
        body = (root / target).read_bytes()
        header = (
            "HTTP/1.0 200 OK\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        )
        conn.sendall(header.encode() + body)
PY
host_start viveka-web env WEB_SHARE="$WEB_SHARE" python3 -u "$LAB/web_server.py" \
  >"$LAB/web.log" 2>&1 </dev/null &
WEB_PID=$!
ok=0
for _ in 1 2 3 4 5 6 7 8; do
  if host_exec viveka-cl1 curl -fsS --max-time 2 http://192.0.2.11:8080/README.txt 2>/dev/null | grep -q viveka.lab; then
    ok=1
    break
  fi
  sleep 0.5
done
if [[ "$ok" -ne 1 ]]; then
  {
    echo "pid $WEB_PID"
    ps -p "$WEB_PID" -o pid,stat,cmd || true
    echo "wchan $(cat /proc/$WEB_PID/wchan 2>/dev/null || true)"
    echo '--- stack ---'
    cat /proc/"$WEB_PID"/stack 2>/dev/null || true
    echo '--- ns ---'
    host_exec viveka-web ip -br addr || true
    echo '--- log ---'
    cat "$LAB/web.log" || true
    echo '--- listen ---'
    host_exec viveka-web ss -lntp || true
  } > /tmp/lab-web-debug.txt
  log "web server did not answer; see /tmp/lab-web-debug.txt"
  exit 1
fi
if ! grep -q '^hostname VIVEKA-WEB$' "$LAB/web.log"; then
  log "VIVEKA-WEB process hostname was not VIVEKA-WEB"
  cat "$LAB/web.log" >&2 || true
  exit 1
fi
log "web server answered"
{
  printf 'VIVEKA-DC %s\n' "$(host_exec viveka-dc hostname)"
  printf 'VIVEKA-WEB %s\n' "$(nsenter -t "$WEB_PID" -u hostname)"
  printf 'VIVEKA-CL1 %s\n' "$(host_exec viveka-cl1 hostname)"
} | tee "$LAB/hostnames.txt" >&2
if ! grep -qx 'VIVEKA-DC VIVEKA-DC' "$LAB/hostnames.txt" \
  || ! grep -qx 'VIVEKA-WEB VIVEKA-WEB' "$LAB/hostnames.txt" \
  || ! grep -qx 'VIVEKA-CL1 VIVEKA-CL1' "$LAB/hostnames.txt"; then
  log "a machine hostname does not match its role"
  exit 1
fi

log "exporting from VIVEKA-CL1"
host_exec viveka-cl1 env LDAPTLS_REQCERT=never ldapsearch -LLL -o ldif-wrap=no -x \
  -H ldaps://192.0.2.10 -D "Administrator@${REALM}" -y "$LAB/admin.pass" \
  -b "$BASE" \
  "(|(objectClass=user)(objectClass=computer))" \
  sAMAccountName userAccountControl whenCreated pwdLastSet lastLogonTimestamp \
  servicePrincipalName memberOf userWorkstations managedBy objectClass description \
  > "$OUT/directory.ldif"

# The client export contains the bind password only if the server echoes it.
# Drop any line that carries the generated password before the file can be copied.
python3 - <<PY
from pathlib import Path
path = Path("$OUT/directory.ldif")
secret = Path("$LAB/admin.pass").read_text()
text = path.read_text(errors="replace")
if secret and secret in text:
    raise SystemExit("export contains the lab password; refusing to continue")
PY

log "auditing the client export"
export PATH="${HOME}/.local/bin:${PATH}"
# sudo may reset HOME. The tool is installed for the ubuntu user.
TOOL="${NHI_TOOL:-/home/ubuntu/.local/bin/nhi-sprawl-audit}"
if [[ ! -x "$TOOL" ]]; then
  TOOL="$(command -v nhi-sprawl-audit || true)"
fi
if [[ -z "$TOOL" ]]; then
  python3 -m pip install -e "$ROOT" >/dev/null
  TOOL="$(command -v nhi-sprawl-audit)"
fi
"$TOOL" audit \
  --ad-ldif "$OUT/directory.ldif" \
  --reference-time "$REF" \
  --format json \
  --output-dir "$OUT/report" >"$OUT/summary.txt"

python3 - <<PY
import json
from pathlib import Path
report = json.loads(Path("$OUT/report/report.json").read_text())
wanted = {
    "svc-viveka-stale",
    "svc-viveka-ok",
    "svc-viveka-krb",
    "svc-viveka-own",
    "svc-viveka-exp",
    "svc-viveka-old",
    "svc-viveka-backup",
    "viveka.admin",
}
rows = []
for finding in report["findings"]:
    rows.append({
        "rule_id": finding["rule_id"],
        "identity_id": finding["identity_id"],
        "credential": finding["credential"],
        "severity": finding["severity"],
    })
planted = [row for row in rows if row["identity_id"] in wanted]
other = [row for row in rows if row["identity_id"] not in wanted]
summary = {
    "reference_time": "$REF",
    "in_scope": len(report["inventory"]),
    "excluded": len(report["excluded"]),
    "findings": len(rows),
    "planted_findings": planted,
    "other_findings": other,
    "excluded_ids": [item["identity_id"] for item in report["excluded"]],
}
expected = {
    ("NHI-SPN-ON-PRIVILEGED", "svc-viveka-krb", "critical"),
    ("NHI-INTERACTIVE-SERVICE-ACCOUNT", "svc-viveka-krb", "high"),
    ("NHI-PRIVILEGED-GROUP", "svc-viveka-krb", "high"),
    ("NHI-SPN-ON-PRIVILEGED", "svc-viveka-backup", "high"),
    ("NHI-PASSWORD-NEVER-EXPIRES", "svc-viveka-exp", "medium"),
    ("NHI-PRIVILEGED-GROUP", "svc-viveka-backup", "medium"),
    ("NHI-STALE-UNUSED", "svc-viveka-stale", "medium"),
    ("NHI-OWNERLESS", "krbtgt", "low"),
    ("NHI-OWNERLESS", "svc-viveka-own", "low"),
}
got = {(row["rule_id"], row["identity_id"], row["severity"]) for row in rows}
if got != expected:
    raise SystemExit("lab findings changed:\\n" + json.dumps(rows, indent=2))
clean = {"svc-viveka-ok", "svc-viveka-old", "viveka.admin"}
dirty = [row for row in rows if row["identity_id"] in clean]
if dirty:
    raise SystemExit("a clean account produced a finding:\\n" + json.dumps(dirty, indent=2))
if len(report["inventory"]) != 8 or len(report["excluded"]) != 6:
    raise SystemExit(
        f"unexpected scope in_scope={len(report['inventory'])} excluded={len(report['excluded'])}"
    )
Path("$OUT/lab-results.json").write_text(json.dumps(summary, indent=2) + "\n")
print(json.dumps(summary, indent=2))
PY

# Keep the export and the report. Remove the password file.
shred -u "$LAB/admin.pass" 2>/dev/null || rm -f "$LAB/admin.pass"
if [[ "${KEEP_LAB:-0}" == "1" ]]; then
  trap - EXIT
  log "hosts left running"
  log "enter one with: validation/lab-host.sh viveka-dc hostname"
else
  log "stopping lab processes"
  kill "$WEB_PID" "$SAMBA_PID" 2>/dev/null || true
  wait "$WEB_PID" "$SAMBA_PID" 2>/dev/null || true
  log "done"
fi
