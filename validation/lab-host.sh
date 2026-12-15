#!/usr/bin/env bash
# Enter one lab machine and run a command there.
# The machine is a network namespace plus a hostname namespace.
# Example: validation/lab-host.sh viveka-dc hostname
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo -E bash "$0" "$@"
fi

ns="${1:?machine name, for example viveka-dc}"
shift
pidfile="${LAB_DIR:-/tmp/viveka-lab}/${ns}.pid"
if [[ ! -f "$pidfile" ]]; then
  printf 'no lab host %s\n' "$ns" >&2
  printf 'start one with: KEEP_LAB=1 bash validation/build_lab.sh\n' >&2
  exit 1
fi
exec nsenter -t "$(cat "$pidfile")" -n -u -- "$@"
