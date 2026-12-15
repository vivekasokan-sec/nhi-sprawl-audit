#!/bin/bash
# Record a real run. The prompt is the lab prompt. The commands are this tool.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="${HOME}/.local/bin:${PATH}"
prompt() { printf 'viveka@viveka-lab:~$ %s\n' "$*"; }

prompt "validation/lab-host.sh viveka-dc hostname"
validation/lab-host.sh viveka-dc hostname
sleep 0.8
printf '\n'
prompt "validation/lab-host.sh viveka-web hostname"
validation/lab-host.sh viveka-web hostname
sleep 0.8
printf '\n'
prompt "validation/lab-host.sh viveka-cl1 hostname"
validation/lab-host.sh viveka-cl1 hostname
sleep 0.8
printf '\n'
prompt "validation/lab-host.sh viveka-cl1 curl -fsS --max-time 2 http://192.0.2.11:8080/README.txt"
validation/lab-host.sh viveka-cl1 curl -fsS --max-time 2 http://192.0.2.11:8080/README.txt
sleep 1.0
printf '\n'
prompt "nhi-sprawl-audit --version"
nhi-sprawl-audit --version
sleep 1.2
printf '\n'
cmd="nhi-sprawl-audit audit --ad-csv samples/ad-users.csv --ad-ldif samples/ad-directory.ldif --aws-credential-report samples/aws-credential-report.csv --aws-authorization-details samples/aws-authorization-details.json --entra-service-principals samples/entra-service-principals.json --entra-signin-activities samples/entra-signin-activities.json --reference-time 2026-12-15T00:00:00Z --output-dir ./nhi-sprawl-audit-out"
prompt "$cmd"
# shellcheck disable=SC2086
nhi-sprawl-audit audit \
  --ad-csv samples/ad-users.csv \
  --ad-ldif samples/ad-directory.ldif \
  --aws-credential-report samples/aws-credential-report.csv \
  --aws-authorization-details samples/aws-authorization-details.json \
  --entra-service-principals samples/entra-service-principals.json \
  --entra-signin-activities samples/entra-signin-activities.json \
  --reference-time 2026-12-15T00:00:00Z \
  --output-dir ./nhi-sprawl-audit-out
sleep 1.5
printf '\n'
prompt "nhi-sprawl-audit evaluate --samples samples"
nhi-sprawl-audit evaluate --samples samples
sleep 1.5
printf '\n'
prompt "head -n 12 nhi-sprawl-audit-out/report.md"
head -n 12 nhi-sprawl-audit-out/report.md
sleep 1.5
