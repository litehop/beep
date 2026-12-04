#!/usr/bin/env bash
# Usage: scripts/vm-quiesce-apt.sh <lima-vm>...
# Masks the apt timers and unattended-upgrades on each VM, then waits for any
# in-flight upgrade to finish. Idempotent. The same commands run in the
# `provision` hooks of lima/*.yaml; this covers VMs created before them.
set -euo pipefail

for vm in "$@"; do
  limactl shell "$vm" -- sudo bash -s <<'EOF'
# unattended-upgrade restarts systemd-networkd, dropping the static v6 state the rigs seed.
set -euo pipefail
units="apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service"
systemctl mask $units
systemctl stop apt-daily.timer apt-daily-upgrade.timer
busy() { systemctl is-active --quiet apt-daily.service apt-daily-upgrade.service || pgrep -x dpkg >/dev/null || pgrep -f "^/usr/bin/python3 /usr/bin/unattended-upgrade( |\$)" >/dev/null; }
for _ in $(seq 150); do
  busy || exit 0
  sleep 2
done
echo "FAIL: apt/dpkg still busy after 300s" >&2
exit 1
EOF
done
