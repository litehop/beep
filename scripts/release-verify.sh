#!/usr/bin/env bash
# Release gate: runs every rig in the matrix sequentially against the
# checked-out commit and exits non-zero unless each rig passed AND proved it
# tested that commit. See docs/release.md.
#
# A rig counts as PASS only if it exits 0 and prints marker lines tying what it
# ran to `git rev-parse HEAD`:
#   RC-IMAGE: <ref>  k3s rigs: the controller image read back from the deployed
#                    DaemonSet (scripts/k3s-common.sh); must be <repo>:<sha>[-suffix]
#   RC-BUILD: <sha>  every other rig: the binary was built from this checkout
#                    (scripts/cargo-zigbuild.sh, or the host build below)
# A rig exiting 0 without a matching marker is UNVERIFIED and fails the gate,
# as does a SKIP (exit 77, or a host rig on a non-Linux host).
#
# `smoke-k3s-controller.sh --proxy-mode ipvs` is deliberately not in the matrix:
# IPVS is unsupported and leaves state that breaks later rigs.
#
# memory-smoke-controller and kernel-smoke are host rigs (Linux, root/KVM,
# k3s/virtme-ng installed), not Lima rigs; run the script on such a host.
#
# Usage: scripts/release-verify.sh [--list] [--only <rig>] [--vm <vm>]
#          [--vm-a <vm>] [--vm-b <vm>] [--vm-client <vm>]
# VM flags are forwarded to the rigs that take them; unset, each rig uses its
# own default (beep-smoke, beep-node-a, beep-node-b, beep-client). Rigs run
# one at a time, so no VM is ever used by two rigs concurrently.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

RIGS="smoke wg-2node wg-2node-dualstack wg-2node-ethclient nowg-2node eth-ingress-2node
k3s-controller k3s-controller-dualstack k3s-controller-v6only e2e-lb-k3s e2e-lb-bidirectional-k3s
memory-smoke-controller kernel-smoke-6.6 kernel-smoke-6.12 kernel-smoke-latest"

# rig_def <rig> -- sets R_SCRIPT, R_ARGS (extra fixed args), R_KIND (single|ab|abc|host), R_MARK
rig_def() {
  R_ARGS=""
  case "$1" in
    smoke) R_SCRIPT=smoke.sh R_KIND=single R_MARK=RC-BUILD ;;
    wg-2node) R_SCRIPT=smoke-wg-2node.sh R_KIND=abc R_MARK=RC-BUILD ;;
    wg-2node-dualstack) R_SCRIPT=smoke-wg-2node-dualstack.sh R_KIND=ab R_MARK=RC-BUILD ;;
    wg-2node-ethclient) R_SCRIPT=smoke-wg-2node-ethclient.sh R_KIND=ab R_MARK=RC-BUILD ;;
    nowg-2node) R_SCRIPT=smoke-nowg-2node.sh R_KIND=abc R_MARK=RC-BUILD ;;
    eth-ingress-2node) R_SCRIPT=smoke-eth-ingress-2node.sh R_KIND=abc R_MARK=RC-BUILD ;;
    k3s-controller) R_SCRIPT=smoke-k3s-controller.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    k3s-controller-dualstack) R_SCRIPT=smoke-k3s-controller-dualstack.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    k3s-controller-v6only) R_SCRIPT=smoke-k3s-controller-v6only.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    e2e-lb-k3s) R_SCRIPT=e2e-lb-k3s.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    e2e-lb-bidirectional-k3s) R_SCRIPT=e2e-lb-bidirectional-k3s.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    memory-smoke-controller) R_SCRIPT=memory-smoke-controller.sh R_KIND=host R_MARK=RC-BUILD ;;
    kernel-smoke-*) R_SCRIPT=kernel-smoke.sh R_ARGS="${1#kernel-smoke-}" R_KIND=host R_MARK=RC-BUILD ;;
    *) return 1 ;;
  esac
}

host_prep() {
  [ "${RV_OS:-$(uname -s)}" = Linux ] || { echo "host rig needs a Linux host" >&2; return 77; }
  # shellcheck disable=SC2086
  ( cd "$REPO_ROOT" && ${RV_HOST_BUILD:-cargo build --release -p beep -p beep-controller} ) || return 1
  echo "RC-BUILD: $HEAD_SHA"
}

host_sudo() { # root where available; RV_SUDO overrides (tests)
  if [ -n "${RV_SUDO+x}" ]; then $RV_SUDO "$@"
  elif [ "$(id -u)" -eq 0 ]; then "$@"
  else sudo "$@"; fi
}

host_memory_smoke() {
  local rc=0
  host_prep || return $?
  host_sudo bash scripts/memory-smoke-controller.sh run || rc=$?
  host_sudo bash scripts/memory-smoke-controller.sh cleanup || true
  return "$rc"
}

host_kernel_smoke() { # host_kernel_smoke <kernel>
  host_prep || return $?
  bash scripts/kernel-smoke.sh "$1" target/release/beep
}

# Verdict for a finished rig whose exit code was 0. Prints the detail; returns 0 verified, 1 mismatch, 2 no marker.
verify_rc() { # verify_rc <log> <marker> <sha>
  local line ref seen=0
  while IFS= read -r line; do
    seen=1
    ref="${line#"$2": }"
    if ! [[ "$ref" =~ (^|[:@/])$3(-[A-Za-z0-9]+)?$ ]]; then
      echo "$2 '$ref' is not commit $3"
      return 1
    fi
  done < <(grep -E "^$2: " "$1" || true)
  [ "$seen" -eq 1 ] || { echo "cannot verify RC image: no '$2:' line in rig output"; return 2; }
  echo "$2 matches HEAD"
}

list_matrix() {
  local rig
  for rig in $RIGS; do
    rig_def "$rig"
    printf '%s\t%s %s\t%s\n' "$rig" "$R_SCRIPT" "$R_ARGS" "$R_MARK"
  done
}

ONLY="" LIST=0 VM="" VM_A="" VM_B="" VM_CLIENT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --list) LIST=1; shift ;;
    --only) ONLY="${2:?--only needs a rig name}"; shift 2 ;;
    --vm) VM="${2:?}"; shift 2 ;;
    --vm-a) VM_A="${2:?}"; shift 2 ;;
    --vm-b) VM_B="${2:?}"; shift 2 ;;
    --vm-client) VM_CLIENT="${2:?}"; shift 2 ;;
    *) echo "usage: $0 [--list] [--only <rig>] [--vm <vm>] [--vm-a <vm>] [--vm-b <vm>] [--vm-client <vm>]" >&2; exit 2 ;;
  esac
done

if [ "$LIST" -eq 1 ]; then list_matrix; exit 0; fi

if [ -n "$ONLY" ]; then
  rig_def "$ONLY" || { echo "FAIL: unknown rig '$ONLY' (see --list)" >&2; exit 2; }
  RIGS="$ONLY"
fi

[ -z "$(git -C "$REPO_ROOT" status --porcelain)" ] || { echo "FAIL: working tree is dirty; the gate must test a committed state" >&2; exit 2; }
HEAD_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD)"
LOG_DIR="$(mktemp -d)"
echo "release-verify: commit $HEAD_SHA, logs in $LOG_DIR"

NAMES=() STATUSES=() DETAILS=()
for rig in $RIGS; do
  rig_def "$rig"
  log="$LOG_DIR/$rig.log"
  args=()
  case "$R_KIND" in
    single) [ -z "$VM" ] || args+=(--vm "$VM") ;;
    ab | abc)
      [ -z "$VM_A" ] || args+=(--vm-a "$VM_A")
      [ -z "$VM_B" ] || args+=(--vm-b "$VM_B")
      if [ "$R_KIND" = abc ] && [ -n "$VM_CLIENT" ]; then args+=(--vm-client "$VM_CLIENT"); fi ;;
  esac
  echo "==> rig $rig"
  set +e
  case "$rig" in
    memory-smoke-controller) host_memory_smoke 2>&1 | tee "$log" ;;
    kernel-smoke-*) host_kernel_smoke "$R_ARGS" 2>&1 | tee "$log" ;;
    *) ( cd "$REPO_ROOT" && bash "scripts/$R_SCRIPT" ${args[@]+"${args[@]}"} ) 2>&1 | tee "$log" ;;
  esac
  rc=${PIPESTATUS[0]}
  set -e
  case "$rc" in
    0)
      if detail="$(verify_rc "$log" "$R_MARK" "$HEAD_SHA")"; then status=PASS; else status=UNVERIFIED; fi ;;
    77) status=SKIP detail="rig skipped" ;;
    *) status=FAIL detail="exit $rc, see $log" ;;
  esac
  NAMES+=("$rig") STATUSES+=("$status") DETAILS+=("$detail")
done

echo
printf '%-26s %-11s %s\n' RIG STATUS DETAIL
bad=0
for i in "${!NAMES[@]}"; do
  printf '%-26s %-11s %s\n' "${NAMES[$i]}" "${STATUSES[$i]}" "${DETAILS[$i]}"
  [ "${STATUSES[$i]}" = PASS ] || bad=$((bad + 1))
done
[ -z "$ONLY" ] || echo "PARTIAL RUN (--only $ONLY): not a release gate"
if [ "$bad" -ne 0 ]; then
  echo "RELEASE GATE: FAIL ($bad of ${#NAMES[@]} rigs not PASS)"
  exit 1
fi
echo "RELEASE GATE: PASS (${#NAMES[@]} rigs, all on $HEAD_SHA)"
