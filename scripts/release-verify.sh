#!/usr/bin/env bash
# Release gate: runs every rig in the matrix sequentially against the
# checked-out commit and exits non-zero unless each rig passed AND proved it
# tested that commit. See docs/release.md.
#
# A rig counts as PASS only if it exits 0 and prints marker lines tying what it
# ran to `git rev-parse HEAD`:
#   RC-BUILD: <sha> <sha256>  scripts/cargo-zigbuild.sh (or the host build
#                    below): sha is this checkout, sha256 the built binary
#   RC-DEPLOYED: <sha256>  one per binary the rig deployed (hashed on the VM, or
#                    inside the built image for k3s rigs); each must equal a
#                    RC-BUILD hash
#   RC-IMAGE: <ref>  k3s rigs, additionally: the controller image read back from
#                    the deployed DaemonSet (scripts/k3s-common.sh); must be
#                    <repo>:<sha>[-suffix]
# A rig exiting 0 without matching markers is UNVERIFIED and fails the gate,
# as does a SKIP (exit 77).
#
# `smoke-k3s-controller.sh --proxy-mode ipvs` is deliberately not in the matrix:
# IPVS is unsupported and leaves state that breaks later rigs.
#
# memory-smoke-controller and kernel-smoke need Linux, root/KVM and k3s/virtme-ng,
# so by default they are CI-ATTESTED: the matching CI check run (the job that runs
# the same script) must be `success` on exactly this commit. --local-host-rigs
# runs them here instead (Linux host only).
#
# Usage: scripts/release-verify.sh [--list] [--only <rig>] [--local-host-rigs]
#          [--vm <vm>] [--vm-a <vm>] [--vm-b <vm>] [--vm-client <vm>]
# VM flags are forwarded to the rigs that take them; unset, each rig uses its
# own default (beep-smoke, beep-node-a, beep-node-b, beep-client). Rigs run
# one at a time, so no VM is ever used by two rigs concurrently.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

RIGS="smoke wg-2node wg-2node-v6 wg-2node-dualstack wg-2node-ethclient nowg-2node eth-ingress-2node
k3s-controller k3s-controller-cert k3s-controller-dualstack k3s-controller-v6only e2e-lb-k3s e2e-lb-bidirectional-k3s
memory-smoke-controller kernel-smoke-6.6 kernel-smoke-6.12 kernel-smoke-latest"

# rig_def <rig> -- sets R_SCRIPT, R_ARGS (extra fixed args), R_KIND (single|ab|abc|host|ci),
# R_MARK (RC-BUILD: binary rigs; RC-IMAGE: k3s rigs, which also print RC-BUILD/RC-DEPLOYED;
# CI-ATTESTED: host rigs by default), R_CHECK (CI check-run name for host rigs)
rig_def() {
  R_ARGS="" R_CHECK=""
  case "$1" in
    smoke) R_SCRIPT=smoke.sh R_KIND=single R_MARK=RC-BUILD ;;
    wg-2node) R_SCRIPT=smoke-wg-2node.sh R_KIND=abc R_MARK=RC-BUILD ;;
    wg-2node-v6) R_SCRIPT=smoke-wg-2node.sh R_ARGS="--family 6" R_KIND=abc R_MARK=RC-BUILD ;;
    wg-2node-dualstack) R_SCRIPT=smoke-wg-2node-dualstack.sh R_KIND=ab R_MARK=RC-BUILD ;;
    wg-2node-ethclient) R_SCRIPT=smoke-wg-2node-ethclient.sh R_KIND=ab R_MARK=RC-BUILD ;;
    nowg-2node) R_SCRIPT=smoke-nowg-2node.sh R_KIND=abc R_MARK=RC-BUILD ;;
    eth-ingress-2node) R_SCRIPT=smoke-eth-ingress-2node.sh R_KIND=abc R_MARK=RC-BUILD ;;
    k3s-controller) R_SCRIPT=smoke-k3s-controller.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    k3s-controller-cert) R_SCRIPT=smoke-k3s-controller.sh R_ARGS="--client-cert-auth" R_KIND=abc R_MARK=RC-IMAGE ;;
    k3s-controller-dualstack) R_SCRIPT=smoke-k3s-controller-dualstack.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    k3s-controller-v6only) R_SCRIPT=smoke-k3s-controller-v6only.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    e2e-lb-k3s) R_SCRIPT=e2e-lb-k3s.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    e2e-lb-bidirectional-k3s) R_SCRIPT=e2e-lb-bidirectional-k3s.sh R_KIND=abc R_MARK=RC-IMAGE ;;
    memory-smoke-controller) R_SCRIPT=memory-smoke-controller.sh R_KIND=ci R_MARK=CI-ATTESTED R_CHECK=memory-smoke ;;
    kernel-smoke-*) R_SCRIPT=kernel-smoke.sh R_ARGS="${1#kernel-smoke-}" R_KIND=ci R_MARK=CI-ATTESTED R_CHECK="kernel-smoke (${1#kernel-smoke-})" ;;
    *) return 1 ;;
  esac
  if [ "$R_KIND" = ci ] && [ "${LOCAL:-0}" = 1 ]; then R_KIND=host R_MARK=RC-BUILD; fi
}

host_prep() { # host_prep <binary the rig will run>
  [ "${RV_OS:-$(uname -s)}" = Linux ] || { echo "host rig needs a Linux host" >&2; return 77; }
  # shellcheck disable=SC2086
  ( cd "$REPO_ROOT" && ${RV_HOST_BUILD:-cargo build --locked --release -p beep -p beep-controller} ) || return 1
  local hash
  hash="$("$SCRIPT_DIR/rc-sha256.sh" "$1")" || return 1
  echo "RC-BUILD: $HEAD_SHA $hash"
  echo "RC-DEPLOYED: $hash"
}

CI_TSV="" CI_ERR=""
ci_fetch() { # one paginated query for every check run on HEAD_SHA
  CI_TSV="$("${RV_GH:-gh}" api --paginate "repos/${RV_REPO:-litehop/beep}/commits/$HEAD_SHA/check-runs" \
    --jq '.check_runs[] | [.name, .status, (.conclusion // "none"), .head_sha] | @tsv' 2>&1)" \
    || { CI_ERR="cannot query check runs: $CI_TSV"; CI_TSV=""; }
}

# Verdict for a CI-attested rig: 0 only if a run of that check named exactly <name> on exactly HEAD concluded success.
ci_verdict() { # ci_verdict <check-name>
  local name status concl sha other="" last=""
  [ -z "$CI_ERR" ] || { echo "CI-ATTESTED $1: $CI_ERR"; return 1; }
  while IFS=$'\t' read -r name status concl sha; do
    [ "$name" = "$1" ] || continue
    if [ "$sha" != "$HEAD_SHA" ]; then other="$sha"; continue; fi
    if [ "$status" = completed ] && [ "$concl" = success ]; then
      echo "CI-ATTESTED $1: success on $HEAD_SHA"
      return 0
    fi
    last="$status/$concl"
  done <<<"$CI_TSV"
  if [ -n "$last" ]; then echo "CI-ATTESTED $1: not success on $HEAD_SHA ($last)"
  elif [ -n "$other" ]; then echo "CI-ATTESTED $1: only a run for $other, none for $HEAD_SHA"
  else echo "CI-ATTESTED $1: no check run on $HEAD_SHA"; fi
  return 1
}

host_sudo() { # root where available; RV_SUDO overrides (tests)
  if [ -n "${RV_SUDO+x}" ]; then $RV_SUDO "$@"
  elif [ "$(id -u)" -eq 0 ]; then "$@"
  else sudo "$@"; fi
}

host_memory_smoke() {
  local rc=0
  host_prep target/release/beep-controller || return $?
  host_sudo bash scripts/memory-smoke-controller.sh run || rc=$?
  host_sudo bash scripts/memory-smoke-controller.sh cleanup || true
  return "$rc"
}

host_kernel_smoke() { # host_kernel_smoke <kernel>
  host_prep target/release/beep || return $?
  bash scripts/kernel-smoke.sh "$1" target/release/beep
}

verify_image() { # verify_image <log> <sha> -- the k3s image marker must name the RC commit
  local line ref seen=0
  while IFS= read -r line; do
    seen=1
    ref="${line#RC-IMAGE: }"
    if ! [[ "$ref" =~ (^|[:@/])$2(-[A-Za-z0-9]+)?$ ]]; then
      echo "RC-IMAGE '$ref' is not commit $2"
      return 1
    fi
  done < <(grep -E "^RC-IMAGE: " "$1" || true)
  [ "$seen" -eq 1 ] || { echo "cannot verify RC image: no 'RC-IMAGE:' line in rig output"; return 2; }
}

# Verdict for a finished rig whose exit code was 0. Prints the detail; returns 0 verified, 1 mismatch, 2 no marker.
verify_rc() { # verify_rc <log> <marker> <sha>
  local line sha hash built="" dep seen=0
  if [ "$2" = RC-IMAGE ]; then verify_image "$1" "$3" || return $?; fi
  while read -r line sha hash; do
    seen=1
    if [ "$sha" != "$3" ] || ! [[ "$hash" =~ ^[0-9a-f]{64}$ ]]; then
      echo "RC-BUILD '$sha $hash' is not commit $3 with an artifact hash"
      return 1
    fi
    built="$built $hash"
  done < <(grep -E "^RC-BUILD: " "$1" || true)
  [ "$seen" -eq 1 ] || { echo "cannot verify deployed artifact: no 'RC-BUILD: <sha> <sha256>' line in rig output"; return 2; }
  seen=0
  while read -r line dep; do
    seen=1
    case "$built " in
      *" $dep "*) ;;
      *) echo "deployed artifact $dep is not the build from $3 (built:$built)"; return 1 ;;
    esac
  done < <(grep -E "^RC-DEPLOYED: " "$1" || true)
  [ "$seen" -eq 1 ] || { echo "cannot verify deployed artifact: rig printed no 'RC-DEPLOYED:' line"; return 2; }
  echo "deployed artifact matches the build from HEAD"
}

list_matrix() {
  local rig
  for rig in $RIGS; do
    rig_def "$rig"
    printf '%s\t%s %s\t%s\n' "$rig" "$R_SCRIPT" "$R_ARGS" "$R_MARK"
  done
}

ONLY="" LIST=0 LOCAL=0 VM="" VM_A="" VM_B="" VM_CLIENT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --list) LIST=1; shift ;;
    --local-host-rigs) LOCAL=1; shift ;;
    --only) ONLY="${2:?--only needs a rig name}"; shift 2 ;;
    --vm) VM="${2:?}"; shift 2 ;;
    --vm-a) VM_A="${2:?}"; shift 2 ;;
    --vm-b) VM_B="${2:?}"; shift 2 ;;
    --vm-client) VM_CLIENT="${2:?}"; shift 2 ;;
    *) echo "usage: $0 [--list] [--only <rig>] [--local-host-rigs] [--vm <vm>] [--vm-a <vm>] [--vm-b <vm>] [--vm-client <vm>]" >&2; exit 2 ;;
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

if [ "$LOCAL" -eq 0 ]; then ci_fetch; fi

NAMES=() STATUSES=() DETAILS=()
for rig in $RIGS; do
  rig_def "$rig"
  if [ "$R_KIND" = ci ]; then
    if detail="$(ci_verdict "$R_CHECK")"; then status=PASS; else status=FAIL; fi
    NAMES+=("$rig") STATUSES+=("$status") DETAILS+=("$detail")
    continue
  fi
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
    # shellcheck disable=SC2086
    *) ( cd "$REPO_ROOT" && bash "scripts/$R_SCRIPT" $R_ARGS ${args[@]+"${args[@]}"} ) 2>&1 | tee "$log" ;;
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
