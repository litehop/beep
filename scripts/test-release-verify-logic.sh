#!/usr/bin/env bash
# Logic test for scripts/release-verify.sh with stubbed rigs in a throwaway git
# repo: the release gate must go red on any rig that failed, was skipped, or
# cannot prove it tested the commit being released. No VM, k3s or network.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

FAKE="$WORK/repo"
MODES="$WORK/modes"
mkdir -p "$FAKE/scripts" "$MODES"
cp "$REPO/scripts/release-verify.sh" "$FAKE/scripts/"

# One stub per script in the real matrix; its marker kind comes from --list.
# MODES/<script-basename> picks the behaviour: green | red | skip | latest |
# stale | silent | wrongkind (the other marker kind, correct sha).
while IFS=$'\t' read -r _ script marker; do
  base="${script%% *}"
  base="${base%.sh}"
  [ ! -f "$FAKE/scripts/$base.sh" ] || continue
  cat > "$FAKE/scripts/$base.sh" <<STUB
#!/usr/bin/env bash
mode="\$(cat "$MODES/$base" 2>/dev/null || echo green)"
sha="\$(git rev-parse HEAD)"
suffix=""
case "$base" in *dualstack) suffix=-dualstack ;; esac
marker="$marker"
case "\$mode" in
  red) echo "rig failed"; exit 1 ;;
  skip) exit 77 ;;
  silent) exit 0 ;;
  latest) ref="docker.io/valerauko/beep-lb:latest" ;;
  stale) ref="docker.io/valerauko/beep-lb:0000000000000000000000000000000000000000" ;;
  wrongkind) if [ "\$marker" = RC-IMAGE ]; then marker=RC-BUILD; else marker=RC-IMAGE; fi; ref="\$sha" ;;
  *) if [ "\$marker" = RC-IMAGE ]; then ref="docker.io/valerauko/beep-lb:\$sha\$suffix"; else ref="\$sha"; fi ;;
esac
echo "\$marker: \$ref"
exit 0
STUB
done < <(bash "$FAKE/scripts/release-verify.sh" --list)

git -C "$FAKE" init -q
git -C "$FAKE" -c user.name=t -c user.email=t@t add -A
git -C "$FAKE" -c user.name=t -c user.email=t@t commit -q -m stubs

export RV_OS=Linux RV_SUDO=env RV_HOST_BUILD=true

PASS=0
FAIL=0
run_gate() { # run_gate [rig-script=mode ...] -- sets OUT and RC
  rm -f "$MODES"/*
  local kv
  for kv in "$@"; do
    case "$kv" in *=*) printf '%s' "${kv#*=}" > "$MODES/${kv%%=*}" ;; esac
  done
  set +e
  OUT="$(bash "$FAKE/scripts/release-verify.sh" ${GATE_ARGS[@]+"${GATE_ARGS[@]}"} 2>&1)"
  RC=$?
  set -e
}
check() { # check <label> <want-rc: pass|fail> <output-regex>
  local want_zero=0 ok=1
  [ "$2" = pass ] || want_zero=1
  if [ "$want_zero" -eq 0 ]; then [ "$RC" -eq 0 ] || ok=0; else [ "$RC" -ne 0 ] || ok=0; fi
  grep -qE "$3" <<<"$OUT" || ok=0
  if [ "$ok" -eq 1 ]; then
    echo "PASS: $1"
    PASS=$((PASS + 1))
  else
    echo "FAIL: $1 (rc=$RC, wanted $2 matching /$3/)"
    echo "$OUT" | tail -25
    FAIL=$((FAIL + 1))
  fi
}
GATE_ARGS=()

run_gate
check "all_green_and_verified_rigs_pass_the_gate" pass 'RELEASE GATE: PASS \(15 rigs'

run_gate smoke-k3s-controller=red
check "a_red_rig_blocks_the_release" fail '^k3s-controller +FAIL'

run_gate smoke-wg-2node-ethclient=skip
check "a_skipped_rig_blocks_the_release_instead_of_counting_as_green" fail 'wg-2node-ethclient +SKIP'

run_gate e2e-lb-k3s=latest
check "a_rig_that_deployed_latest_instead_of_the_rc_fails_the_gate" fail 'e2e-lb-k3s +UNVERIFIED.*beep-lb:latest'

run_gate smoke-eth-ingress-2node=stale
check "a_rig_that_tested_an_older_commit_fails_the_gate" fail 'eth-ingress-2node +UNVERIFIED'

run_gate smoke-nowg-2node=silent
check "a_rig_that_prints_no_build_marker_cannot_be_verified_and_fails" fail 'nowg-2node +UNVERIFIED.*cannot verify RC image'

run_gate e2e-lb-bidirectional-k3s=wrongkind
check "a_k3s_rig_that_built_the_rc_but_never_proved_its_deployed_image_fails" fail 'e2e-lb-bidirectional-k3s +UNVERIFIED'

run_gate smoke=wrongkind
check "a_binary_rig_cannot_pass_on_an_image_marker_alone" fail '^smoke +UNVERIFIED'

run_gate smoke-k3s-controller-dualstack=latest
check "the_dualstack_rc_tag_suffix_is_accepted_only_on_the_rc_sha" fail 'k3s-controller-dualstack +UNVERIFIED'

run_gate kernel-smoke=red
check "a_red_kernel_smoke_blocks_the_release" fail 'kernel-smoke-6.6 +FAIL'

run_gate memory-smoke-controller=skip
check "a_skipped_host_rig_blocks_the_release" fail 'memory-smoke-controller +SKIP'

RV_OS=Darwin run_gate
check "host_rigs_on_a_non_linux_host_block_the_release_instead_of_silently_passing" fail 'kernel-smoke-latest +SKIP'

GATE_ARGS=(--list)
run_gate
if grep -qiE 'ipvs|proxy-mode' <<<"$OUT" || ! grep -q 'k3s-controller' <<<"$OUT"; then
  echo "FAIL: the_ipvs_rig_is_never_part_of_the_release_matrix (it leaves IPVS state that breaks later rigs)"
  FAIL=$((FAIL + 1))
else
  echo "PASS: the_ipvs_rig_is_never_part_of_the_release_matrix"
  PASS=$((PASS + 1))
fi

GATE_ARGS=(--only e2e-lb-k3s)
run_gate
check "only_runs_exactly_one_rig" pass '1 rigs, all on'

GATE_ARGS=(--only no-such-rig)
run_gate
check "an_unknown_rig_name_is_rejected_not_silently_passed" fail 'unknown rig'

GATE_ARGS=()
echo dirty > "$FAKE/scripts/untracked"
run_gate
check "a_dirty_tree_is_refused_because_the_gate_must_test_a_committed_state" fail 'working tree is dirty'
rm -f "$FAKE/scripts/untracked"

echo "release-verify logic: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
