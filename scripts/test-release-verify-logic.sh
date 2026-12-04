#!/usr/bin/env bash
# Logic test for scripts/release-verify.sh with stubbed rigs and a stubbed `gh`
# in a throwaway git repo: the release gate must go red on any rig that failed,
# was skipped, cannot prove it deployed the artifact built from the commit being
# released, or lacks a green CI check run on exactly that commit. No VM, k3s or
# network.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

FAKE="$WORK/repo"
MODES="$WORK/modes"
ARGS="$WORK/args"
mkdir -p "$FAKE/scripts" "$FAKE/target/release" "$MODES" "$ARGS" "$WORK/bin"
cp "$REPO/scripts/release-verify.sh" "$REPO/scripts/rc-sha256.sh" "$FAKE/scripts/"
printf beep > "$FAKE/target/release/beep"
printf controller > "$FAKE/target/release/beep-controller"

BUILT=$(printf 'a%.0s' {1..64})
OTHER=$(printf 'b%.0s' {1..64})

# One stub per script in the real matrix; its marker kind comes from --list.
# MODES/<script-basename> picks the behaviour: green | red | skip | silent |
# latest (k3s image :latest) | stale (an older commit) | noimage (k3s rig that
# never read the image back) | nobuild | nodeployed | hashmismatch (deployed a
# different binary than was built) | nohash (RC-BUILD without an artifact hash).
while IFS=$'\t' read -r _ script marker; do
  base="${script%% *}"
  base="${base%.sh}"
  [ ! -f "$FAKE/scripts/$base.sh" ] || continue
  cat > "$FAKE/scripts/$base.sh" <<STUB
#!/usr/bin/env bash
echo "\$*" >> "$ARGS/$base"
mode="\$(cat "$MODES/$base" 2>/dev/null || echo green)"
sha="\$(git rev-parse HEAD)"
suffix=""
case "$base" in *dualstack) suffix=-dualstack ;; esac
marker="$marker"
ref="docker.io/valerauko/beep-lb:\$sha\$suffix"
bsha="\$sha" bhash="$BUILT" dhash="$BUILT"
case "\$mode" in
  red) echo "rig failed"; exit 1 ;;
  skip) exit 77 ;;
  silent) exit 0 ;;
  latest) ref="docker.io/valerauko/beep-lb:latest" ;;
  stale) ref="docker.io/valerauko/beep-lb:0000000000000000000000000000000000000000"; bsha=0000000000000000000000000000000000000000 ;;
  hashmismatch) dhash="$OTHER" ;;
esac
[ "\$mode" = nobuild ] || { [ "\$mode" = nohash ] && echo "RC-BUILD: \$bsha" || echo "RC-BUILD: \$bsha \$bhash"; }
[ "\$mode" = nodeployed ] || echo "RC-DEPLOYED: \$dhash"
if [ "\$marker" = RC-IMAGE ] && [ "\$mode" != noimage ]; then echo "RC-IMAGE: \$ref"; fi
exit 0
STUB
done < <(bash "$FAKE/scripts/release-verify.sh" --list)

git -C "$FAKE" init -q
git -C "$FAKE" -c user.name=t -c user.email=t@t add -A
git -C "$FAKE" -c user.name=t -c user.email=t@t commit -q -m stubs
HEAD_SHA="$(git -C "$FAKE" rev-parse HEAD)"

# gh stub: applies the caller's real --jq expression (so the query is tested)
# to the check runs collected in $WORK/runs.jsonl; GH_FAIL=1 simulates an API error.
cat > "$WORK/bin/gh" <<GH
#!/usr/bin/env bash
[ ! -f "$WORK/gh-fail" ] || { echo "gh: HTTP 502" >&2; exit 1; }
[ "\$1" = api ] || exit 2
echo "\$*" > "$WORK/gh-args"
expr=""
while [ \$# -gt 0 ]; do [ "\$1" = --jq ] && expr="\$2"; shift; done
jq -rs '{check_runs: .}' "$WORK/runs.jsonl" | jq -r "\$expr"
GH
chmod +x "$WORK/bin/gh"

ci_run() { # ci_run <name> <status> <conclusion|null> [sha]
  jq -nc --arg n "$1" --arg s "$2" --arg c "$3" --arg h "${4:-$HEAD_SHA}" \
    '{name: $n, status: $s, conclusion: (if $c == "null" then null else $c end), head_sha: $h}' >> "$WORK/runs.jsonl"
}
ci_green() {
  : > "$WORK/runs.jsonl"
  rm -f "$WORK/gh-fail"
  ci_run memory-smoke completed success
  ci_run "kernel-smoke (6.6)" completed success
  ci_run "kernel-smoke (6.12)" completed success
  ci_run "kernel-smoke (latest)" completed success
  ci_run fmt completed success
}

export RV_OS=Linux RV_SUDO=env RV_HOST_BUILD=true RV_GH="$WORK/bin/gh"

PASS=0
FAIL=0
run_gate() { # run_gate [rig-script=mode ...] -- sets OUT and RC
  rm -f "$MODES"/* "$ARGS"/*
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
ci_green

run_gate
check "all_green_verified_rigs_and_green_ci_pass_the_gate" pass 'RELEASE GATE: PASS \(17 rigs'

RV_OS=Darwin run_gate
check "the_gate_is_passable_on_the_operators_macos_host_because_host_rigs_are_ci_attested" pass 'RELEASE GATE: PASS \(17 rigs'

run_gate smoke-k3s-controller=red
check "a_red_rig_blocks_the_release" fail '^k3s-controller +FAIL'

run_gate smoke-wg-2node-ethclient=skip
check "a_skipped_rig_blocks_the_release_instead_of_counting_as_green" fail 'wg-2node-ethclient +SKIP'

run_gate e2e-lb-k3s=latest
check "a_rig_that_deployed_latest_instead_of_the_rc_fails_the_gate" fail 'e2e-lb-k3s +UNVERIFIED.*beep-lb:latest'

run_gate smoke-eth-ingress-2node=stale
check "a_rig_that_tested_an_older_commit_fails_the_gate" fail 'eth-ingress-2node +UNVERIFIED.*is not commit'

run_gate smoke-nowg-2node=silent
check "a_rig_that_prints_no_build_marker_cannot_be_verified_and_fails" fail 'nowg-2node +UNVERIFIED.*cannot verify deployed artifact'

run_gate e2e-lb-bidirectional-k3s=noimage
check "a_k3s_rig_that_never_proved_its_deployed_image_fails" fail 'e2e-lb-bidirectional-k3s +UNVERIFIED.*cannot verify RC image'

run_gate smoke-k3s-controller-dualstack=latest
check "the_dualstack_rc_tag_suffix_is_accepted_only_on_the_rc_sha" fail 'k3s-controller-dualstack +UNVERIFIED'

run_gate smoke=hashmismatch
check "a_rig_that_deployed_a_different_binary_than_was_built_fails_even_with_the_right_commit" fail '^smoke +UNVERIFIED.*is not the build'

run_gate e2e-lb-k3s=hashmismatch
check "a_k3s_image_holding_a_different_binary_than_was_built_fails" fail '^e2e-lb-k3s +UNVERIFIED.*is not the build'

run_gate smoke-nowg-2node=nodeployed
check "a_rig_that_does_not_report_the_deployed_hash_cannot_be_verified" fail 'nowg-2node +UNVERIFIED.*no .RC-DEPLOYED:. line'

run_gate smoke-wg-2node-dualstack=nobuild
check "a_rig_that_reports_a_deployed_hash_without_a_build_hash_cannot_be_verified" fail 'wg-2node-dualstack +UNVERIFIED.*no .RC-BUILD'

run_gate smoke-eth-ingress-2node=nohash
check "a_build_marker_without_an_artifact_hash_proves_nothing_about_the_deployed_binary" fail 'eth-ingress-2node +UNVERIFIED'

run_gate
if grep -q -- '--family 6' "$ARGS/smoke-wg-2node" && grep -q -- '--client-cert-auth' "$ARGS/smoke-k3s-controller"; then
  echo "PASS: the_v6_wireguard_and_client_cert_rows_run_their_flags"
  PASS=$((PASS + 1))
else
  echo "FAIL: the_v6_wireguard_and_client_cert_rows_run_their_flags (v6 over WireGuard and client-cert auth would silently go untested)"
  FAIL=$((FAIL + 1))
fi

# CI-attested host rigs.
: > "$WORK/runs.jsonl"
ci_run "kernel-smoke (6.6)" completed success
ci_run "kernel-smoke (6.12)" completed success
ci_run "kernel-smoke (latest)" completed success
ci_run memory-smoke completed failure
run_gate
check "a_failed_memory_smoke_check_blocks_the_release" fail 'memory-smoke-controller +FAIL +CI-ATTESTED memory-smoke: not success on .*completed/failure'

ci_green
: > "$WORK/runs.jsonl"
ci_run memory-smoke in_progress null
ci_run "kernel-smoke (6.6)" completed success
ci_run "kernel-smoke (6.12)" completed success
ci_run "kernel-smoke (latest)" completed success
run_gate
check "a_pending_memory_smoke_check_is_not_a_pass" fail 'memory-smoke-controller +FAIL +CI-ATTESTED.*in_progress'

ci_green
: > "$WORK/runs.jsonl"
ci_run memory-smoke completed success 0000000000000000000000000000000000000000
ci_run "kernel-smoke (6.6)" completed success
ci_run "kernel-smoke (6.12)" completed success
ci_run "kernel-smoke (latest)" completed success
run_gate
check "a_green_check_for_a_different_commit_does_not_attest_this_one" fail 'memory-smoke-controller +FAIL +CI-ATTESTED.*only a run for 0000'

ci_green
: > "$WORK/runs.jsonl"
ci_run memory-smoke completed success
ci_run "kernel-smoke (6.6)" completed success
ci_run "kernel-smoke (6.12)" completed success
run_gate
check "a_missing_kernel_smoke_check_blocks_the_release" fail 'kernel-smoke-latest +FAIL +CI-ATTESTED kernel-smoke \(latest\): no check run'
check "other_kernels_are_judged_independently" fail 'kernel-smoke-6.12 +PASS'

ci_green
: > "$WORK/runs.jsonl"
ci_run memory-smoke completed success
ci_run "kernel-smoke (6.6)" completed success
ci_run "kernel-smoke (6.12)" completed failure
ci_run "kernel-smoke (latest)" completed success
run_gate
check "one_red_kernel_blocks_the_release_even_if_the_others_are_green" fail 'kernel-smoke-6.12 +FAIL +CI-ATTESTED'

ci_green
: > "$WORK/runs.jsonl"
ci_run memory-smoke completed failure
ci_run memory-smoke completed success
ci_run "kernel-smoke (6.6)" completed success
ci_run "kernel-smoke (6.12)" completed success
ci_run "kernel-smoke (latest)" completed success
run_gate
check "a_green_rerun_of_a_failed_check_on_the_same_commit_attests" pass 'RELEASE GATE: PASS'

ci_green
touch "$WORK/gh-fail"
run_gate
check "an_unreachable_check_run_api_fails_the_ci_rows_instead_of_passing" fail 'kernel-smoke-6.6 +FAIL +CI-ATTESTED.*cannot query check runs'
rm -f "$WORK/gh-fail"

ci_green
run_gate
if grep -q "commits/$HEAD_SHA/check-runs" "$WORK/gh-args" && grep -q -- '--paginate' "$WORK/gh-args"; then
  echo "PASS: ci_attestation_queries_all_pages_of_check_runs_for_exactly_head"
  PASS=$((PASS + 1))
else
  echo "FAIL: ci_attestation_queries_all_pages_of_check_runs_for_exactly_head ($(cat "$WORK/gh-args"))"
  FAIL=$((FAIL + 1))
fi

# --local-host-rigs: host rigs run here and must prove the artifact; gh is not consulted.
GATE_ARGS=(--local-host-rigs)
touch "$WORK/gh-fail"
run_gate
check "local_host_rigs_run_on_a_linux_host_without_consulting_ci" pass 'RELEASE GATE: PASS \(17 rigs'
rm -f "$WORK/gh-fail"

run_gate kernel-smoke=red
check "a_red_local_kernel_smoke_blocks_the_release" fail 'kernel-smoke-6.6 +FAIL'

run_gate memory-smoke-controller=skip
check "a_skipped_local_host_rig_blocks_the_release" fail 'memory-smoke-controller +SKIP'

RV_OS=Darwin run_gate
check "local_host_rigs_on_a_non_linux_host_block_the_release_instead_of_silently_passing" fail 'kernel-smoke-latest +SKIP'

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

# cargo-zigbuild.sh must hash the binary the rigs deploy: beep-controller for
# `-p beep-controller`, under the target triple minus its glibc suffix.
cp "$REPO/scripts/cargo-zigbuild.sh" "$FAKE/scripts/"
cat > "$WORK/bin/cargo" <<CARGO
#!/usr/bin/env bash
for p in release debug; do
  mkdir -p "$FAKE/target/aarch64-unknown-linux-gnu/\$p"
  printf ctrl-\$p > "$FAKE/target/aarch64-unknown-linux-gnu/\$p/beep-controller"
  printf loader-\$p > "$FAKE/target/aarch64-unknown-linux-gnu/\$p/beep"
done
CARGO
chmod +x "$WORK/bin/cargo"
OUT="$(PATH="$WORK/bin:$PATH" bash "$FAKE/scripts/cargo-zigbuild.sh" --release -p beep-controller --target aarch64-unknown-linux-gnu.2.36)"
want_ctrl="$(printf ctrl-release | "$REPO/scripts/rc-sha256.sh")"
want_beep="$(printf loader-release | "$REPO/scripts/rc-sha256.sh")"
if [ "$OUT" = "RC-BUILD: $HEAD_SHA $want_ctrl" ]; then
  echo "PASS: zigbuild_hashes_the_controller_binary_for_p_beep_controller"
  PASS=$((PASS + 1))
else
  echo "FAIL: zigbuild_hashes_the_controller_binary_for_p_beep_controller (got '$OUT')"
  FAIL=$((FAIL + 1))
fi
OUT="$(PATH="$WORK/bin:$PATH" bash "$FAKE/scripts/cargo-zigbuild.sh" --release --target aarch64-unknown-linux-gnu)"
if [ "$OUT" = "RC-BUILD: $HEAD_SHA $want_beep" ]; then
  echo "PASS: zigbuild_hashes_the_loader_binary_by_default"
  PASS=$((PASS + 1))
else
  echo "FAIL: zigbuild_hashes_the_loader_binary_by_default (got '$OUT')"
  FAIL=$((FAIL + 1))
fi
want_dbg="$(printf ctrl-debug | "$REPO/scripts/rc-sha256.sh")"
OUT="$(PATH="$WORK/bin:$PATH" bash "$FAKE/scripts/cargo-zigbuild.sh" -p beep-controller --target aarch64-unknown-linux-gnu.2.36)"
if [ "$OUT" = "RC-BUILD: $HEAD_SHA $want_dbg" ]; then
  echo "PASS: zigbuild_without_release_hashes_the_debug_binary_cargo_actually_built"
  PASS=$((PASS + 1))
else
  echo "FAIL: zigbuild_without_release_hashes_the_debug_binary_cargo_actually_built (got '$OUT'; CI's non-release cross-compile would fail)"
  FAIL=$((FAIL + 1))
fi

echo "release-verify logic: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
