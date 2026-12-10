#!/usr/bin/env bash
# Unit test for scripts/real-cloud-evidence.sh. Runs the real script with
# stub ip/wg/tcpdump/bpftool (and id/setsid/timeout/sysctl/uname so it also runs
# on non-Linux hosts) first on PATH, in the same style as the sibling
# scripts/test-*-logic.sh suites. Each case is named for the operator harm it
# prevents: wrong or missing evidence that would be mistaken for proof.
# shellcheck disable=SC2016  # stub bodies are literal scripts
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$REPO/scripts/real-cloud-evidence.sh"
WORK="$(mktemp -d)"
trap 'pkill -f "$WORK/bin/tcpdump" 2>/dev/null || true; rm -rf "$WORK"' EXIT
BIN="$WORK/bin"
mkdir -p "$BIN"

stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" >"$BIN/$1"; chmod +x "$BIN/$1"; }

stub id 'echo 0'
stub setsid 'exec "$@"'
stub timeout 'shift; exec "$@"'
stub uname 'echo 6.8.0-stub'
stub sysctl 'for k in "$@"; do echo "$k = 1"; done'
stub bpftool 'echo "[{\"map\":\"$*\"}]"'
stub ss 'echo ss'
stub nsenter 'echo "nsenter $*" >>"$STUB_LOG"'
stub nstat '
echo "nstat $*" >>"$STUB_LOG"
echo "#kernel"
for k in "$@"; do
  case "$k" in -*) continue ;; esac
  case " ${STUB_NSTAT_MISSING:-} " in *" $k "*) continue ;; esac
  printf "%-32s%-12s0.0\n" "$k" "${STUB_NSTAT_VAL-0}"
done'
stub ip '
echo "ip $*" >>"$STUB_LOG"
d4="[{\"dev\":\"eth0\"}]" rg="[{\"dev\":\"eth1\"}]"
case "$*" in
  "link show geneve0") exit 0 ;;
  "link show cni0") [ -z "${STUB_NO_CNI0:-}" ] || exit 1 ;;
  "netns list") echo "${STUB_NETNS-podns (id: 0)}" ;;
  "netns exec "*"route get"*) [ -z "${STUB_ROUTE_FAIL:-}" ] || { echo "RTNETLINK answers: Network is unreachable"; exit 2; } ;;
  "netns exec "*) exit 0 ;;
  "-s -j link show geneve0") echo "[{\"stats64\":{\"rx\":{\"packets\":${STUB_PKTS-1}},\"tx\":{\"packets\":${STUB_PKTS-1}}}}]" ;;
  "-j route show default") echo "${STUB_DEFAULT4-$d4}" ;;
  "-6 -j route show default") echo "${STUB_DEFAULT6-[]}" ;;
  "-j route get "*) echo "${STUB_ROUTE_GET-$rg}" ;;
  *) exit 1 ;;
esac'
stub wg '
case "$*" in
  "show interfaces") echo "${STUB_WG_IFACES-wg0}" ;;
  "show "*" endpoints") echo "${STUB_WG_ENDPOINTS-peerkey	203.0.113.9:51820}" ;;
  *) echo "wg-out" ;;
esac'
stub tcpdump '
echo "tcpdump $*" >>"$STUB_LOG"
iface="" out=""
while [ "$#" -gt 0 ]; do
  case "$1" in -i) iface="$2"; shift ;; -w) out="$2"; shift ;; esac
  shift
done
[ "$iface" != "${STUB_TCPDUMP_FAIL_IFACE:-}" ] || { echo "stub: no such device" >&2; exit 1; }
echo pkt >"$out"
trap "exit 0" INT TERM
while :; do sleep 1; done'

mkdir -p "$WORK/pidfake"
PASS=0
FAIL=0
n=0

# run_case <label> <expected-exit> <expected-stderr-substring> -- args...
# Env for the stubs comes from the caller's exported STUB_* variables.
run_case() {
  local label="$1" expect="$2" msg="$3" status=0 out
  shift 4
  n=$((n + 1))
  export STUB_LOG="$WORK/log-$n"
  : >"$STUB_LOG"
  out="$(PATH="$BIN:$PATH" bash "$SCRIPT" "$@" 2>&1)" || status=$?
  if [ "$status" = "$expect" ] && { [ -z "$msg" ] || printf '%s' "$out" | grep -qF -- "$msg"; }; then
    echo "PASS: $label"
    PASS=$((PASS + 1))
  else
    echo "FAIL: $label (exit $status, expected $expect, wanted '$msg'): $out"
    FAIL=$((FAIL + 1))
  fi
  LAST_LOG="$STUB_LOG"
}

expect_true() { # expect_true <label> <command...>
  local label="$1"
  shift
  if "$@"; then echo "PASS: $label"; PASS=$((PASS + 1)); else echo "FAIL: $label"; FAIL=$((FAIL + 1)); fi
}

reset_env() { unset STUB_DEFAULT4 STUB_DEFAULT6 STUB_ROUTE_GET STUB_WG_IFACES STUB_WG_ENDPOINTS STUB_TCPDUMP_FAIL_IFACE STUB_NO_CNI0 STUB_NETNS STUB_PKTS STUB_NSTAT_VAL STUB_NSTAT_MISSING STUB_ROUTE_FAIL; }

reset_env
mkdir -p "$WORK/pin"
touch "$WORK/pin/FLOW_TABLE" "$WORK/pin/FRONT_MISSES"
export BEEP_PIN_DIR="$WORK/pin"

# Without `// empty`, jq -e on an empty v4 route list ([]) still exits 1 but
# prints "null" on stdout; the v6 fallback then appends the real dev, so the
# iface becomes "null\neth0" and rp_filter evidence is recorded for a garbage key.
export STUB_DEFAULT4='[]' STUB_DEFAULT6='[{"dev":"eth0"}]' STUB_WG_IFACES=""
run_case "v6-only default route is snapshotted" 0 "" -- before "$WORK/d1a"
expect_true "rp_filter evidence is for the real v6 default iface, not a garbled multi-line key" \
  grep -qxF 'net.ipv4.conf.eth0.rp_filter = 1' "$WORK/d1a/before/rp_filter.txt"
expect_true "no 'null' leaked into rp_filter evidence" test "$(grep -c null "$WORK/d1a/before/rp_filter.txt" || true)" = 0

# No route at all must die cleanly, not record evidence for an empty iface.
export STUB_DEFAULT4='[]' STUB_DEFAULT6='[]'
run_case "no default route at all dies instead of recording rp_filter evidence" 1 "no default-route interface" -- before "$WORK/d1"
reset_env

# Default route through wg0 made NIC == wg iface: two tcpdumps wrote one
# file and the "only WireGuard crosses the NIC" proof was invalid.
export STUB_ROUTE_GET='[{"dev":"wg0"}]'
run_case "underlay NIC resolving to the wg iface dies before any capture" 1 "underlay NIC resolved to the wireguard iface" -- pcap-start "$WORK/d2"
expect_true "no tcpdump started when NIC == wg" test "$(grep -c '^tcpdump' "$LAST_LOG" || true)" = 0
reset_env

# Multi-NIC node: default route is eth0 but the peer endpoint is reached via
# eth1; capturing eth0 would show an empty, misleading underlay pcap.
run_case "underlay pcap follows the route to the wg endpoint, not the default route" 0 "" -- pcap-start "$WORK/d3"
expect_true "underlay capture runs on the endpoint-route NIC (eth1)" grep -q 'tcpdump.* -i eth1 ' "$LAST_LOG"
expect_true "route lookup used the wg peer endpoint address" grep -q 'ip -j route get 203.0.113.9' "$LAST_LOG"
expect_true "underlay pcap has its own name, distinct from the wg pcap" test -e "$WORK/d3/eth1-underlay.pcap" -a -e "$WORK/d3/wg0.pcap"
run_case "pcap-stop after a normal pcap-start succeeds" 0 "" -- pcap-stop "$WORK/d3"
reset_env

# Non-wg node: no default-route lookup, no NIC capture.
export STUB_WG_IFACES="" STUB_DEFAULT4='[]' STUB_NO_CNI0=1
run_case "non-wg node starts only geneve.pcap and needs no default route" 0 "" -- pcap-start "$WORK/d4"
expect_true "only one tcpdump on a non-wg node" test "$(grep -c '^tcpdump' "$LAST_LOG")" = 1
run_case "pcap-stop on non-wg node succeeds" 0 "" -- pcap-stop "$WORK/d4"
reset_env

# A stale pid file from a crashed run must not block a fresh capture.
mkdir -p "$WORK/d5"
sleep 0 &
dead=$!
wait "$dead"
echo "$dead" >"$WORK/d5/tcpdump.pid"
export STUB_WG_IFACES=""
run_case "stale (dead) pid in tcpdump.pid does not block a new pcap-start" 0 "" -- pcap-start "$WORK/d5"
run_case "pcap-stop cleanup d5" 0 "" -- pcap-stop "$WORK/d5"
reset_env

# A live pid means a capture is already running; starting another would
# clobber its pcap.
mkdir -p "$WORK/d6"
sleep 30 &
live=$!
echo "$live" >"$WORK/d6/tcpdump.pid"
export STUB_WG_IFACES=""
run_case "live pid in tcpdump.pid refuses a second pcap-start" 1 "pcap already started" -- pcap-start "$WORK/d6"
kill "$live" 2>/dev/null || true
wait "$live" 2>/dev/null || true
reset_env

# Second capture failing must not leave the first tcpdump running forever.
export STUB_TCPDUMP_FAIL_IFACE=wg0
run_case "failed wg capture reports the tcpdump error" 1 "tcpdump exited at start" -- pcap-start "$WORK/d7"
orphans=1
for _ in $(seq 30); do
  orphans=0
  while read -r p; do kill -0 "$p" 2>/dev/null && orphans=1; done <"$WORK/d7/tcpdump.pid"
  [ "$orphans" = 0 ] && break
  sleep 0.1
done
expect_true "a start failure kills the already-started tcpdumps (no orphans)" test "$orphans" = 0
reset_env

# pcap-stop on a dir that never ran pcap-start / lost pcaps.txt.
mkdir -p "$WORK/d8"
echo 999999 >"$WORK/d8/tcpdump.pid"
run_case "pcap-stop without pcaps.txt gives a clear message, not a raw bash error" 1 "pcaps.txt missing" -- pcap-stop "$WORK/d8"

FRAG='(ip[6:2] & 0x3fff != 0) or (ip6 and ip6[6] == 44)'

# Fragments carry no UDP header after the first, so a plain 'udp' filter hides
# the very packets the fragment/PTB investigation needs.
run_case "pcap-start on a wg node with cni0" 0 "" -- pcap-start "$WORK/f1"
expect_true "geneve pcap filter includes IP fragments" grep -qF "udp port 6081 or $FRAG" "$LAST_LOG"
expect_true "wg iface pcap filter includes IP fragments" grep -q "tcpdump.* -i wg0 .*udp port 6081 or (ip\[6:2\]" "$LAST_LOG"
expect_true "NIC underlay filter keeps all udp and adds fragments" grep -qF "udp or $FRAG" "$LAST_LOG"
expect_true "cni0 captures icmp/icmp6 so PTB to the pod is visible" grep -q "tcpdump.* -i cni0 .*icmp or icmp6" "$LAST_LOG"
expect_true "cni0.pcap is listed so pcap-stop verifies it" grep -qx cni0.pcap "$WORK/f1/pcaps.txt"
run_case "pcap-stop with cni0 pcap" 0 "" -- pcap-stop "$WORK/f1"
reset_env

# A node without cni0 must still collect everything else; silently omitting
# the capture would look like "no PTB seen".
export STUB_NO_CNI0=1
run_case "pcap-start without cni0 succeeds" 0 "" -- pcap-start "$WORK/f2"
expect_true "no cni0 tcpdump when cni0 is absent" test "$(grep -c 'i cni0' "$LAST_LOG" || true)" = 0
expect_true "absence is recorded in cni0-skipped.txt" test -s "$WORK/f2/cni0-skipped.txt"
expect_true "cni0.pcap not expected by pcap-stop" test "$(grep -c cni0 "$WORK/f2/pcaps.txt" || true)" = 0
run_case "pcap-stop without cni0 succeeds" 0 "" -- pcap-stop "$WORK/f2"
reset_env

# before/after: nstat deltas and FRONT_MISSES.
export STUB_NSTAT_VAL=5 STUB_PKTS=1
run_case "before snapshot" 0 "" -- before "$WORK/n1"
export STUB_NSTAT_VAL=12 STUB_PKTS=3
run_case "after snapshot" 0 "" -- after "$WORK/n1"
expect_true "nstat does not update its history file (-s), so snapshots do not skew each other" grep -q '^nstat -asz ' "$LAST_LOG"
expect_true "nstat.txt holds the fragment counters" grep -q '^IpFragFails ' "$WORK/n1/before/nstat.txt"
expect_true "nstat-delta.json reports after minus before" \
  jq -e '.IpReasmFails == {before: 5, after: 12, delta: 7} and .Icmp6InPktTooBigs.delta == 7 and (keys | length) == 10' "$WORK/n1/nstat-delta.json"
expect_true "front_misses.json dumps the pinned FRONT_MISSES map in before and after" \
  grep -q 'FRONT_MISSES' "$WORK/n1/before/front_misses.json" "$WORK/n1/after/front_misses.json"
reset_env

# A counter the kernel lacks (e.g. ipv6 disabled) must not become a fake zero.
export STUB_NSTAT_VAL=1 STUB_NSTAT_MISSING="Icmp6InPktTooBigs"
run_case "before with a missing counter" 0 "" -- before "$WORK/n2"
export STUB_PKTS=3
run_case "after with a missing counter" 0 "" -- after "$WORK/n2"
expect_true "missing counter has null delta, not 0" jq -e '.Icmp6InPktTooBigs.delta == null and .IpFragOKs.delta == 0' "$WORK/n2/nstat-delta.json"
reset_env

# A node where FRONT_MISSES is not pinned (older beep) must still yield the
# geneve0/flow evidence and the exit-1 traversal verdict, with the gap recorded.
mv "$WORK/pin/FRONT_MISSES" "$WORK/pin/FM.bak"
export STUB_PKTS=1
run_case "before continues when FRONT_MISSES is not pinned" 0 "" -- before "$WORK/n3"
export STUB_PKTS=3
run_case "after continues when FRONT_MISSES is not pinned" 0 "" -- after "$WORK/n3"
mv "$WORK/pin/FM.bak" "$WORK/pin/FRONT_MISSES"
expect_true "unpinned FRONT_MISSES is recorded in front_misses-skipped.txt, not silently absent" \
  grep -q 'FRONT_MISSES is not pinned' "$WORK/n3/before/front_misses-skipped.txt" "$WORK/n3/after/front_misses-skipped.txt"
expect_true "no front_misses.json is fabricated when the map is unpinned" test ! -e "$WORK/n3/before/front_misses.json"
expect_true "other evidence is still collected without FRONT_MISSES" test -e "$WORK/n3/after/flow_table.json" -a -e "$WORK/n3/geneve0-delta.json"
reset_env

# A node without the nstat binary must not lose the rest of the snapshot, and
# a half-present nstat pair must not produce a bogus delta.
BASH_ENV="$WORK/hide-nstat.sh"
printf '%s\n' 'command() { if [ "${1-}" = -v ] && [ "${2-}" = nstat ]; then return 1; fi; builtin command "$@"; }' >"$BASH_ENV"
export BASH_ENV STUB_PKTS=1
run_case "before continues without the nstat binary" 0 "" -- before "$WORK/n4"
export STUB_PKTS=3
run_case "after continues without the nstat binary" 0 "" -- after "$WORK/n4"
unset BASH_ENV
expect_true "missing nstat is recorded in nstat-skipped.txt" test -s "$WORK/n4/before/nstat-skipped.txt" -a -s "$WORK/n4/after/nstat-skipped.txt"
expect_true "no nstat.txt is fabricated without nstat" test ! -e "$WORK/n4/before/nstat.txt"
expect_true "no nstat-delta.json is written when nstat evidence is absent" test ! -e "$WORK/n4/nstat-delta.json"
expect_true "geneve0 evidence still collected without nstat" test -e "$WORK/n4/geneve0-delta.json"
reset_env

# A garbled nstat value must not abort `after` (set -e) and lose the
# geneve0 verdict; it becomes null rather than a fake number.
export STUB_NSTAT_VAL=5 STUB_PKTS=1
run_case "before snapshot for garbled value" 0 "" -- before "$WORK/n5"
export STUB_NSTAT_VAL=garbage STUB_PKTS=3
run_case "after survives a non-numeric nstat value" 0 "" -- after "$WORK/n5"
expect_true "non-numeric nstat value yields null after/delta, numeric before kept" \
  jq -e '.IpReasmFails == {before: 5, after: null, delta: null}' "$WORK/n5/nstat-delta.json"
reset_env

# pod-probe.
run_case "pod-probe by netns name" 0 "" -- pod-probe "$WORK/p1" podns 198.51.100.7
expect_true "pod nstat reads TcpRetransSegs inside the netns" grep -q '^ip netns exec podns nstat -asz TcpRetransSegs' "$LAST_LOG"
expect_true "pod ss -ti runs inside the netns" grep -q '^ip netns exec podns ss -ti' "$LAST_LOG"
expect_true "pod route lookup targets the client ip" grep -q '^ip netns exec podns ip route get 198.51.100.7' "$LAST_LOG"
expect_true "pod link stats run inside the netns" grep -q '^ip netns exec podns ip -s link' "$LAST_LOG"
expect_true "all four pod files are written" test -e "$WORK/p1/pod/nstat.txt" -a -e "$WORK/p1/pod/ss.txt" -a -e "$WORK/p1/pod/route-get.txt" -a -e "$WORK/p1/pod/link-stats.txt"
export STUB_ROUTE_FAIL=1
run_case "pod-probe survives an unroutable client" 0 "" -- pod-probe "$WORK/p1b" podns 198.51.100.7
expect_true "the route failure is kept as evidence" grep -q 'Network is unreachable' "$WORK/p1b/pod/route-get.txt"
expect_true "probes after the failing one still run" test -e "$WORK/p1b/pod/link-stats.txt"
unset STUB_ROUTE_FAIL
run_case "pod-probe by pid uses nsenter" 0 "" -- pod-probe "$WORK/p2" $$ 198.51.100.7
expect_true "pid form enters the netns with nsenter -t <pid> -n" grep -q "^nsenter -t $$ -n -- ip route get 198.51.100.7" "$LAST_LOG"
run_case "pod-probe unknown netns name fails loudly" 1 "does not exist" -- pod-probe "$WORK/p3" nosuchns 198.51.100.7
run_case "pod-probe dead pid fails loudly" 1 "does not exist" -- pod-probe "$WORK/p4" 999999 198.51.100.7
run_case "pod-probe without client ip is a usage error" 1 "usage:" -- pod-probe "$WORK/p5" podns
run_case "pod-probe flag-like client ip is rejected" 1 "invalid client ip" -- pod-probe "$WORK/p6" podns -x
run_case "before with extra args is still a usage error" 1 "usage:" -- before "$WORK/p7" extra

echo "---"
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
