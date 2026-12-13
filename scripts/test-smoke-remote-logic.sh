#!/usr/bin/env bash
# Unit test for count0_wire_replies in scripts/smoke-remote.sh: the count-0
# silent-drop wire check must stay strict (RST, SYN-ACK, unreachable from a
# count-0 port fail) without flaking on traffic that cannot answer the probe.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# smoke-remote.sh runs the fixture on source; lift just the function.
eval "$(sed -n '/^count0_wire_replies() {/,/^}/p' "$SCRIPT_DIR/smoke-remote.sh")"
declare -F count0_wire_replies >/dev/null || { echo "FAIL: count0_wire_replies not found in smoke-remote.sh" >&2; exit 1; }

fail=0
expect() { # <name> <want: empty|nonempty> <capture-text>
  printf '%s\n' "$3" >"$TMP/cap"
  local got
  got=$(count0_wire_replies "$TMP/cap")
  if { [ "$2" = empty ] && [ -z "$got" ]; } || { [ "$2" = nonempty ] && [ -n "$got" ]; }; then
    echo "PASS: $1"
  else
    echo "FAIL: $1 (want $2, got '$got')" >&2
    fail=1
  fi
}

SYN='    203.0.113.2.35100 > 203.0.113.1.19300: Flags [S], cksum 0x7833, seq 616866696, win 64240, length 0'

expect "router solicitation on interface bring-up is not an answer" empty \
  "06:11:49 IP6 (hlim 255, next-header ICMPv6 (58) payload length: 16) fe80::dc04:eaff:feff:f29 > ff02::2: ICMP6, router solicitation, length 16
${SYN}"

expect "neighbor solicitation, router advertisement and MLD are not answers" empty \
  "IP6 fe80::1 > ff02::1:ff00:2: ICMP6, neighbor solicitation, who has 2001:db8:5::2, length 32
IP6 fe80::1 > ff02::1: ICMP6, router advertisement, length 56
IP6 fe80::1 > ff02::16: HBH ICMP6, multicast listener report v2, 1 group record(s), length 28"

expect "control-port SYN-ACK whose timestamp digits contain 19301 is not a count-0 answer" empty \
  "    203.0.113.1.19304 > 203.0.113.2.48264: Flags [S.], cksum 0x7833, seq 3696135785, ack 611876875, options [TS val 279619301 ecr 1806778904], length 0"

expect "a RST from a count-0 port is an answer" nonempty \
  "    203.0.113.1.19300 > 203.0.113.2.35100: Flags [R.], cksum 0x1, seq 0, ack 616866697, win 0, length 0"

expect "a SYN-ACK from a count-0 port is an answer" nonempty \
  "    2001:db8:5::1.19302 > 2001:db8:5::2.47302: Flags [S.], cksum 0x1, seq 1, ack 176404568, win 65160, length 0"

expect "an ICMP port unreachable is an answer" nonempty \
  "IP 203.0.113.1 > 203.0.113.2: ICMP 203.0.113.1 udp port 19301 unreachable, length 41"

expect "an ICMPv6 unreachable is an answer" nonempty \
  "IP6 2001:db8:5::1 > 2001:db8:5::2: ICMP6, destination unreachable, unreachable port, 2001:db8:5::1 udp port 19303, length 69"

# A failing `ss` (e.g. a missing netns) must abort instead of reading as "port
# free": otherwise a harness error lets a relaunch race a live listener.
eval "$(sed -n '/^wait_for_port_free() {/,/^}/p;/^listener_bound() {/,/^}/p' "$SCRIPT_DIR/smoke-remote.sh")"
mkdir "$TMP/bin"
ss_stub() { printf '#!/bin/sh\n%s\n' "$1" >"$TMP/bin/ss"; chmod +x "$TMP/bin/ss"; }
PATH="$TMP/bin:$PATH"

ss_stub 'exit 1'
if out=$( (wait_for_port_free 18080 1 10.0.0.1) 2>&1 ); then
  echo "FAIL: wait_for_port_free treated an ss failure as 'port free'" >&2
  fail=1
elif [[ "$out" == *"failed -- cannot tell"* ]]; then
  echo "PASS: ss failure aborts wait_for_port_free loudly"
else
  echo "FAIL: ss failure aborted without the ss-failure message: $out" >&2
  fail=1
fi

ss_stub 'exit 0'
if (wait_for_port_free 18080 1 10.0.0.1) >/dev/null 2>&1; then
  echo "PASS: empty ss output means the port is free"
else
  echo "FAIL: empty ss output was not treated as port free" >&2
  fail=1
fi

ss_stub 'echo "tcp LISTEN 0 1 10.0.0.1:18080 0.0.0.0:*"'
if out=$( (wait_for_port_free 18080 1 10.0.0.1) 2>&1 ); then
  echo "FAIL: a live listener was treated as 'port free'" >&2
  fail=1
elif [[ "$out" == *"still bound"* ]]; then
  echo "PASS: a live listener makes wait_for_port_free time out"
else
  echo "FAIL: live listener aborted with the wrong message: $out" >&2
  fail=1
fi

# A killed PORT-REMAP pod socket retransmits its FIN from the pod address for
# minutes; counting it as a leaked pod datagram fails the FRAGREPLY control
# whenever it lands in the capture window (merge-queue ejections).
eval "$(sed -n '/^  cap_from() {/,/^  }/p' "$SCRIPT_DIR/smoke-remote.sh")"
declare -F cap_from >/dev/null || { echo "FAIL: cap_from not found in smoke-remote.sh" >&2; exit 1; }
FRAGREPLY_CAP="$TMP/fragcap"
expect_cap() { # <name> <want> <v4|v6> <addr> <capture-text>
  printf '%s\n' "$5" >"$FRAGREPLY_CAP"
  local got
  got=$(cap_from "$3" "$4")
  if [ "$got" = "$2" ]; then
    echo "PASS: $1"
  else
    echo "FAIL: $1 (want $2, got $got)" >&2
    fail=1
  fi
}
UDP4='IP 198.51.100.53.9 > 203.0.113.2.40000: UDP, length 5'
FRAG4='IP 198.51.100.53 > 203.0.113.2: ip-proto-17 1480'
FIN4='IP 198.51.100.53.18086 > 203.0.113.2.40000: Flags [F.], seq 1, ack 2, win 64, length 0'
expect_cap "a stray pod-side TCP FIN is not counted as a leaked v4 pod datagram" 1 v4 198.51.100.53 "${UDP4}
${FIN4}"
expect_cap "v4 UDP first and non-first fragments are still counted" 3 v4 198.51.100.53 "${UDP4}
${FRAG4}
${FRAG4}
${FIN4}"
expect_cap "a stray pod-side TCP FIN is not counted as a leaked v6 pod datagram" 1 v6 2001:db8:5::a "IP6 2001:db8:5::a.9 > 2001:db8:5::2.40000: UDP, length 5
IP6 2001:db8:5::a.18086 > 2001:db8:5::2.40000: Flags [F.], seq 1, ack 2, win 64, length 0"
expect_cap "v6 fragments (first and non-first) are still counted" 2 v6 2001:db8:5::a "IP6 2001:db8:5::a > 2001:db8:5::2: frag (0|1448) 9 > 9: UDP, length 4000
IP6 2001:db8:5::a > 2001:db8:5::2: frag (1448|1448)"

# The in-cluster fragreply controls rely on a static neighbour entry; anything
# else would stall on ARP/NDP the client never answers and read as a dropped
# fragment burst. The helper is nested (indented) inside smoke-remote.sh.
eval "$(sed -n '/^  assert_static_neigh() {/,/^  }/p' "$SCRIPT_DIR/smoke-remote.sh")"
declare -F assert_static_neigh >/dev/null || { echo "FAIL: assert_static_neigh not found in smoke-remote.sh" >&2; exit 1; }
fragreply_fail() { echo "fragreply_fail: $*"; exit 1; }
ip_stub() { printf '#!/bin/sh\necho "$*" >"%s/ip.args"\n%s\n' "$TMP" "$1" >"$TMP/bin/ip"; chmod +x "$TMP/bin/ip"; }

neigh_case() { # <desc> <expect pass|fail> <v4|v6> <ip output>
  local out rc=0
  ip_stub "echo '$4'"
  out=$( (assert_static_neigh "$3" 10.0.0.9) 2>&1 ) || rc=$?
  if [ "$2" = pass ] && [ "$rc" -eq 0 ]; then
    echo "PASS: $1"
  elif [ "$2" = fail ] && [ "$rc" -ne 0 ] && [[ "$out" == *"not PERMANENT"* ]]; then
    echo "PASS: $1"
  else
    echo "FAIL: $1 (rc=$rc out=$out)" >&2
    fail=1
  fi
}

neigh_case "a PERMANENT neighbour passes so the control can reach the client" pass v4 \
  "10.0.0.9 lladdr 02:00:00:00:00:01 PERMANENT"
neigh_case "a STALE neighbour fails: it can expire into an ARP the client never answers" fail v4 \
  "10.0.0.9 lladdr 02:00:00:00:00:01 STALE"
neigh_case "a REACHABLE neighbour fails: it is dynamic, not the pinned static entry" fail v4 \
  "10.0.0.9 lladdr 02:00:00:00:00:01 REACHABLE"
neigh_case "a missing neighbour fails instead of reading as a dropped fragment burst" fail v4 ""
neigh_case "a PERMANENT entry without lladdr fails: nothing to send to" fail v4 \
  "10.0.0.9 dev smoke-veth0 PERMANENT"

ip_stub "echo '10.0.0.9 lladdr 02:00:00:00:00:01 PERMANENT'"
(assert_static_neigh v4 10.0.0.9) >/dev/null 2>&1
if [ "$(cat "$TMP/ip.args")" = "-4 neigh show 10.0.0.9 dev smoke-veth0" ]; then
  echo "PASS: v4 checks the IPv4 neighbour table"
else
  echo "FAIL: v4 queried the wrong family: $(cat "$TMP/ip.args")" >&2
  fail=1
fi
(assert_static_neigh v6 2001:db8::9) >/dev/null 2>&1
if [ "$(cat "$TMP/ip.args")" = "-6 neigh show 2001:db8::9 dev smoke-veth0" ]; then
  echo "PASS: v6 checks the IPv6 neighbour table, not the v4 one"
else
  echo "FAIL: v6 queried the wrong family: $(cat "$TMP/ip.args")" >&2
  fail=1
fi

# The neigh/link monitor runs for the whole fixture; a monitor left behind on
# exit would outlive the smoke run and hold the VM's netlink socket forever.
eval "$(sed -n '/^stop_neigh_monitor() {/,/^}/p' "$SCRIPT_DIR/smoke-remote.sh")"
declare -F stop_neigh_monitor >/dev/null || { echo "FAIL: stop_neigh_monitor not found in smoke-remote.sh" >&2; exit 1; }
NEIGH_MON_PID_FILE="$TMP/neigh-monitor.pid"
sleep 300 >/dev/null 2>&1 &
NEIGH_MON_PID=$!
echo "$NEIGH_MON_PID" >"$NEIGH_MON_PID_FILE"
until [ "$(ps -o comm= -p "$NEIGH_MON_PID")" = sleep ]; do sleep 0.05; done
stop_neigh_monitor
if [ -e "$NEIGH_MON_PID_FILE" ]; then
  echo "FAIL: stop_neigh_monitor left the PID file; a later cleanup could kill a recycled PID" >&2
  fail=1
else
  echo "PASS: stop_neigh_monitor removes the PID file"
fi
for _ in 1 2 3 4 5 6 7 8 9 10; do
  kill -0 "$NEIGH_MON_PID" 2>/dev/null || break
  sleep 0.1
done
if kill -0 "$NEIGH_MON_PID" 2>/dev/null; then
  echo "FAIL: stop_neigh_monitor left the monitor running" >&2
  kill "$NEIGH_MON_PID" 2>/dev/null || true
  fail=1
else
  echo "PASS: stop_neigh_monitor kills the monitor"
fi
eval "$(sed -n '/^kill_recorded_neigh_monitor() {/,/^}/p' "$SCRIPT_DIR/smoke-remote.sh")"
declare -F kill_recorded_neigh_monitor >/dev/null || { echo "FAIL: kill_recorded_neigh_monitor not found in smoke-remote.sh" >&2; exit 1; }
if [ -d /proc/self ]; then
  # An unrelated process that recycled the recorded PID must survive cleanup.
  sleep 300 >/dev/null 2>&1 &
  decoy=$!
  echo "$decoy" >"$NEIGH_MON_PID_FILE"
  kill_recorded_neigh_monitor
  if kill -0 "$decoy" 2>/dev/null; then
    echo "PASS: cleanup leaves an unrelated process behind a stale PID alone"
  else
    echo "FAIL: cleanup killed an unrelated process that recycled the recorded PID" >&2
    fail=1
  fi
  kill "$decoy" 2>/dev/null || true
  if [ -e "$NEIGH_MON_PID_FILE" ]; then
    echo "FAIL: cleanup left the PID file after skipping a non-monitor" >&2
    fail=1
  fi
  # A real monitor (cmdline has ip, monitor, neigh) is killed.
  (exec -a "ip -ts monitor neigh link" sleep 300) >/dev/null 2>&1 &
  fake=$!
  until tr '\0' ' ' <"/proc/$fake/cmdline" 2>/dev/null | grep -q monitor; do sleep 0.05; done
  echo "$fake" >"$NEIGH_MON_PID_FILE"
  kill_recorded_neigh_monitor
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    kill -0 "$fake" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 "$fake" 2>/dev/null; then
    echo "FAIL: cleanup did not kill an orphaned monitor; it would hold the netlink socket forever" >&2
    kill "$fake" 2>/dev/null || true
    fail=1
  else
    echo "PASS: cleanup kills an orphaned monitor from the PID file"
  fi
  if [ -e "$NEIGH_MON_PID_FILE" ]; then
    echo "FAIL: cleanup left the PID file after killing the monitor" >&2
    fail=1
  fi
else
  echo "SKIP: kill_recorded_neigh_monitor checks need /proc (Linux only)"
fi
if grep -Fq 'pkill -f "nc -l -N ${POD_IP} ${TARGET_PORT}" 2>/dev/null' "$SCRIPT_DIR/smoke-remote.sh"; then
  echo "PASS: cleanup's TARGET_PORT listener kill pattern is intact"
else
  echo "FAIL: cleanup's TARGET_PORT pkill is malformed; the first backend listener would outlive the run" >&2
  fail=1
fi
if grep -Fq 'pkill -f "ip -ts monitor' "$SCRIPT_DIR/smoke-remote.sh"; then
  echo "FAIL: cleanup kills the monitor by unanchored substring; it could hit unrelated processes" >&2
  fail=1
else
  echo "PASS: cleanup kills the monitor by recorded PID, not by pattern"
fi
if grep -Eq "^trap '.*stop_neigh_monitor.*' EXIT" "$SCRIPT_DIR/smoke-remote.sh"; then
  echo "PASS: the EXIT trap stops the monitor on success and failure"
else
  echo "FAIL: smoke-remote.sh's EXIT trap does not call stop_neigh_monitor" >&2
  fail=1
fi
if grep -Fq 'tail -n 60 "$NEIGH_MON_LOG"' "$SCRIPT_DIR/smoke-remote.sh"; then
  echo "PASS: fragreply_fail dumps the monitor log"
else
  echo "FAIL: fragreply_fail does not dump the monitor log" >&2
  fail=1
fi

# nc replies before it writes the request to its output file (seen on Ubuntu
# 24.04's netcat-openbsd 1.226), so the affinity step must wait for the file
# rather than test it once; otherwise a correct pod is reported as "neither".
eval "$(sed -n '/^poll_until() {/,/^}/p;/^aff_request_seen() {/p' "$SCRIPT_DIR/smoke-remote.sh")"
rm -f /tmp/beep-smoke-affinity-a /tmp/beep-smoke-affinity-b
(sleep 0.3; echo req > /tmp/beep-smoke-affinity-b) &
if poll_until 5 aff_request_seen && [ -s /tmp/beep-smoke-affinity-b ]; then
  echo "PASS: affinity waits for a late-written request file"
else
  echo "FAIL: aff_request_seen missed a request written after the reply" >&2
  fail=1
fi
wait
rm -f /tmp/beep-smoke-affinity-a /tmp/beep-smoke-affinity-b
if poll_until 1 aff_request_seen; then
  echo "FAIL: aff_request_seen reported a request when nothing was written; a dead pod would count as a hit" >&2
  fail=1
else
  echo "PASS: polling still misses when no request is ever written"
fi
if grep -Fq 'poll_until 5 aff_request_seen' "$SCRIPT_DIR/smoke-remote.sh"; then
  echo "PASS: affinity loop polls before classifying the hit"
else
  echo "FAIL: affinity loop no longer waits for the request file" >&2
  fail=1
fi

exit "$fail"
