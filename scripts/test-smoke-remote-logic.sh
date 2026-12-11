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

exit "$fail"
