#!/usr/bin/env bash
# Tier-2 cross-node harness: beep over a REAL tailscale0. headscale (a
# self-hosted Tailscale control server, no Tailscale account) runs on
# beep-client; tailscaled joins beep-node-a, beep-node-b and beep-client to
# one tailnet over the Lima network. Unlike scripts/smoke-wg-2node.sh's
# kernel wg0, this exercises Tailscale's policy routing (ip rule pref 5270 ->
# table 52), tailscale0's 1280 MTU, and tailscaled's userspace TUN and
# source filtering.
#
# The client is a tailnet member (not relayed through node-b as in the wg
# rig), so every leg -- client->front, Geneve a<->b, un-DNAT'd reply to the
# client -- crosses a real tailscale0. Each beep node attaches to both its
# NIC and tailscale0 (--uplink-iface eth0 --uplink-iface tailscale0).
#
# Tests:
#   1. `ip route get <peer> mark <REDIRECTED_RETURN_MARK>` and `mark 0` both
#      resolve via tailscale0; a pcap of tailscale0 shows the Geneve outer
#      (udp 6081) of a real round trip.
#   2. MTU: backend packets of 1206 B (fits tailscale0's 1280 once Geneve's
#      74 B are added), the 1280 default and 1500 B, plus a client upload.
#      Each case asserts fragmentation actually happened (or, at 1206, did
#      not): fragment pcaps on both nodes' tailscale0 and eth0, sender
#      IpFragCreates, receiver IpReasmOKs; a pass without fragments fails as
#      vacuous. Also logs the TCP mss/pmtu in effect.
#      Afterwards the ts-input ACCEPT rule's survival across a tailscaled
#      restart is recorded (informational).
#   3. A client-bound packet whose source is a non-tailnet front IP, redirected
#      out tailscale0 by node-a, reaches the client (tcpdump on both ends).
#   4. The full client -> front -> cross-node backend round trip over
#      tailscale0.
#
# Pinned: headscale 0.29.8 (its capability table tops out at Tailscale
# v1.98), tailscaled 1.98.2. Both are SHA256-verified by the remote helper.
#
# Teardown (trap): beep, geneve0, tailscaled (tailscale0, ip rules, table 52,
# ts-* chains), installed binaries and headscale are removed from all three
# VMs, so scripts/smoke-wg-2node.sh runs afterwards unchanged.
#
# Usage: scripts/smoke-tailscale-2node.sh [--vm-a <ingress-vm>] [--vm-b <backend-vm>] [--vm-client <client-vm>] [--keep] [--capture]
# --keep skips the teardown trap (debugging only). --capture arms pcaps and
# firewall counters around the same-node curl (adds ~2 s; off by default so the
# default timing matches the uncaptured flake window).
set -euo pipefail

VM_A="beep-node-a"
VM_B="beep-node-b"
VM_CLIENT="beep-client"
KEEP=0
CAPTURE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vm-a) VM_A="$2"; shift 2 ;;
    --vm-b) VM_B="$2"; shift 2 ;;
    --vm-client) VM_CLIENT="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --capture) CAPTURE=1; shift ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REMOTE_SCRIPT="$SCRIPT_DIR/smoke-tailscale-2node-remote.sh"
BIN_NAME="beep-ts2node"

FRONT_PORT="19100"
VIP="10.96.0.10"
VIP_PORT="19101"
POD_IP="198.51.100.60"
POD_CIDR="198.51.100.0/24"
TARGET_PORT="18090"
VIP_TARGET_PORT="18091"
ETH_FRONT_PORT="19102"
ETH_TARGET_PORT="18092"
LOCAL_FRONT_PORT="19103"
LOCAL_POD_IP="198.51.100.61"
LOCAL_TARGET_PORT="18093"
BIG_BODY_BYTES=20000
GENEVE_OVERHEAD=74

command -v limactl >/dev/null || { echo "FAIL: limactl not found on PATH" >&2; exit 1; }
command -v cargo-zigbuild >/dev/null || { echo "FAIL: cargo-zigbuild not found on PATH" >&2; exit 1; }
"$SCRIPT_DIR/require-toolchain.sh"

MARK="$(grep -E 'pub const REDIRECTED_RETURN_MARK' "$REPO_ROOT/common/src/lib.rs" | grep -oE '0x[0-9a-fA-F_]+' | tr -d _)"
[ -n "$MARK" ] || { echo "FAIL: could not read REDIRECTED_RETURN_MARK from common/src/lib.rs" >&2; exit 1; }

remote() { # remote <vm> <args...>
  local vm="$1"; shift
  limactl shell "$vm" -- sudo bash "/tmp/${BIN_NAME}-remote.sh" "$@"
}

remote_retry() {
  local vm="$1"; shift
  local attempt
  for attempt in 1 2 3 4 5; do
    remote "$vm" "$@" && return 0
    sleep "$attempt"
  done
  echo "WARN: cleanup '$*' did not succeed on $vm after 5 attempts -- VM may need manual teardown" >&2
  return 1
}

cleanup() {
  if [ "$KEEP" = 1 ]; then
    echo "WARN: --keep set, leaving the tailnet and beep up on all three VMs (run any smoke step with a fresh invocation, or this script without --keep, to tear down)" >&2
    return 0
  fi
  local vm
  for vm in "$VM_A" "$VM_B" "$VM_CLIENT"; do
    remote_retry "$vm" cleanup || true
    limactl shell "$vm" -- rm -f "/tmp/${BIN_NAME}" "/tmp/${BIN_NAME}-remote.sh" || true
  done
}
trap cleanup EXIT

FAILED=0
RESULTS=()
record() { # record <name> <PASS|FAIL|XFAIL> <detail>; XFAIL = the expected failure was observed, so it does not fail the run
  RESULTS+=("$1: $2 ($3)")
  echo "$1: $2 ($3)"
  [ "$2" = "PASS" ] || [ "$2" = "XFAIL" ] || FAILED=1
}

eth0_ip() {
  limactl shell "$1" -- bash -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1"
}

curl_client() { # curl_client <url> [timeout-s [curl-args...]] -> "<rc> <http_code> <bytes>"
  local url="$1" t="${2:-20}" out rc
  shift $(( $# > 1 ? 2 : 1 ))
  set +e
  out="$(limactl shell "$VM_CLIENT" -- curl -sS -m "$t" -o /dev/null -w '%{http_code} %{size_download}' "$@" "$url" 2>&1)"
  rc=$?
  set -e
  echo "$rc ${out//$'\n'/ }"
}

pcap_count() { # pcap_count <vm> <iface> <filter...>
  local vm="$1" iface="$2"; shift 2
  remote "$vm" read-pcap "$iface" "$@" 2>/dev/null | grep -cE '^[0-9]{2}:' || true
}

echo "==> [1/9] bringing up $VM_A, $VM_B, $VM_CLIENT"
for vm in "$VM_A" "$VM_B" "$VM_CLIENT"; do
  if ! limactl list --format '{{.Name}}\t{{.Status}}' 2>/dev/null | grep -qE "^${vm}[[:space:]]+Running"; then
    limactl start "$vm"
  fi
  "$SCRIPT_DIR/vm-quiesce-apt.sh" "$vm"
done

echo "==> [2/9] cross-building beep (nightly + bpf-linker + zigbuild -> aarch64-unknown-linux-gnu)"
( cd "$REPO_ROOT" && "$SCRIPT_DIR/cargo-zigbuild.sh" --locked --release --target aarch64-unknown-linux-gnu )
BIN="$REPO_ROOT/target/aarch64-unknown-linux-gnu/release/beep"
[ -x "$BIN" ] || { echo "FAIL: build did not produce $BIN" >&2; exit 1; }
for vm in "$VM_A" "$VM_B" "$VM_CLIENT"; do
  limactl copy "$REMOTE_SCRIPT" "$vm":"/tmp/${BIN_NAME}-remote.sh"
  limactl shell "$vm" -- chmod +x "/tmp/${BIN_NAME}-remote.sh"
  remote "$vm" cleanup >/dev/null 2>&1 || true
done
for vm in "$VM_A" "$VM_B"; do
  limactl copy "$BIN" "$vm":"/tmp/${BIN_NAME}"
  limactl shell "$vm" -- chmod +x "/tmp/${BIN_NAME}"
  echo "RC-DEPLOYED: $(limactl shell "$vm" -- sha256sum "/tmp/${BIN_NAME}" | cut -d' ' -f1)"
done

echo "==> [3/9] headscale on $VM_CLIENT; tailscaled on all three joined with a pre-auth key"
IP_CLIENT_ETH="$(eth0_ip "$VM_CLIENT")"
[ -n "$IP_CLIENT_ETH" ] || { echo "FAIL: no eth0 address on $VM_CLIENT" >&2; exit 1; }
remote "$VM_CLIENT" install-headscale
remote "$VM_CLIENT" headscale-start --server-ip "$IP_CLIENT_ETH"
AUTHKEY="$(remote "$VM_CLIENT" headscale-authkey)"
LOGIN="http://${IP_CLIENT_ETH}:8080"
for vm in "$VM_A" "$VM_B" "$VM_CLIENT"; do remote "$vm" install-tailscale; done
ts_up() { # ts_up <vm> <args...>: the pre-auth key goes over stdin, never argv
  local vm="$1"; shift
  printf '%s' "$AUTHKEY" | remote "$vm" ts-up --login-server "$LOGIN" --authkey-stdin "$@" | tail -1
}
IP_A="$(ts_up "$VM_A" --hostname ts-a --advertise-routes "${VIP}/32")"
IP_B="$(ts_up "$VM_B" --hostname ts-b)"
IP_C="$(ts_up "$VM_CLIENT" --hostname ts-client --accept-routes)"
echo "TAILNET: a=$IP_A b=$IP_B client=$IP_C (headscale v0.29.8, tailscaled 1.98.2)"
remote "$VM_A" ts version | head -2
remote "$VM_CLIENT" headscale-approve-routes ts-a "${VIP}/32"

echo "==> [4/9] direct tailnet paths (embedded DERP must not carry the data path)"
remote "$VM_A" ts-wait-direct "$IP_B"
remote "$VM_A" ts-wait-direct "$IP_C"
remote "$VM_CLIENT" ts-wait-direct "$IP_A"
echo "--- warming the WireGuard data path on every tailnet leg beep uses"
warm() { # warm <from-vm> <to-ip>: tailscaled configures a peer's WireGuard session lazily, on first traffic
  local attempt
  for attempt in $(seq 1 15); do
    limactl shell "$1" -- ping -c 1 -W 2 "$2" >/dev/null 2>&1 && return 0
  done
  echo "FAIL: $1 cannot ping $2 over the tailnet after 15 attempts" >&2
  remote "$1" dump-evidence >&2 || true
  exit 1
}
warm "$VM_A" "$IP_B"
warm "$VM_B" "$IP_A"
warm "$VM_B" "$IP_C"
warm "$VM_CLIENT" "$IP_A"
for _ in $(seq 1 20); do
  limactl shell "$VM_CLIENT" -- sudo ip route get "$VIP" 2>/dev/null | grep -q tailscale0 && break
  sleep 1
done
limactl shell "$VM_CLIENT" -- sudo ip route get "$VIP" | grep -q tailscale0 || {
  echo "FAIL: client has no tailscale0 route to the advertised VIP $VIP (route approval did not propagate)" >&2
  exit 1
}

echo "==> [5/9] TEST 1a: policy routing -- Geneve outer follows rule 5270 -> table 52 -> tailscale0 (mark $MARK and mark 0)"
echo "--- $VM_A: ip rule"
limactl shell "$VM_A" -- ip rule
echo "--- $VM_A: ip route show table 52"
limactl shell "$VM_A" -- ip route show table 52
T1_OK=1
for mark in "$MARK" 0; do
  for pair in "$VM_A $IP_B" "$VM_B $IP_A"; do
    set -- $pair
    cmd="ip route get $2 mark $mark"
    out="$(limactl shell "$1" -- $cmd)"
    echo "--- $1: $cmd"
    echo "$out"
    echo "$out" | head -1 | grep -q "dev tailscale0" || T1_OK=0
  done
done
if [ "$T1_OK" = 1 ]; then
  record "TEST1-ROUTE" PASS "ip route get with mark $MARK and mark 0 resolve via tailscale0 on both nodes, table 52"
else
  record "TEST1-ROUTE" FAIL "a peer route did not resolve via tailscale0 (see output above)"
fi

echo "==> [6/9] starting beep on both nodes (--uplink-iface eth0 + tailscale0)"
for vm in "$VM_A" "$VM_B"; do remote "$vm" setup-geneve; done
ETH_A="$(eth0_ip "$VM_A")"
ETH_CLIENT="$(eth0_ip "$VM_CLIENT")"
FIXTURES=(--fixture "${IP_A}:${FRONT_PORT}:tcp:${IP_B}:${POD_IP}:${TARGET_PORT}"
  --fixture "${VIP}:${VIP_PORT}:tcp:${IP_B}:${POD_IP}:${VIP_TARGET_PORT}"
  --fixture "${ETH_A}:${ETH_FRONT_PORT}:tcp:${IP_B}:${POD_IP}:${ETH_TARGET_PORT}"
  --fixture "${IP_A}:${LOCAL_FRONT_PORT}:tcp:${IP_A}:${LOCAL_POD_IP}:${LOCAL_TARGET_PORT}")
remote "$VM_A" start-loader --uplink-iface eth0 --uplink-iface tailscale0 "${FIXTURES[@]}" --pod-cidr "$POD_CIDR" --node-ip "$IP_A"
remote "$VM_B" start-loader --uplink-iface eth0 --uplink-iface tailscale0 "${FIXTURES[@]}" --pod-cidr "$POD_CIDR" --node-ip "$IP_B"
NODE_A_KEY="$(remote "$VM_A" dump-node-allow-key)"
NODE_B_KEY="$(remote "$VM_B" dump-node-allow-key)"
remote "$VM_B" seed-node-allow --key-hex "$NODE_A_KEY"
remote "$VM_A" seed-node-allow --key-hex "$NODE_B_KEY"
remote "$VM_B" setup-backend --pod-ip "$POD_IP"
remote "$VM_A" setup-local-pod --pod-ip "$LOCAL_POD_IP"
start_backends() { # start_backends <body-bytes>
  remote "$VM_B" start-backend-responder --pod-ip "$POD_IP" --port "$TARGET_PORT" --body-bytes "$1"
  remote "$VM_B" start-backend-responder --pod-ip "$POD_IP" --port "$VIP_TARGET_PORT" --body-bytes "$1"
  remote "$VM_B" start-backend-responder --pod-ip "$POD_IP" --port "$ETH_TARGET_PORT" --body-bytes "$1"
  remote "$VM_A" start-backend-responder --netns --pod-ip "$LOCAL_POD_IP" --port "$LOCAL_TARGET_PORT" --body-bytes "$1"
}
start_backends 2

# extra_cases <stock|accept>: (A) a non-tailnet client reaching a front on
# node-a's eth0 with the backend across Geneve; (B) a tailnet client whose
# backend pod is on the ingress node (no Geneve hop). Chain packet counters
# show which tailscale chain saw the traffic.
extra_cases() {
  local phase="$1" r d0 d1 i0 i1 f0 f1 fw0 fw1
  start_backends 2
  d0="$(remote "$VM_B" ts-input-drops)"
  r="$(curl_client "http://${ETH_A}:${ETH_FRONT_PORT}/" 8 --interface "$ETH_CLIENT")"
  d1="$(remote "$VM_B" ts-input-drops)"
  if [ "$r" = "0 200 2" ]; then
    record "TESTA-NONTAILNET-CLIENT-$phase" PASS "client src $ETH_CLIENT (not 100.64/10) -> front ${ETH_A}:${ETH_FRONT_PORT} on $VM_A eth0 -> Geneve -> $VM_B backend; 200 'OK'; $VM_B ts-input DROP packets $d0 -> $d1"
  else
    record "TESTA-NONTAILNET-CLIENT-$phase" FAIL "curl='$r'; $VM_B ts-input DROP packets $d0 -> $d1"
  fi
  start_backends 2
  i0="$(remote "$VM_A" chain-pkts ts-input)"; f0="$(remote "$VM_A" chain-pkts ts-forward)"; fw0="$(remote "$VM_A" chain-pkts FORWARD)"
  local ifc fwb="" cap_err=""
  if [ "$CAPTURE" = 1 ]; then
    for ifc in tailscale0 vpod0 geneve0; do
      remote "$VM_A" start-tcpdump "$ifc" || cap_err+="start-tcpdump $ifc failed; "
    done
    fwb="$(remote "$VM_A" fw-counters 2>&1)" || cap_err+="fw-counters (before) failed; "
  fi
  r="$(curl_client "http://${IP_A}:${LOCAL_FRONT_PORT}/" 8)"
  if [ "$CAPTURE" = 1 ]; then
    for ifc in tailscale0 vpod0 geneve0; do
      remote "$VM_A" stop-tcpdump "$ifc" || cap_err+="stop-tcpdump $ifc failed; "
    done
  fi
  i1="$(remote "$VM_A" chain-pkts ts-input)"; f1="$(remote "$VM_A" chain-pkts ts-forward)"; fw1="$(remote "$VM_A" chain-pkts FORWARD)"
  local detail="$VM_A per-rule packet counters before -> after: ts-input [$i0] -> [$i1]; ts-forward [$f0] -> [$f1]; FORWARD [$fw0] -> [$fw1]"
  if [ "$r" = "0 200 2" ]; then
    record "TESTB-SAMENODE-TAILNET-CLIENT-$phase" PASS "tailnet client $IP_C -> front ${IP_A}:${LOCAL_FRONT_PORT} -> veth pod on $VM_A (no Geneve); 200 'OK'; $detail"
  else
    record "TESTB-SAMENODE-TAILNET-CLIENT-$phase" FAIL "curl='$r'; $detail"
    if [ "$CAPTURE" = 1 ]; then
      [ -z "$cap_err" ] || echo "capture errors: $cap_err"
      for ifc in tailscale0 vpod0 geneve0; do echo "--- $VM_A $ifc pcap during the failed curl"; remote "$VM_A" read-pcap "$ifc" || true; done
      echo "--- $VM_A iptables-save -c / nft ruleset BEFORE the failed curl"; echo "$fwb"
      echo "--- $VM_A iptables-save -c / nft ruleset AFTER the failed curl"
      remote "$VM_A" fw-counters || true
    else
      echo "rerun with --capture for pcaps and firewall counters"
    fi
    remote "$VM_A" dump-local-pod "$LOCAL_POD_IP"
    remote "$VM_A" dump-evidence | sed -n '/== FRONT_META ==/,$p'
  fi
}

echo "==> [7/9] TEST 4a: round trip with tailscaled's stock netfilter rules"
DROPS0="$(remote "$VM_B" ts-input-drops)"
R="$(curl_client "http://${IP_A}:${FRONT_PORT}/" 8)"
DROPS1="$(remote "$VM_B" ts-input-drops)"
echo "curl: $R; $VM_B ts-input DROP packets $DROPS0 -> $DROPS1"
remote "$VM_B" dump-evidence | sed -n '/== ts-input ==/,/== FRONT_META ==/p'
if [ "$R" = "0 200 2" ]; then
  record "TEST4A-STOCK-TS-INPUT" FAIL "round trip completed with stock ts-input rules: the expected ts-input drop did not happen, so the demonstration no longer holds"
elif [ "$DROPS1" -le "$DROPS0" ]; then
  record "TEST4A-STOCK-TS-INPUT" FAIL "curl='$R' but ts-input dropped nothing: the failure is NOT the netfilter drop under test (inconclusive)"
else
  record "TEST4A-STOCK-TS-INPUT" XFAIL "curl='$R'; ts-input's '-s 100.64.0.0/10 ! -i tailscale0 -j DROP' dropped the decapped client packet (iif geneve0) on $VM_B: DROP packets $DROPS0 -> $DROPS1"
fi
extra_cases stock
remote "$VM_B" ts-input-accept "$POD_CIDR"
start_backends 2

echo "==> [7/9] TEST 4 + TEST 1b (ts-input accept rule in place): client $IP_C -> front ${IP_A}:${FRONT_PORT} -> backend on $VM_B, pcap on tailscale0"
SNAP_A0="$(remote "$VM_A" snap-counters)"
SNAP_B0="$(remote "$VM_B" snap-counters)"
remote "$VM_A" start-tcpdump tailscale0
remote "$VM_B" start-tcpdump tailscale0
R="$(curl_client "http://${IP_A}:${FRONT_PORT}/")"
remote "$VM_A" stop-tcpdump tailscale0
remote "$VM_B" stop-tcpdump tailscale0
SNAP_A1="$(remote "$VM_A" snap-counters)"
SNAP_B1="$(remote "$VM_B" snap-counters)"
echo "curl: $R"
echo "$VM_A before: $SNAP_A0"; echo "$VM_A after:  $SNAP_A1"
echo "$VM_B before: $SNAP_B0"; echo "$VM_B after:  $SNAP_B1"
echo "--- $VM_A tailscale0 Geneve outer (udp 6081):"
remote "$VM_A" read-pcap tailscale0 'udp port 6081' | head -8
echo "--- $VM_B tailscale0 Geneve outer (udp 6081):"
remote "$VM_B" read-pcap tailscale0 'udp port 6081' | head -8
GEN_A="$(pcap_count "$VM_A" tailscale0 'udp port 6081')"
GEN_B="$(pcap_count "$VM_B" tailscale0 'udp port 6081')"
if [ "$GEN_A" -gt 0 ] && [ "$GEN_B" -gt 0 ]; then
  record "TEST1-PCAP" PASS "Geneve outer udp/6081 on tailscale0: $VM_A=$GEN_A pkts, $VM_B=$GEN_B pkts"
else
  record "TEST1-PCAP" FAIL "no Geneve outer on tailscale0 (a=$GEN_A b=$GEN_B)"
fi
FLOW0="${SNAP_A0##*flow_table_entries=}"; FLOW0="${FLOW0%% *}"
FLOW1="${SNAP_A1##*flow_table_entries=}"; FLOW1="${FLOW1%% *}"
if [ "$R" = "0 200 2" ] && [ "$FLOW1" -gt "$FLOW0" ]; then
  record "TEST4-ROUNDTRIP" PASS "client $IP_C -> front ${IP_A}:${FRONT_PORT} -> cross-node backend -> 200 'OK'; FLOW_TABLE($VM_A) $FLOW0 -> $FLOW1"
else
  record "TEST4-ROUNDTRIP" FAIL "curl='$R' FLOW_TABLE($VM_A) $FLOW0 -> $FLOW1"
  for vm in "$VM_A" "$VM_B"; do echo "---- $vm evidence ----"; remote "$vm" dump-evidence; done
fi

extra_cases accept

echo "==> [8/9] TEST 3: client-bound reply with a non-tailnet front-IP source ($VIP) redirected out tailscale0"
remote "$VM_A" start-tcpdump tailscale0 host "$VIP"
remote "$VM_CLIENT" start-tcpdump tailscale0 host "$VIP"
R="$(curl_client "http://${VIP}:${VIP_PORT}/")"
remote "$VM_A" stop-tcpdump tailscale0
remote "$VM_CLIENT" stop-tcpdump tailscale0
echo "curl: $R"
echo "--- $VM_A tailscale0 (src/dst $VIP):"
remote "$VM_A" read-pcap tailscale0 | head -12
echo "--- $VM_CLIENT tailscale0 (src/dst $VIP):"
remote "$VM_CLIENT" read-pcap tailscale0 | head -12
OUT_A="$(pcap_count "$VM_A" tailscale0 "src $VIP")"
IN_C="$(pcap_count "$VM_CLIENT" tailscale0 "src $VIP")"
if [ "$R" = "0 200 2" ] && [ "$OUT_A" -gt 0 ] && [ "$IN_C" -gt 0 ]; then
  record "TEST3-SOURCE-FILTER" PASS "reply src $VIP left $VM_A tailscale0 ($OUT_A pkts) and arrived at $VM_CLIENT ($IN_C pkts); curl 200 'OK'"
else
  record "TEST3-SOURCE-FILTER" FAIL "curl='$R' src $VIP pkts: left $VM_A=$OUT_A, arrived $VM_CLIENT=$IN_C"
  for vm in "$VM_A" "$VM_B"; do echo "---- $vm evidence ----"; remote "$vm" dump-evidence; done
fi

echo "==> [9/9] TEST 2: MTU. backend inner packet size vs tailscale0 (1280) with ${GENEVE_OVERHEAD} B Geneve overhead; ${BIG_BODY_BYTES} B body"
kv() { # kv <snapshot> <key> -> value
  local s="$1"
  s="${s##*"$2"=}"
  echo "${s%% *}"
}
FRAG='ip[6:2] & 0x3fff != 0'
delta() { # delta <key> <before-snapshot> <after-snapshot> -> after-before
  local a b
  b="$(kv "$2" "$1")"; a="$(kv "$3" "$1")"
  case "$a$b" in *[!0-9]*|"") echo NA ;; *) echo $(( a - b )) ;; esac
}
# The data direction decides who fragments: "return" is the 20000 B reply
# (node-b encaps, node-a decaps); "forward" is a 20000 B client upload
# (node-a encaps, node-b decaps). Fragments are captured on both nodes' eth0
# and tailscale0 to show whether they exist inside tailscale's path or on the
# wire.
mtu_case() { # mtu_case <return|forward> <label> <backend-route-mtu|-> <client-advmss|->
  local dir="$1" label="$2" bmtu="$3" adv="$4"
  echo "--- $dir variant $label (backend route mtu: $bmtu, client advmss: $adv)"
  if [ "$bmtu" != "-" ]; then remote "$VM_B" route-attrs "${IP_C}/32" mtu "$bmtu"; else remote "$VM_B" route-attrs "${IP_C}/32"; fi
  if [ "$adv" != "-" ]; then remote "$VM_CLIENT" route-attrs "${IP_A}/32" advmss "$adv"; else remote "$VM_CLIENT" route-attrs "${IP_A}/32"; fi
  local snd rcv ss_vm
  local -a ss_filter curl_args
  if [ "$dir" = return ]; then
    start_backends "$BIG_BODY_BYTES"
    snd="$VM_B"; rcv="$VM_A"; ss_vm="$VM_B"; ss_filter=(src "$POD_IP"); curl_args=(--limit-rate 20k)
    MTU_WANT="0 200 $BIG_BODY_BYTES"
  else
    start_backends 2
    remote "$VM_CLIENT" make-upload "$BIG_BODY_BYTES"
    snd="$VM_A"; rcv="$VM_B"; ss_vm="$VM_CLIENT"; ss_filter=(dst "$IP_A"); curl_args=(--limit-rate 20k -X POST --data-binary @/tmp/ts2node-upload.bin)
    MTU_WANT="0 200 2"
  fi
  local s0a s0b s1a s1b
  s0a="$(remote "$VM_A" snap-counters)"; s0b="$(remote "$VM_B" snap-counters)"
  local vm iface
  for vm in "$VM_A" "$VM_B"; do for iface in tailscale0 eth0; do remote "$vm" start-tcpdump "$iface" "$FRAG"; done; done
  remote "$ss_vm" ss-sample-start "${ss_filter[@]}"
  local r
  r="$(curl_client "http://${IP_A}:${FRONT_PORT}/" 20 "${curl_args[@]}")"
  sleep 1
  MTU_SS="$(remote "$ss_vm" ss-sample-stop | tr '\n' '|')"
  for vm in "$VM_A" "$VM_B"; do for iface in tailscale0 eth0; do remote "$vm" stop-tcpdump "$iface"; done; done
  s1a="$(remote "$VM_A" snap-counters)"; s1b="$(remote "$VM_B" snap-counters)"
  echo "curl: $r"
  [ "$dir" != return ] || limactl shell "$VM_B" -- ls -l "/tmp/ts2node-response-${TARGET_PORT}.http" || true
  echo "$VM_A before: $s0a"; echo "$VM_A after:  $s1a"
  echo "$VM_B before: $s0b"; echo "$VM_B after:  $s1b"
  echo "TCP mss/advmss/pmtu seen by ss on $ss_vm (count, fields): $MTU_SS"
  if [ "$dir" = return ]; then
    echo "--- $VM_B: ip route get $IP_C from $POD_IP"; limactl shell "$VM_B" -- ip route get "$IP_C" from "$POD_IP" 2>&1 || true
  else
    echo "--- $VM_CLIENT: ip route get $IP_A"; limactl shell "$VM_CLIENT" -- ip route get "$IP_A" 2>&1 || true
    MTU_UPLOADED="$(limactl shell "$VM_B" -- stat -c %s "/tmp/ts2node-backend-${TARGET_PORT}.log")"
    echo "backend log on $VM_B holds $MTU_UPLOADED B (request body + nc -v lines)"
  fi
  MTU_FRAG_A_TS="$(pcap_count "$VM_A" tailscale0 "$FRAG")"; MTU_FRAG_A_ETH="$(pcap_count "$VM_A" eth0 "$FRAG")"
  MTU_FRAG_B_TS="$(pcap_count "$VM_B" tailscale0 "$FRAG")"; MTU_FRAG_B_ETH="$(pcap_count "$VM_B" eth0 "$FRAG")"
  echo "IP fragments: $VM_A tailscale0=$MTU_FRAG_A_TS eth0=$MTU_FRAG_A_ETH; $VM_B tailscale0=$MTU_FRAG_B_TS eth0=$MTU_FRAG_B_ETH"
  local f
  for vm in "$VM_A" "$VM_B"; do for f in tailscale0 eth0; do
    echo "--- $vm $f fragments (first 4):"; { remote "$vm" read-pcap "$f" "$FRAG" || true; } | head -4 || true
  done; done
  MTU_FRAGS=$((MTU_FRAG_A_TS + MTU_FRAG_A_ETH + MTU_FRAG_B_TS + MTU_FRAG_B_ETH))
  MTU_RESULT="$r"
  MTU_MAXLEN="$(remote "$snd" pcap-max-ip-len tailscale0 "$FRAG")"
  if [ "$snd" = "$VM_A" ]; then
    MTU_FRAG_CREATES="$(delta IpFragCreates "$s0a" "$s1a")"; MTU_REASM_OK="$(delta IpReasmOKs "$s0b" "$s1b")"
    MTU_REASM_FAIL="$(delta IpReasmFails "$s0b" "$s1b")"
  else
    MTU_FRAG_CREATES="$(delta IpFragCreates "$s0b" "$s1b")"; MTU_REASM_OK="$(delta IpReasmOKs "$s0a" "$s1a")"
    MTU_REASM_FAIL="$(delta IpReasmFails "$s0a" "$s1a")"
  fi
  MTU_SND="$snd"; MTU_RCV="$rcv"
  MTU_DROPS=0
  local slot
  for slot in 0 1 3; do
    MTU_DROPS=$(( MTU_DROPS + $(kv "$s1a" "front_misses_slot$slot") - $(kv "$s0a" "front_misses_slot$slot") \
      + $(kv "$s1b" "front_misses_slot$slot") - $(kv "$s0b" "front_misses_slot$slot") ))
  done
}
# mtu_record <name> <expect-fragments yes|no> <note>
mtu_record() {
  local name="$1" expect="$2"
  local detail="$BIG_BODY_BYTES B ${MTU_DIR}: curl='$MTU_RESULT' (want '$MTU_WANT'); sender $MTU_SND IpFragCreates +$MTU_FRAG_CREATES, receiver $MTU_RCV IpReasmOKs +$MTU_REASM_OK IpReasmFails +$MTU_REASM_FAIL; fragment pcaps a:ts0=$MTU_FRAG_A_TS a:eth0=$MTU_FRAG_A_ETH b:ts0=$MTU_FRAG_B_TS b:eth0=$MTU_FRAG_B_ETH (largest sender-tailscale0 fragment ${MTU_MAXLEN:-none} B); FRONT_MISSES slots 0/1/3 delta=$MTU_DROPS; ss mss/advmss/pmtu [$MTU_SS]. $3"
  local why=""
  [ "$MTU_RESULT" = "$MTU_WANT" ] || why="transfer failed or stalled; "
  if [ "$MTU_DIR" = forward ] && [ "${MTU_UPLOADED:-0}" -lt "$BIG_BODY_BYTES" ]; then why+="backend received only ${MTU_UPLOADED:-0} B; "; fi
  [ "$MTU_REASM_FAIL" -eq 0 ] || why+="reassembly failures; "
  [ "$MTU_DROPS" -eq 0 ] || why+="FRONT_MISSES moved; "
  # eth0 carries tailscaled's own WireGuard UDP/41641 transport, which the
  # kernel also fragments (UDP GSO fallback) and which moves IpFragCreates, so
  # only fragments on tailscale0 (where the Geneve outer lives) are evidence.
  local ts_frags=$((MTU_FRAG_A_TS + MTU_FRAG_B_TS))
  if [ "$expect" = yes ]; then
    { [ "$ts_frags" -gt 0 ] && [ "$MTU_FRAG_CREATES" -gt 0 ] && [ "$MTU_REASM_OK" -gt 0 ]; } ||
      why+="no fragmentation observed on tailscale0; test vacuous; "
  else
    [ "$ts_frags" -eq 0 ] || why+="Geneve outer fragments on tailscale0 where none are expected at this MTU; "
  fi
  if [ -z "$why" ]; then
    record "$name" PASS "$detail"
  else
    record "$name" FAIL "${why}${detail}"
  fi
}
run_mtu() { # run_mtu <name> <expect> <dir> <label> <bmtu> <adv> <note>
  MTU_DIR="$3"
  mtu_case "$3" "$4" "$5" "$6"
  mtu_record "$1" "$2" "$7"
}
run_mtu "TEST2-MTU-1206-RETURN" no return "1206 (fits: ${GENEVE_OVERHEAD}+1206=1280)" 1206 1166 "pod MTU at the documented budget stays unfragmented"
run_mtu "TEST2-MTU-1280-RETURN" yes return "1280 (tailscale0 default, no override)" - - "outer exceeds tailscale0 by ${GENEVE_OVERHEAD} B and must be IP-fragmented"
run_mtu "TEST2-MTU-1500-RETURN" yes return "1500 (pod MTU on a 1280 mesh)" 1500 1460 "outer exceeds tailscale0 by 294 B and must be IP-fragmented"
run_mtu "TEST2-MTU-1280-FORWARD" yes forward "1280 (tailscale0 default, no override)" - - "client upload; outer exceeds tailscale0 by ${GENEVE_OVERHEAD} B and must be IP-fragmented"
remote "$VM_B" route-attrs "${IP_C}/32" >/dev/null
remote "$VM_CLIENT" route-attrs "${IP_A}/32" >/dev/null

reattach_b() { # tailscaled restart recreates tailscale0 and drops beep's tc filters and pins on it
  warm "$VM_B" "$IP_A"; warm "$VM_B" "$IP_C"; warm "$VM_A" "$IP_B"; warm "$VM_CLIENT" "$IP_A"
  remote "$VM_B" start-loader --uplink-iface eth0 --uplink-iface tailscale0 "${FIXTURES[@]}" --pod-cidr "$POD_CIDR" --node-ip "$IP_B"
  remote "$VM_B" seed-node-allow --key-hex "$NODE_A_KEY"
  remote "$VM_B" setup-backend --pod-ip "$POD_IP"
}
t4_check() { # t4_check <name> <note> [xfail]: the cross-node tailnet-client round trip; xfail expects the ts-input drop
  start_backends 2
  local d0 d1 r
  d0="$(remote "$VM_B" ts-input-drops || true)"
  r="$(curl_client "http://${IP_A}:${FRONT_PORT}/" 8)"
  d1="$(remote "$VM_B" ts-input-drops || true)"
  if [ "${3:-}" = "xfail" ]; then
    if [ "$r" = "0 200 2" ]; then
      record "$1" FAIL "unexpected pass, the expected ts-input drop did not happen; $VM_B ts-input DROP packets $d0 -> $d1. $2"
    elif [ "${d1:-0}" -gt "${d0:-0}" ]; then
      record "$1" XFAIL "curl='$r'; $VM_B ts-input DROP packets $d0 -> $d1. $2"
    else
      record "$1" FAIL "curl='$r' but ts-input dropped nothing: the failure is NOT the netfilter drop under test (inconclusive); $VM_B ts-input DROP packets $d0 -> $d1. $2"
    fi
  elif [ "$r" = "0 200 2" ]; then
    record "$1" PASS "curl 200 'OK'; $VM_B ts-input DROP packets $d0 -> $d1. $2"
  else
    record "$1" FAIL "curl='$r'; $VM_B ts-input DROP packets $d0 -> $d1. $2"
  fi
}

echo "==> TEST 4 follow-up: does the ts-input ACCEPT rule on $VM_B survive tailscaled reconfiguration? (destroys tailscale0, so last)"
PERSIST="$(remote "$VM_B" ts-input-persist-check)"
echo "$PERSIST"
RESULTS+=("TS-INPUT-PERSIST: INFO ($(echo "$PERSIST" | grep TS-INPUT-PERSIST))")
reattach_b
remote "$VM_B" ts-input-unaccept
t4_check "T4-AFTER-RESTART-STOCK" "tailscaled restarted, ts-input workaround removed: expected to fail again if tailscaled rebuilt its chains" xfail

echo "==> N0: netfilter flags of this tailscaled"
remote "$VM_B" ts-flag-help

echo "==> N1: --netfilter-mode=nodivert on $VM_B plus operator rules"
NF_ON="$(remote "$VM_B" fw-snapshot)"
echo "default-mode chains: $(remote "$VM_B" ts-chain-state)"
if remote "$VM_B" ts-netfilter-mode nodivert; then
  ST="$(remote "$VM_B" ts-chain-state)"
  echo "nodivert chains: $ST"
  case "$ST" in
    *"ts-input=exists ts-forward=exists INPUT_jumps_to_ts=0 FORWARD_jumps_to_ts=0"*)
      record "N1-NODIVERT-MODE" PASS "ts-* chains exist, not jumped from INPUT/FORWARD: $ST" ;;
    *) record "N1-NODIVERT-MODE" FAIL "unexpected chain state after set nodivert: $ST" ;;
  esac
  t4_check "N1A-NODIVERT-NO-OPERATOR-RULES" "no ts-* chain is jumped to, so nothing drops"
  remote "$VM_B" operator-rules "$POD_CIDR"
  t4_check "N1B-NODIVERT-OPERATOR-RULES" "INPUT: geneve0 ACCEPT first, then -j ts-input; FORWARD: -j ts-forward"
  remote "$VM_B" restart-tailscaled
  sleep 3
  echo "after tailscaled restart: operator rules=$(remote "$VM_B" operator-rules-count) chains: $(remote "$VM_B" ts-chain-state)"
  reattach_b
  OPN="$(remote "$VM_B" operator-rules-count)"
  if [ "$OPN" -ge 3 ]; then
    t4_check "N1C-NODIVERT-SURVIVES-RESTART" "operator rules present after tailscaled restart ($OPN of 3); mode: $(remote "$VM_B" ts-chain-state)"
  else
    record "N1C-NODIVERT-SURVIVES-RESTART" FAIL "operator rules after tailscaled restart: $OPN of 3; $(remote "$VM_B" ts-chain-state)"
  fi
else
  record "N1-NODIVERT-MODE" FAIL "tailscale set --netfilter-mode=nodivert not accepted by this tailscaled"
fi

echo "==> N2: --netfilter-mode=off on $VM_B"
remote "$VM_B" operator-rules-remove
if remote "$VM_B" ts-netfilter-mode off; then
  ST="$(remote "$VM_B" ts-chain-state)"
  NF_OFF="$(remote "$VM_B" fw-snapshot)"
  echo "off chains: $ST"
  echo "--- firewall ruleset diff, default mode (<) vs off (>):"
  diff <(echo "$NF_ON") <(echo "$NF_OFF") || true
  t4_check "N2-NETFILTER-OFF" "ts-* chains: $ST"
else
  record "N2-NETFILTER-OFF" FAIL "tailscale set --netfilter-mode=off not accepted by this tailscaled"
fi
remote "$VM_B" ts-netfilter-mode on || true
ST="$(remote "$VM_B" ts-chain-state)"
echo "restored chains: $ST"
case "$ST" in
  *"ts-input=exists"*"INPUT_jumps_to_ts=1"*) record "NETFILTER-RESTORE" PASS "default mode restored: $ST" ;;
  *) record "NETFILTER-RESTORE" FAIL "default mode not restored: $ST" ;;
esac

echo ""
echo "==> SUMMARY"
printf '%s\n' "${RESULTS[@]}"
exit "$FAILED"
