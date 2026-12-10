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
#      74 B are added), the 1280 default and 1500 B; fragment pcaps and
#      FRONT_MISSES/FLOW_TABLE snapshots on both nodes.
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
# Usage: scripts/smoke-tailscale-2node.sh [--vm-a <ingress-vm>] [--vm-b <backend-vm>] [--vm-client <client-vm>] [--keep]
# --keep skips the teardown trap (debugging only).
set -euo pipefail

VM_A="beep-node-a"
VM_B="beep-node-b"
VM_CLIENT="beep-client"
KEEP=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vm-a) VM_A="$2"; shift 2 ;;
    --vm-b) VM_B="$2"; shift 2 ;;
    --vm-client) VM_CLIENT="$2"; shift 2 ;;
    --keep) KEEP=1; shift ;;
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
record() { # record <name> <PASS|FAIL> <detail>
  RESULTS+=("$1: $2 ($3)")
  echo "$1: $2 ($3)"
  [ "$2" = "PASS" ] || FAILED=1
}

eth0_ip() {
  limactl shell "$1" -- bash -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1"
}

curl_client() { # curl_client <url> [timeout-s] -> "<rc> <http_code> <bytes>"
  local out rc
  set +e
  out="$(limactl shell "$VM_CLIENT" -- curl -sS -m "${2:-20}" -o /dev/null -w '%{http_code} %{size_download}' "$1" 2>&1)"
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
( cd "$REPO_ROOT" && "$SCRIPT_DIR/cargo-zigbuild.sh" --release --target aarch64-unknown-linux-gnu )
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
IP_A="$(remote "$VM_A" ts-up --login-server "$LOGIN" --authkey "$AUTHKEY" --hostname ts-a --advertise-routes "${VIP}/32" | tail -1)"
IP_B="$(remote "$VM_B" ts-up --login-server "$LOGIN" --authkey "$AUTHKEY" --hostname ts-b | tail -1)"
IP_C="$(remote "$VM_CLIENT" ts-up --login-server "$LOGIN" --authkey "$AUTHKEY" --hostname ts-client --accept-routes | tail -1)"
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
FIXTURES=(--fixture "${IP_A}:${FRONT_PORT}:tcp:${IP_B}:${POD_IP}:${TARGET_PORT}"
  --fixture "${VIP}:${VIP_PORT}:tcp:${IP_B}:${POD_IP}:${VIP_TARGET_PORT}")
remote "$VM_A" start-loader --uplink-iface eth0 --uplink-iface tailscale0 "${FIXTURES[@]}" --pod-cidr "$POD_CIDR" --node-ip "$IP_A"
remote "$VM_B" start-loader --uplink-iface eth0 --uplink-iface tailscale0 "${FIXTURES[@]}" --pod-cidr "$POD_CIDR" --node-ip "$IP_B"
NODE_A_KEY="$(remote "$VM_A" dump-node-allow-key)"
NODE_B_KEY="$(remote "$VM_B" dump-node-allow-key)"
remote "$VM_B" seed-node-allow --key-hex "$NODE_A_KEY"
remote "$VM_A" seed-node-allow --key-hex "$NODE_B_KEY"
remote "$VM_B" setup-backend --pod-ip "$POD_IP"
start_backends() { # start_backends <body-bytes>
  remote "$VM_B" start-backend-responder --pod-ip "$POD_IP" --port "$TARGET_PORT" --body-bytes "$1"
  remote "$VM_B" start-backend-responder --pod-ip "$POD_IP" --port "$VIP_TARGET_PORT" --body-bytes "$1"
}
start_backends 2

echo "==> [7/9] TEST 4a: round trip with tailscaled's stock netfilter rules"
DROPS0="$(remote "$VM_B" ts-input-drops)"
R="$(curl_client "http://${IP_A}:${FRONT_PORT}/" 8)"
DROPS1="$(remote "$VM_B" ts-input-drops)"
echo "curl: $R; $VM_B ts-input DROP packets $DROPS0 -> $DROPS1"
remote "$VM_B" dump-evidence | sed -n '/== ts-input ==/,/== FRONT_META ==/p'
if [ "$R" = "0 200 2" ]; then
  record "TEST4A-STOCK-TS-INPUT" PASS "round trip completed with stock ts-input rules"
elif [ "$DROPS1" -le "$DROPS0" ]; then
  record "TEST4A-STOCK-TS-INPUT" FAIL "curl='$R' but ts-input dropped nothing: the failure is NOT the netfilter drop under test (inconclusive)"
else
  record "TEST4A-STOCK-TS-INPUT" FAIL "curl='$R'; ts-input's '-s 100.64.0.0/10 ! -i tailscale0 -j DROP' dropped the decapped client packet (iif geneve0) on $VM_B: DROP packets $DROPS0 -> $DROPS1"
fi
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
mtu_variant() { # mtu_variant <label> <backend-route-mtu|-> <client-advmss|->
  local label="$1" bmtu="$2" adv="$3"
  echo "--- variant $label (backend route mtu: $bmtu, client advmss: $adv)"
  if [ "$bmtu" != "-" ]; then remote "$VM_B" route-attrs "${IP_C}/32" mtu "$bmtu"; else remote "$VM_B" route-attrs "${IP_C}/32"; fi
  if [ "$adv" != "-" ]; then remote "$VM_CLIENT" route-attrs "${IP_A}/32" advmss "$adv"; else remote "$VM_CLIENT" route-attrs "${IP_A}/32"; fi
  start_backends "$BIG_BODY_BYTES"
  local s0a s0b s1a s1b
  s0a="$(remote "$VM_A" snap-counters)"; s0b="$(remote "$VM_B" snap-counters)"
  remote "$VM_A" start-tcpdump tailscale0
  remote "$VM_B" start-tcpdump tailscale0
  local r
  r="$(curl_client "http://${IP_A}:${FRONT_PORT}/")"
  sleep 1
  remote "$VM_A" stop-tcpdump tailscale0
  remote "$VM_B" stop-tcpdump tailscale0
  s1a="$(remote "$VM_A" snap-counters)"; s1b="$(remote "$VM_B" snap-counters)"
  echo "curl: $r"
  echo "$VM_A before: $s0a"; echo "$VM_A after:  $s1a"
  echo "$VM_B before: $s0b"; echo "$VM_B after:  $s1b"
  local frag_a frag_b
  frag_a="$(pcap_count "$VM_A" tailscale0 'ip[6:2] & 0x3fff != 0')"
  frag_b="$(pcap_count "$VM_B" tailscale0 'ip[6:2] & 0x3fff != 0')"
  echo "IP fragments on tailscale0: $VM_A=$frag_a $VM_B=$frag_b"
  echo "--- $VM_B tailscale0 outer fragments (first 6):"; remote "$VM_B" read-pcap tailscale0 'ip[6:2] & 0x3fff != 0' | head -7
  MTU_RESULT="$r"
  MTU_FRAGS=$((frag_a + frag_b))
  MTU_MAXLEN="$(remote "$VM_B" pcap-max-ip-len tailscale0 'udp port 6081 or ip[6:2] & 0x3fff != 0')"
  MTU_REASM_OK=$(( $(kv "$s1a" IpReasmOKs) - $(kv "$s0a" IpReasmOKs) ))
  MTU_REASM_FAIL=$(( $(kv "$s1a" IpReasmFails) - $(kv "$s0a" IpReasmFails) ))
  MTU_DROPS=0
  local slot
  for slot in 0 1 3; do
    MTU_DROPS=$(( MTU_DROPS + $(kv "$s1a" "front_misses_slot$slot") - $(kv "$s0a" "front_misses_slot$slot") \
      + $(kv "$s1b" "front_misses_slot$slot") - $(kv "$s0b" "front_misses_slot$slot") ))
  done
}
want="0 200 $BIG_BODY_BYTES"
mtu_record() { # mtu_record <name> <note>
  local detail="$BIG_BODY_BYTES B body: curl='$MTU_RESULT'; largest outer datagram on tailscale0=${MTU_MAXLEN:-none} B; outer fragments=$MTU_FRAGS; $VM_A IpReasmOKs +$MTU_REASM_OK IpReasmFails +$MTU_REASM_FAIL; FRONT_MISSES slots 0/1/3 (miss, table-full, egress-fragment-drop) delta=$MTU_DROPS. $2"
  if [ "$MTU_RESULT" = "$want" ] && [ "$MTU_REASM_FAIL" -eq 0 ] && [ "$MTU_DROPS" -eq 0 ]; then
    record "$1" PASS "$detail"
  else
    record "$1" FAIL "$detail"
  fi
}
mtu_variant "1206 (fits: ${GENEVE_OVERHEAD}+1206=1280)" 1206 1166
mtu_record "TEST2-MTU-1206" "pod MTU at the documented budget stays unfragmented"
mtu_variant "1280 (tailscale0 default, no override)" - -
mtu_record "TEST2-MTU-1280" "outer exceeds tailscale0 by ${GENEVE_OVERHEAD} B and is IP-fragmented"
mtu_variant "1500 (pod MTU on a 1280 mesh)" 1500 1460
mtu_record "TEST2-MTU-1500" "outer exceeds tailscale0 by 294 B and is IP-fragmented"
remote "$VM_B" route-attrs "${IP_C}/32" >/dev/null
remote "$VM_CLIENT" route-attrs "${IP_A}/32" >/dev/null

echo ""
echo "==> SUMMARY"
printf '%s\n' "${RESULTS[@]}"
exit "$FAILED"
