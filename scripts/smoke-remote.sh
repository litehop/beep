#!/usr/bin/env bash
# VM-side half of scripts/smoke.sh. Copied into the Lima VM and
# run there as root by smoke.sh -- not meant to be invoked directly by a
# human. Builds a self-contained veth-pair + netns fixture so the whole
# client->front->backend round trip happens on ONE VM (the original
# hand-verification used a second physical Lima VM as the client; a
# reproducible harness can't depend on a peer machine being available).
# Owns geneve0 and the smoke-veth0/smoke-client fixture
# exclusively for its duration -- do not run this alongside a real
# beep deployment on the same VM.
#
# tcpdump is required: the full-size wire assertions (forward Geneve option
# bytes, 1588-byte frames) and the count-0 silence capture are only checkable on
# the wire, and a silently skipped assertion is not a pass. Without tcpdump the
# run FAILS. Set BEEP_SMOKE_ALLOW_NO_TCPDUMP=1 on a local dev host to skip
# those assertions (loudly) and check only payload integrity / client behaviour.
set -euo pipefail

# Succeeds when tcpdump is usable; with the opt-out set, returns 1 after a
# WARN so the caller skips its wire assertion. Otherwise exits non-zero.
have_tcpdump() { # <what is skipped>
  command -v tcpdump >/dev/null && return 0
  if [ "${BEEP_SMOKE_ALLOW_NO_TCPDUMP:-0}" = "1" ]; then
    echo "WARN: tcpdump not installed and BEEP_SMOKE_ALLOW_NO_TCPDUMP=1 -- $1 SKIPPED" >&2
    return 1
  fi
  echo "FAIL: tcpdump not installed -- $1 cannot run; install tcpdump (or set BEEP_SMOKE_ALLOW_NO_TCPDUMP=1 on a dev host to skip)" >&2
  exit 1
}

# tcpdump only captures from the moment it prints "listening on" (its socket
# is open and the filter attached) to stderr; a fixed sleep after launching it
# loses the race on a slow guest and yields an empty capture. Blocks until
# every named stderr log has that line.
wait_tcpdump_listening() { # <stderr-log>...
  local log i
  for log in "$@"; do
    for ((i = 0; i < 100; i++)); do
      grep -q "listening on" "$log" 2>/dev/null && continue 2
      sleep 0.1
    done
    echo "FAIL: tcpdump never reported 'listening on' within 10s (log ${log}) -- the wire capture cannot be trusted" >&2
    cat "$log" >&2 || true
    exit 1
  done
}

# RFC 5737 documentation ranges: deliberately disjoint from any real subnet
# a given VM's CNI/pod network happens to be using.
FRONT_IP="203.0.113.1"
CLIENT_IP="203.0.113.2"
FRONT_PORT="19100"
POD_IP="198.51.100.53"
# Covers POD_IP (TEST-NET-2) while staying disjoint from FRONT_IP/CLIENT_IP
# (TEST-NET-3) -- exercises the front-outside-pod-cidr startup check against a
# legitimate config, which must load, not reject.
POD_CIDR="198.51.100.0/24"
TARGET_PORT="18080"
# A second Service port on the SAME Pod (multi-port Service, e.g. 80->8080
# alongside 443->8443) -- proves the backend's FRONT_ENDPOINTS lookup resolves
# each front independently instead of collapsing both onto whichever
# target port was written last (the bug this fixture guards against: a
# pod-IP-only key can't tell these two fronts apart at all).
FRONT_PORT2="19101"
TARGET_PORT2="18081"
# Same-node hostNetwork shape: the backend pod IS the front address and the
# target port equals the front port, so a redirected return's second hook-3
# pass builds exactly the Reverse key of the live flow.
SELF_PORT="19140"
SELF_RESPONSE_FILE="/tmp/beep-smoke-response-self.http"
# A third front for the anti-flush (FWD_PENDING-churn-vs-FLOW_TABLE-survival)
# demonstration below: UDP, so a burst never needs a real handshake, and
# `FLOOD_BACKEND_NODE_IP` is deliberately an address nothing on this VM
# answers to -- the encap'd packet has nowhere to complete a round trip, so
# every flood packet MUST mint into FWD_PENDING and can never be promoted
# into FLOW_TABLE (admission control's only mint site is the forward path;
# promotion requires an observed return leg, which this front can never
# produce).
FRONT_PORT3="19102"
TARGET_PORT3="18082"
FLOOD_BACKEND_NODE_IP="203.0.113.250"
# A SECOND configured uplink -- proves the multi-symmetric-uplink design
# (docs/decisions/servicelb-multi-symmetric-uplink.md): a node admitting
# client traffic on N uplinks must return each flow via the SAME uplink it
# arrived on. TEST-NET-1, deliberately disjoint from the first uplink's
# TEST-NET-3 subnet above and from POD_CIDR's TEST-NET-2 -- a genuinely
# separate physical path, not just a second cable on the same wire.
# `backend_node_ip` for this uplink's fixture is still FRONT_IP (this node's
# own self-loop identity, unaffected by which uplink admitted the packet).
UPLINK2_IFACE="smoke-veth2"
UPLINK2_PEER_IFACE="smoke-veth3"
UPLINK2_NETNS="smoke-client2"
UPLINK2_FRONT_IP="192.0.2.1"
UPLINK2_CLIENT_IP="192.0.2.2"
UPLINK2_FRONT_PORT="19103"
UPLINK2_TARGET_PORT="18083"
UPLINK2_BACKEND_LOG="/tmp/beep-smoke-backend-uplink2.log"
UPLINK2_RESPONSE_FILE="/tmp/beep-smoke-response-uplink2.http"
PIN_DIR="/sys/fs/bpf/beep-smoke"
BIN="/tmp/beep-smoke"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=verifier-accept-check.sh
. "$SCRIPT_DIR/verifier-accept-check.sh"
MEMORY_SCRIPT="$SCRIPT_DIR/sample-ebpf-memory.sh"
MEMORY_OUT_DIR="/tmp/beep-ebpf-memory"
LOADER_LOG="/tmp/beep-smoke-loader.log"
BACKEND_LOG="/tmp/beep-smoke-backend.log"
BACKEND_LOG2="/tmp/beep-smoke-backend2.log"
RESPONSE_FILE="/tmp/beep-smoke-response.http"
RESPONSE_FILE2="/tmp/beep-smoke-response2.http"
RPFILTER_SAVE_FILE="/tmp/beep-smoke-rpfilter-all.saved"
# Restart-preservation fixture: reuses the first FRONT_IP:PORT ->
# backend pair above, held open across a loader restart instead of a plain
# request/response, so the SECOND chunk's return leg depends on the
# FLOW_TABLE conntrack entries (both forward- and reverse-tagged) the FIRST
# chunk's forward leg (and its own return leg's promotion) wrote BEFORE the
# restart -- exactly the state a DaemonSet rollout/eviction/OOM kill must
# not silently drop.
RESTART_CHUNK1="restart-preservation-chunk-1"
RESTART_CHUNK2="restart-preservation-chunk-2"
RESTART_FIFO="/tmp/beep-smoke-restart-fifo"
RESTART_SIGNAL_FIFO="/tmp/beep-smoke-restart-signal"
RESTART_BACKEND_LOG="/tmp/beep-smoke-restart-backend.log"
RESTART_CLIENT_OUT="/tmp/beep-smoke-restart-client.out"
RESTART_LOADER_LOG="/tmp/beep-smoke-loader-restart.log"

# Selective conntrack eviction fixture: a front OF ITS OWN,
# not reused from the round trips above, so the eviction assertions below
# aren't confounded by conntrack rows those other flows already wrote for
# POD_IP. `EVICT_FRONT_POD_IP` is mutated across this section's own loader
# restarts (evicted-pod -> replacement pod -> the same pod IP reused) --
# `start_loader` below reads it at call time, not at definition time.
EVICT_FRONT_PORT="19104"
EVICT_TARGET_PORT="18084"
EVICT_FRONT_POD_IP="$POD_IP"
# Cold-neighbor-cache fixture: its own front so the control's half-open flow
# can't pollute any other section's listener.
COLD_FRONT_PORT="19105"
COLD_TARGET_PORT="18085"
# Two fronts onto ONE pod:targetPort, driven from one fixed client source
# port: the second flow collides on the backend's reverse key, so the ingress
# remaps its source port and persists the decision as a port_memo entry.
REMAP_FRONT_PORT_A="19106"
REMAP_FRONT_PORT_B="19107"
REMAP_TARGET_PORT="18086"
REMAP_CLIENT_PORT="40000"
# Pin-steering legs beyond the v4 established flow: a v6 front (v4 outer
# tunnel, as the dual-stack rigs run) re-pointed from POD6_A to POD6_B, and a
# UDP front whose only flow stays FWD_PENDING (its original backend node
# answers to nothing) when the front is re-pointed at this node. Both
# variables are read by `start_loader` at call time.
FRONT_IP6="2001:db8:5::1"
CLIENT_IP6="2001:db8:5::2"
POD6_A="2001:db8:6::53"
POD6_B="2001:db8:6::60"
PIN6_FRONT_PORT="19108"
PIN6_TARGET_PORT="18087"
# A second front on POD6_A keeps it in POD_TARGETS across the re-point (the
# v4 pod is kept by other fronts), so only the pin decides where a packet lands.
PIN6_KEEP_FRONT_PORT="19110"
PIN6_FRONT_POD_IP="$POD6_A"
# v6 pod CIDR (covers POD6_A/POD6_B) so the loader runs dual-stack, plus one
# in-cluster destination per family reachable over smoke-veth0: where a pod's
# fragments must still be delivered.
POD6_CIDR="2001:db8:6::/64"
INCLUSTER_IP="198.51.100.77"
INCLUSTER_IP6="2001:db8:6::77"
# UDP front whose pod answers with a datagram larger than the path MTU.
FRAGREPLY_FRONT_PORT="19130"
FRAGREPLY_TARGET_PORT="18130"
FRAGREPLY_BIN="/tmp/beep-smoke-fragreply-4000.bin"
PEND_FRONT_PORT="19109"
PEND_TARGET_PORT="18088"
PEND_CLIENT_PORT="41000"
PEND_BACKEND_NODE_IP="$FLOOD_BACKEND_NODE_IP"
EVICT_RESPONSE_FILE="/tmp/beep-smoke-response-evict.http"
EVICT_BACKEND_LOG="/tmp/beep-smoke-backend-evict.log"
REPLACEMENT_POD_IP="198.51.100.60"
REPLACEMENT_RESPONSE_FILE="/tmp/beep-smoke-response-replacement.http"
REPLACEMENT_BACKEND_LOG="/tmp/beep-smoke-backend-replacement.log"
REUSE_RESPONSE_FILE="/tmp/beep-smoke-response-reuse.http"
REUSE_BACKEND_LOG="/tmp/beep-smoke-backend-reuse.log"
EVICT_LOADER_LOG_REPLACEMENT="/tmp/beep-smoke-loader-evict-replacement.log"
EVICT_LOADER_LOG_REUSE="/tmp/beep-smoke-loader-evict-reuse.log"

# ClientIP session-affinity fixture: one front over two pods, flagged
# `affinity`. Many new connections from one client IP (distinct ephemeral
# source ports) must all reach the same pod.
AFF_FRONT_PORT="19111"
AFF_TARGET_PORT="18089"
AFF_POD_A="198.51.100.70"
AFF_POD_B="198.51.100.71"
AFF_CONNECTIONS=24

# Table-capacity fixture: unconfirmed flows must never push established ones
# out of a full FLOW_TABLE. A listening pod behind CAP_FRONT_PORT answers
# every SYN with a SYN-ACK the client never completes; CAP_UDP_FRONT_PORT is a
# UDP front onto an unbound pod port, decapped on this node, so its datagrams
# write backend rows but never get a reply. `LOADER_EXTRA_ARGS` is read by
# `start_loader` at call time.
CAP_FRONT_PORT="19120"
CAP_TARGET_PORT="18100"
CAP_UDP_FRONT_PORT="19121"
CAP_UDP_TARGET_PORT="18101"
# One established UDP flow held through the same flood: a replying pod behind
# CAP_UDP_HELD_FRONT_PORT, from a fixed client port.
CAP_UDP_HELD_FRONT_PORT="19122"
CAP_UDP_HELD_TARGET_PORT="18102"
CAP_UDP_HELD_CLIENT_PORT="41122"
CAP_TABLE_ENTRIES=64
CAP_TCP_CONNECTIONS=100
CAP_UDP_DATAGRAMS=100
LOADER_EXTRA_ARGS=()

# loadBalancerSourceRanges fixtures: two fronts onto one pod. The allowed
# front's range covers the smoke client (CLIENT_IP is in 203.0.113.0/24); the
# denied front's range (RFC 2544 benchmarking space) does not.
SRC_ALLOW_FRONT_PORT="19112"
SRC_ALLOW_TARGET_PORT="18090"
SRC_ALLOW_RANGE="203.0.113.0/24"
SRC_DENY_FRONT_PORT="19113"
SRC_DENY_TARGET_PORT="18091"
SRC_DENY_RANGE="198.18.0.0/15"
SRC_DENY_BACKEND_LOG="/tmp/beep-smoke-srcrange-deny-backend.log"

cmd="${1:-}"

# Releases the backend's blocking read on the signal fifo (the
# restart-preservation fixture's writer subshell parks there). Opened `<>`
# (read-write), not `>` (write-only): a write-only open blocks until a
# reader is present, which on the success path is already gone by the time
# this runs again -- read-write mode never needs a peer to proceed.
#
# Registered as this script's OWN exit trap (below), not just called from
# cleanup(): `exit` in bash -- even with no trap at all -- blocks waiting
# for every background job this shell started, DISOWNED OR NOT, before the
# process actually terminates (confirmed live: a disowned reader still
# blocked on this exact fifo wedged a bare `exit 1` indefinitely, no trap
# involved). The reader must already be unblocked by the time `exit` runs,
# not just by the time cleanup() gets around to it.
release_restart_signal() {
  { exec {sigfd}<>"$RESTART_SIGNAL_FIFO"; } 2>/dev/null && printf '\n' >&"$sigfd" 2>/dev/null || true
}

NEIGH_MON_LOG=/tmp/beep-smoke-neigh-monitor.log
NEIGH_MON_PID_FILE=/tmp/beep-smoke-neigh-monitor.pid
NEIGH_MON_PID=""
stop_neigh_monitor() {
  [ -n "$NEIGH_MON_PID" ] && kill "$NEIGH_MON_PID" 2>/dev/null || true
  rm -f "$NEIGH_MON_PID_FILE"
}

# A recorded PID may have been recycled by an unrelated process: only kill it
# if it is really an `ip ... monitor neigh` process.
kill_recorded_neigh_monitor() {
  local pid cmd
  [ -r "$NEIGH_MON_PID_FILE" ] || return 0
  pid=$(cat "$NEIGH_MON_PID_FILE")
  cmd=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null) || cmd=""
  case "$cmd" in
    *ip*monitor*neigh*) kill "$pid" 2>/dev/null || true ;;
  esac
  rm -f "$NEIGH_MON_PID_FILE"
}

cleanup() {
  # Backstop for a `run` invocation that got SIGKILLed rather than exiting
  # normally (its own EXIT trap below never fires for that): without this,
  # a `-9`'d run leaves its reader subshell orphaned and permanently
  # blocked, since nothing else will ever write to this fifo.
  release_restart_signal
  pkill -f "$BIN" 2>/dev/null || true
  kill_recorded_neigh_monitor
  rm -f "$NEIGH_MON_LOG"
  pkill -f "nc -l -N ${POD_IP} ${TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -l -N ${POD_IP} ${TARGET_PORT2}" 2>/dev/null || true
  pkill -f "nc -l -N ${POD_IP} ${UPLINK2_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -l -N ${POD_IP} ${EVICT_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -l -N ${REPLACEMENT_POD_IP} ${EVICT_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -l -N ${POD_IP} ${COLD_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -l ${POD_IP} ${CAP_TARGET_PORT}" 2>/dev/null || true
pkill -f "nc -u -p ${CAP_UDP_HELD_CLIENT_PORT} " 2>/dev/null || true
pkill -f "nc -u -l ${POD_IP} ${CAP_UDP_HELD_TARGET_PORT}" 2>/dev/null || true
  pkill -f "FULLLEG" 2>/dev/null || true
  pkill -f "sleep 101" 2>/dev/null || true
  rm -f /tmp/beep-smoke-cap-* /tmp/beep-smoke-full-*
  pkill -f "nc -l -N ${AFF_POD_A} ${AFF_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -l -N ${AFF_POD_B} ${AFF_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -l -N ${POD_IP} ${SRC_ALLOW_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -l -N ${POD_IP} ${SRC_DENY_TARGET_PORT}" 2>/dev/null || true
  rm -f /tmp/beep-smoke-affinity-a /tmp/beep-smoke-affinity-b "$SRC_DENY_BACKEND_LOG"
  ip addr del "${AFF_POD_A}/32" dev lo 2>/dev/null || true
  ip addr del "${AFF_POD_B}/32" dev lo 2>/dev/null || true
  pkill -9 -f "nc -l .*${REMAP_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -6 -l -N ${POD6_A} ${PIN6_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -6 -l -N ${POD6_B} ${PIN6_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -u -l ${POD_IP} ${PEND_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc ${FRONT_IP} ${FRONT_PORT}" 2>/dev/null || true
  pkill -f "tcpdump -nn -l -vv -i smoke-veth1" 2>/dev/null || true
  pkill -f "tcpdump -nn -l -U -i smoke-veth1" 2>/dev/null || true
  pkill -f "nc -u -l ${POD_IP} ${FRAGREPLY_TARGET_PORT}" 2>/dev/null || true
  rm -f "$FRAGREPLY_BIN" /tmp/beep-smoke-fragreply-*.txt*
  rm -rf "$PIN_DIR"
  rm -f /tmp/beep-smoke-remap-* /tmp/beep-smoke-response-pin6.http
  pkill -f "nc -l -N ${FRONT_IP} ${SELF_PORT}" 2>/dev/null || true
  rm -f "$SELF_RESPONSE_FILE"
  # Delete the veth (destroys both ends, wherever each lives) BEFORE the
  # netns: deleting the netns first can orphan smoke-veth1's namespace --
  # the veth peer keeps it alive with its bind-mount name already gone,
  # leaving an unreachable, unnamed namespace behind (seen empirically).
  ip link del smoke-veth0 2>/dev/null || true
  ip netns del smoke-client 2>/dev/null || true
  ip link del "$UPLINK2_IFACE" 2>/dev/null || true
  ip netns del "$UPLINK2_NETNS" 2>/dev/null || true
  ip link del geneve0 2>/dev/null || true
  ip addr del "${POD_IP}/32" dev lo 2>/dev/null || true
  ip addr del "${REPLACEMENT_POD_IP}/32" dev lo 2>/dev/null || true
  ip -6 addr del "${POD6_A}/128" dev lo 2>/dev/null || true
  ip -6 addr del "${POD6_B}/128" dev lo 2>/dev/null || true
  if [ -f "$RPFILTER_SAVE_FILE" ]; then
    sysctl -w net.ipv4.conf.all.rp_filter="$(cat "$RPFILTER_SAVE_FILE")" >/dev/null 2>&1 || true
    rm -f "$RPFILTER_SAVE_FILE"
  fi
}

case "$cmd" in
  cleanup)
    cleanup
    exit 0
    ;;
  run)
    ;;
  *)
    echo "usage: $0 {run|cleanup}" >&2
    exit 1
    ;;
esac

trap 'stop_neigh_monitor; release_restart_signal' EXIT

command -v bpftool >/dev/null || {
  echo "FAIL: bpftool not found in the VM (install bpftool; Debian: bpftool, Ubuntu: linux-tools-\$(uname -r))" >&2
  exit 1
}

# Idempotent: clear any leftover fixture from a prior interrupted run before
# creating a fresh one.
cleanup >/dev/null 2>&1 || true

echo "==> creating geneve0 external (collect-metadata) device"
ip link add geneve0 type geneve external innerprotoinherit
ip link set geneve0 up

echo "==> creating smoke-veth0/smoke-veth1 + smoke-client netns (stands in for a real client machine)"
ip link add smoke-veth0 type veth peer name smoke-veth1
ip netns add smoke-client
ip link set smoke-veth1 netns smoke-client
ip addr add "${FRONT_IP}/24" dev smoke-veth0
ip link set smoke-veth0 up
ip netns exec smoke-client ip addr add "${CLIENT_IP}/24" dev smoke-veth1
ip netns exec smoke-client ip link set smoke-veth1 up
ip netns exec smoke-client ip link set lo up
ip addr add "${POD_IP}/32" dev lo
# The eviction test's "replacement pod" phase below re-points a front at
# this address -- added up front alongside POD_IP so both aliases exist for
# the whole run, not just from the point they're first used.
ip addr add "${REPLACEMENT_POD_IP}/32" dev lo
ip addr add "${AFF_POD_A}/32" dev lo
ip addr add "${AFF_POD_B}/32" dev lo
ip -6 addr add "${POD6_A}/128" dev lo nodad
ip -6 addr add "${POD6_B}/128" dev lo nodad
ip addr add "${FRONT_IP6}/64" dev smoke-veth0 nodad
ip netns exec smoke-client ip addr add "${CLIENT_IP6}/64" dev smoke-veth1 nodad
ip netns exec smoke-client ip addr add "${INCLUSTER_IP}/32" dev lo
ip netns exec smoke-client ip addr add "${INCLUSTER_IP6}/128" dev lo nodad
ip route add "${INCLUSTER_IP}/32" dev smoke-veth0
ip -6 route add "${INCLUSTER_IP6}/128" dev smoke-veth0
# Static neighbours: the client would not answer ARP/NDP asked from a source
# outside its subnet, and the capture needs the frames on the wire.
client_mac=$(ip netns exec smoke-client cat /sys/class/net/smoke-veth1/address)
# Timestamped neigh/link events for the fixture's lifetime (started before the
# PERMANENT entries so their creation is logged): names whatever deletes one
# mid-run; dumped by fragreply_fail.
ip -ts monitor neigh link >"$NEIGH_MON_LOG" 2>&1 &
NEIGH_MON_PID=$!
echo "$NEIGH_MON_PID" >"$NEIGH_MON_PID_FILE"
ip neigh replace "${INCLUSTER_IP}" lladdr "$client_mac" dev smoke-veth0 nud permanent
ip -6 neigh replace "${INCLUSTER_IP6}" lladdr "$client_mac" dev smoke-veth0 nud permanent

echo "==> creating $UPLINK2_IFACE/$UPLINK2_PEER_IFACE + $UPLINK2_NETNS netns (second uplink, stands in for e.g. a WireGuard mesh alongside the public NIC above)"
ip link add "$UPLINK2_IFACE" type veth peer name "$UPLINK2_PEER_IFACE"
ip netns add "$UPLINK2_NETNS"
ip link set "$UPLINK2_PEER_IFACE" netns "$UPLINK2_NETNS"
ip addr add "${UPLINK2_FRONT_IP}/24" dev "$UPLINK2_IFACE"
ip link set "$UPLINK2_IFACE" up
ip netns exec "$UPLINK2_NETNS" ip addr add "${UPLINK2_CLIENT_IP}/24" dev "$UPLINK2_PEER_IFACE"
ip netns exec "$UPLINK2_NETNS" ip link set "$UPLINK2_PEER_IFACE" up
ip netns exec "$UPLINK2_NETNS" ip link set lo up

# Required here AND on a real deployment (empirically confirmed against a
# single-node k3s cluster): the decapped inner packet's source is the
# external client, never reachable back out an address-less `geneve0`, so
# the kernel's reverse-path filter drops it by construction -- this
# fixture's `ip_rcv_finish_core`/IP_RPFILTER kfree_skb just makes that same
# drop visible locally via the `lo` (pod_ip alias) re-delivery. The shipped
# DaemonSet now sets this itself at startup (`beep::disable_rp_filter`,
# `deploy/README.md`'s REVISIT note); this harness still saves/restores it
# around its own run so it never leaves the VM's global rp_filter
# permanently weakened.
if [ ! -f "$RPFILTER_SAVE_FILE" ]; then
  sysctl -n net.ipv4.conf.all.rp_filter > "$RPFILTER_SAVE_FILE"
fi
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null
sysctl -w net.ipv4.conf.geneve0.rp_filter=0 >/dev/null

# Both the initial load and the restart-preservation phase below need this
# same load-then-wait sequence -- pulled out so the restart run can't drift
# from the exact fixture args/timeout the initial VERIFIER-ACCEPT gate uses.
start_loader() {
  local log="$1"
  nohup "$BIN" \
    --uplink-iface smoke-veth0 --uplink-iface "$UPLINK2_IFACE" --geneve-iface geneve0 \
    --pin-dir "$PIN_DIR" \
    --pod-cidr "$POD_CIDR" --pod-cidr "$POD6_CIDR" --node-ip "$FRONT_IP" \
    --fixture "${FRONT_IP}:${FRAGREPLY_FRONT_PORT}:udp:${FRONT_IP}:${POD_IP}:${FRAGREPLY_TARGET_PORT}" \
    --fixture "${FRONT_IP}:${FRONT_PORT}:tcp:${FRONT_IP}:${POD_IP}:${TARGET_PORT}" \
    --fixture "${FRONT_IP}:${FRONT_PORT2}:tcp:${FRONT_IP}:${POD_IP}:${TARGET_PORT2}" \
    --fixture "${FRONT_IP}:${SELF_PORT}:tcp:${FRONT_IP}:${FRONT_IP}:${SELF_PORT}" \
    --fixture "${FRONT_IP}:${FRONT_PORT3}:udp:${FLOOD_BACKEND_NODE_IP}:${POD_IP}:${TARGET_PORT3}" \
    --fixture "${UPLINK2_FRONT_IP}:${UPLINK2_FRONT_PORT}:tcp:${FRONT_IP}:${POD_IP}:${UPLINK2_TARGET_PORT}" \
    --fixture "${FRONT_IP}:${EVICT_FRONT_PORT}:tcp:${FRONT_IP}:${EVICT_FRONT_POD_IP}:${EVICT_TARGET_PORT}" \
    --fixture "${FRONT_IP}:${COLD_FRONT_PORT}:tcp:${FRONT_IP}:${POD_IP}:${COLD_TARGET_PORT}" \
    --fixture "${FRONT_IP}:${REMAP_FRONT_PORT_A}:tcp:${FRONT_IP}:${POD_IP}:${REMAP_TARGET_PORT}" \
    --fixture "${FRONT_IP}:${REMAP_FRONT_PORT_B}:tcp:${FRONT_IP}:${POD_IP}:${REMAP_TARGET_PORT}" \
    --fixture "[${FRONT_IP6}]:${PIN6_FRONT_PORT}:tcp:${FRONT_IP}:[${PIN6_FRONT_POD_IP}]:${PIN6_TARGET_PORT}" \
    --fixture "[${FRONT_IP6}]:${PIN6_KEEP_FRONT_PORT}:tcp:${FRONT_IP}:[${POD6_A}]:${PIN6_TARGET_PORT}" \
    --fixture "${FRONT_IP}:${PEND_FRONT_PORT}:udp:${PEND_BACKEND_NODE_IP}:${POD_IP}:${PEND_TARGET_PORT}" \
    --fixture "${FRONT_IP}:${AFF_FRONT_PORT}:tcp:${FRONT_IP}:${AFF_POD_A}:${AFF_TARGET_PORT}:affinity" \
    --fixture "${FRONT_IP}:${AFF_FRONT_PORT}:tcp:${FRONT_IP}:${AFF_POD_B}:${AFF_TARGET_PORT}:affinity" \
    --fixture "${FRONT_IP}:${SRC_ALLOW_FRONT_PORT}:tcp:${FRONT_IP}:${POD_IP}:${SRC_ALLOW_TARGET_PORT}:${SRC_ALLOW_RANGE}" \
    --fixture "${FRONT_IP}:${SRC_DENY_FRONT_PORT}:tcp:${FRONT_IP}:${POD_IP}:${SRC_DENY_TARGET_PORT}:${SRC_DENY_RANGE}" \
    --fixture "${FRONT_IP}:${CAP_FRONT_PORT}:tcp:${FRONT_IP}:${POD_IP}:${CAP_TARGET_PORT}" \
    --fixture "${FRONT_IP}:${CAP_UDP_FRONT_PORT}:udp:${FRONT_IP}:${POD_IP}:${CAP_UDP_TARGET_PORT}" \
    --fixture "${FRONT_IP}:${CAP_UDP_HELD_FRONT_PORT}:udp:${FRONT_IP}:${POD_IP}:${CAP_UDP_HELD_TARGET_PORT}" \
    ${LOADER_EXTRA_ARGS[@]+"${LOADER_EXTRA_ARGS[@]}"} \
    >"$log" 2>&1 &
  # Not `local`: wait_for_attach (called right after, every time) reads
  # this. `kill -0 "$loader_pid"`, not `pgrep -f "$BIN"`: pgrep matches on
  # cmdline, which only becomes "$BIN" once execve() replaces the forked
  # shell's image -- on a contended runner that hasn't happened yet by
  # wait_for_attach's first, zero-delay iteration, so pgrep sees no match
  # and misreports a live loader as "exited" (root cause of nondeterministic
  # CI failures: two real GH Actions runs failed here ~15-26ms after launch
  # with an empty loader log, i.e. before the loader had even started, not
  # a verifier reject). kill -0 checks the PID directly, valid from fork()
  # onward regardless of exec() progress.
  loader_pid=$!
  disown
}

wait_for_attach() {
  local log="$1"
  for _ in $(seq 1 20); do
    grep -q "all 3 hooks attached" "$log" 2>/dev/null && return 0
    if ! kill -0 "$loader_pid" 2>/dev/null; then
      echo "FAIL: loader exited before attaching (verifier rejection or load error):" >&2
      cat "$log" >&2
      exit 1
    fi
    sleep 0.5
  done
  grep -q "all 3 hooks attached" "$log" || {
    echo "FAIL: loader never reported all 3 hooks attached within 10s:" >&2
    cat "$log" >&2
    exit 1
  }
}

# Polls until a TCP or UDP listener is bound on <port> (optionally on local
# <addr>, optionally inside <netns>). A missed bind would otherwise surface as a
# client failure indistinguishable from a datapath break.
wait_for_listener() { # <port> [timeout_s] [addr] [netns]
  local port="$1" timeout_s="${2:-5}" addr="${3:-}" netns="${4:-}"
  local i
  for ((i = 0; i < timeout_s * 10; i++)); do
    listener_bound "$port" "$addr" "$netns" && return 0
    sleep 0.1
  done
  echo "FAIL: listener did not bind on ${addr:+${addr}:}${port}${netns:+ (netns ${netns})} within ${timeout_s}s -- test harness problem, not a datapath failure" >&2
  exit 1
}

# Polls <cmd>... every 50ms until it succeeds (return 0) or <timeout_s> passes
# (return 1). Callers keep their own assertion on the awaited condition, so a
# timeout surfaces as that assertion's FAIL.
poll_until() { # <timeout_s> <cmd>...
  local timeout_s="$1" i
  shift
  for ((i = 0; i < timeout_s * 20; i++)); do
    "$@" && return 0
    sleep 0.05
  done
  return 1
}

# Polls until NO TCP/UDP listener remains on <port>. A `pkill` returns before
# the old nc has exited, so a relaunch (or wait_for_listener, which would pass
# against the dying socket) straight after it races the old listener's
# teardown and can hit EADDRINUSE.
wait_for_port_free() { # <port> [timeout_s] [addr] [netns]
  local port="$1" timeout_s="${2:-5}" addr="${3:-}" netns="${4:-}"
  local i
  for ((i = 0; i < timeout_s * 10; i++)); do
    listener_bound "$port" "$addr" "$netns" || return 0
    sleep 0.1
  done
  echo "FAIL: port ${addr:+${addr}:}${port}${netns:+ (netns ${netns})} still bound ${timeout_s}s after its listener was killed -- test harness problem, not a datapath failure" >&2
  exit 1
}

listener_bound() { # <port> [addr] [netns]
  local port="$1" addr="${2:-}" netns="${3:-}"
  local -a ss_cmd=(ss -lntuH) filter=()
  [ -z "$netns" ] || ss_cmd=(ip netns exec "$netns" "${ss_cmd[@]}")
  case "$addr" in
    "") ;;
    *:*) filter=(src "[${addr}]") ;;
    *) filter=(src "$addr") ;;
  esac
  filter+=(sport = ":${port}")
  local out
  out=$("${ss_cmd[@]}" "${filter[@]}") || {
    echo "FAIL: '${ss_cmd[*]} ${filter[*]}' failed -- cannot tell whether port ${port} is bound; test harness problem (missing netns?), not a datapath failure" >&2
    exit 1
  }
  [ -n "$out" ]
}

# Stops the running loader and waits for it to actually exit before a
# restart starts a second instance against the same --pin-dir -- two
# concurrent instances would both attach_to_link-swap the same pinned links,
# racing each other instead of cleanly simulating a single rollout/eviction/
# OOM-kill restart.
#
# Targets $loader_pid, not `pkill -f "$BIN"`: a cmdline match also hits any
# process whose arguments merely contain the binary's path as a prefix --
# e.g. the restart fixture's client, whose `> /tmp/beep-smoke-restart-client.out`
# redirect is part of its `bash -c` cmdline -- killing it mid-flow.
stop_loader() {
  kill "$loader_pid" 2>/dev/null || true
  for _ in $(seq 1 20); do
    kill -0 "$loader_pid" 2>/dev/null || break
    sleep 0.2
  done
  kill -0 "$loader_pid" 2>/dev/null && {
    echo "FAIL: old loader process did not exit before the restart" >&2
    exit 1
  }
  return 0
}

echo "==> loading beep-ebpf -- this is the verifier-accept gate"
# Two --fixture entries sharing one Pod IP but different front/target ports:
# the multi-port-Service scenario FRONT_ENDPOINTS' front-tuple keying exists
# to disambiguate.
start_loader "$LOADER_LOG"
wait_for_attach "$LOADER_LOG"

# Independent, kernel-truth confirmation (not just the loader's own log):
# a verifier rejection never reaches this state at all, since program.load()
# above would have returned Err and aborted the loader before this point.
# The `|| true` matters: grep -c exits nonzero when it counts zero matches,
# and under `pipefail` that would trip `set -e` on this assignment itself,
# exiting before the check below ever runs -- silently skipping the FAIL
# diagnostic on exactly the failure this check exists to report.
loaded=$(bpftool prog list | grep -cE 'name (uplink_ingress|geneve_ingress|uplink_egress_return)' || true)
# verifier_accept_check (scripts/verifier-accept-check.sh) dumps the loader
# log + samples eBPF map memory BEFORE deciding pass/fail, so a kernel-truth
# divergence caught below still gets both diagnostics instead of losing them.
verifier_accept_check "$loaded" "$LOADER_LOG" "$MEMORY_SCRIPT" "$PIN_DIR" "$MEMORY_OUT_DIR" || exit 1

echo "==> starting backend responders on ${POD_IP}:${TARGET_PORT} and ${POD_IP}:${TARGET_PORT2}"
# Distinct bodies, not just "both connections succeed": the bug this
# fixture guards against is the backend DNAT-ing BOTH front ports to
# whichever target port a pod-IP-only key last happened to remember, which
# a same-body response would not catch.
printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK' > "$RESPONSE_FILE"
printf 'HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOK2' > "$RESPONSE_FILE2"
nohup nc -l -N "$POD_IP" "$TARGET_PORT" < "$RESPONSE_FILE" >"$BACKEND_LOG" 2>&1 &
disown
nohup nc -l -N "$POD_IP" "$TARGET_PORT2" < "$RESPONSE_FILE2" >"$BACKEND_LOG2" 2>&1 &
disown
wait_for_listener "$TARGET_PORT" 5 "$POD_IP"
wait_for_listener "$TARGET_PORT2" 5 "$POD_IP"

echo "==> driving one client -> front -> backend round trip"
body=$(ip netns exec smoke-client curl -sS -m 5 "http://${FRONT_IP}:${FRONT_PORT}/")
[ "$body" = "OK" ] || {
  echo "FAIL: expected response body 'OK', got: $body" >&2
  exit 1
}
echo "ROUND-TRIP: PASS (client ${CLIENT_IP} -> front ${FRONT_IP}:${FRONT_PORT} -> backend ${POD_IP}:${TARGET_PORT} -> response 'OK')"

echo "==> driving a second round trip through the SAME Pod's other Service port"
body2=$(ip netns exec smoke-client curl -sS -m 5 "http://${FRONT_IP}:${FRONT_PORT2}/")
[ "$body2" = "OK2" ] || {
  echo "FAIL: expected response body 'OK2' from the second Service port, got: $body2 -- a pod-IP-only backend key would DNAT this to the FIRST port's target instead" >&2
  exit 1
}
echo "MULTI-PORT ROUND-TRIP: PASS (client ${CLIENT_IP} -> front ${FRONT_IP}:${FRONT_PORT2} -> backend ${POD_IP}:${TARGET_PORT2} -> response 'OK2', distinct from the first Service port's target)"

echo "==> same-node hostNetwork backend: front ${FRONT_IP}:${SELF_PORT} backed by itself, so the redirected return re-enters hook 3 with a live Reverse key"
printf 'HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nSELF' > "$SELF_RESPONSE_FILE"
nohup nc -l -N "$FRONT_IP" "$SELF_PORT" < "$SELF_RESPONSE_FILE" >/dev/null 2>&1 &
disown
wait_for_listener "$SELF_PORT" 5 "$FRONT_IP"
body_self=$(ip netns exec smoke-client curl -sS -m 5 "http://${FRONT_IP}:${SELF_PORT}/")
[ "$body_self" = "SELF" ] || {
  echo "FAIL: expected response body 'SELF' from a front backed by its own node address, got: $body_self -- without the redirected-return mark hook 3 matches the live Reverse row on the second pass and re-encaps the already-delivered reply" >&2
  exit 1
}
echo "SELF-BACKEND ROUND-TRIP: PASS (front ${FRONT_IP}:${SELF_PORT} backed by ${FRONT_IP}:${SELF_PORT} -> response 'SELF')"

echo "==> loadBalancerSourceRanges: a client inside the front's ranges is admitted, one outside is refused"
nohup nc -l -N "$POD_IP" "$SRC_ALLOW_TARGET_PORT" < "$RESPONSE_FILE" >/dev/null 2>&1 &
disown
nohup nc -l -N "$POD_IP" "$SRC_DENY_TARGET_PORT" < "$RESPONSE_FILE" >"$SRC_DENY_BACKEND_LOG" 2>&1 &
disown
wait_for_listener "$SRC_ALLOW_TARGET_PORT" 5 "$POD_IP"
wait_for_listener "$SRC_DENY_TARGET_PORT" 5 "$POD_IP"
src_allow_body=$(ip netns exec smoke-client curl -sS -m 5 "http://${FRONT_IP}:${SRC_ALLOW_FRONT_PORT}/") || src_allow_body=""
[ "$src_allow_body" = "OK" ] || {
  echo "FAIL: client ${CLIENT_IP} is inside ${SRC_ALLOW_RANGE} but front ${FRONT_IP}:${SRC_ALLOW_FRONT_PORT} did not admit it (body: '$src_allow_body')" >&2
  exit 1
}
src_deny_body=""
src_deny_rc=0
src_deny_body=$(ip netns exec smoke-client curl -sS -m 3 "http://${FRONT_IP}:${SRC_DENY_FRONT_PORT}/" 2>/dev/null) || src_deny_rc=$?
# Negative check: nc may write a received request after replying, so wait a
# fixed window rather than test once; a late hit then fails instead of passing.
sleep 1
if [ "$src_deny_rc" -eq 0 ] || [ -n "$src_deny_body" ] || [ -s "$SRC_DENY_BACKEND_LOG" ]; then
  echo "FAIL: client ${CLIENT_IP} is outside ${SRC_DENY_RANGE} but reached the backend via front ${FRONT_IP}:${SRC_DENY_FRONT_PORT} (curl rc=$src_deny_rc, body='$src_deny_body', backend saw: $(wc -c < "$SRC_DENY_BACKEND_LOG") bytes) -- loadBalancerSourceRanges is not enforced" >&2
  exit 1
fi
echo "SOURCE-RANGES: PASS (client ${CLIENT_IP} admitted by ${SRC_ALLOW_RANGE} on front port ${SRC_ALLOW_FRONT_PORT}; refused by ${SRC_DENY_RANGE} on front port ${SRC_DENY_FRONT_PORT}, backend saw 0 bytes)"

aff_request_seen() { [ -s /tmp/beep-smoke-affinity-a ] || [ -s /tmp/beep-smoke-affinity-b ]; }
echo "==> ClientIP affinity: ${AFF_CONNECTIONS} new connections from one client IP to a two-pod front must all reach one pod"
# Each iteration listens on both pods, makes ONE new connection from the
# client netns (fresh ephemeral source port), and reads which pod got it.
aff_hits_a=0
aff_hits_b=0
for ((i = 0; i < AFF_CONNECTIONS; i++)); do
  rm -f /tmp/beep-smoke-affinity-a /tmp/beep-smoke-affinity-b
  nohup nc -l -N "$AFF_POD_A" "$AFF_TARGET_PORT" < "$RESPONSE_FILE" >/tmp/beep-smoke-affinity-a 2>&1 &
  disown
  nohup nc -l -N "$AFF_POD_B" "$AFF_TARGET_PORT" < "$RESPONSE_FILE" >/tmp/beep-smoke-affinity-b 2>&1 &
  disown
  wait_for_listener "$AFF_TARGET_PORT" 5 "$AFF_POD_A"
  wait_for_listener "$AFF_TARGET_PORT" 5 "$AFF_POD_B"
  aff_body=$(ip netns exec smoke-client curl -sS -m 5 "http://${FRONT_IP}:${AFF_FRONT_PORT}/") || aff_body=""
  [ "$aff_body" = "OK" ] || {
    echo "FAIL: affinity connection $i got '$aff_body', expected 'OK'" >&2
    exit 1
  }
  # nc sends the reply before it writes the received request to its output
  # file, so curl can return first; an immediate -s check races that write.
  poll_until 5 aff_request_seen || true
  if [ -s /tmp/beep-smoke-affinity-a ]; then
    aff_hits_a=$((aff_hits_a + 1))
  elif [ -s /tmp/beep-smoke-affinity-b ]; then
    aff_hits_b=$((aff_hits_b + 1))
  else
    echo "FAIL: affinity connection $i reached neither pod's listener" >&2
    exit 1
  fi
  pkill -f "nc -l -N ${AFF_POD_A} ${AFF_TARGET_PORT}" 2>/dev/null || true
  pkill -f "nc -l -N ${AFF_POD_B} ${AFF_TARGET_PORT}" 2>/dev/null || true
  wait_for_port_free "$AFF_TARGET_PORT" 5 "$AFF_POD_A"
  wait_for_port_free "$AFF_TARGET_PORT" 5 "$AFF_POD_B"
done
if [ "$aff_hits_a" -ne 0 ] && [ "$aff_hits_b" -ne 0 ]; then
  echo "FAIL: ClientIP affinity front spread ${AFF_CONNECTIONS} connections from one client IP over both pods (${AFF_POD_A}=${aff_hits_a}, ${AFF_POD_B}=${aff_hits_b}); sticky sessions would break" >&2
  exit 1
fi
echo "CLIENT-IP-AFFINITY: PASS (${AFF_CONNECTIONS} new connections from ${CLIENT_IP} all reached one pod: ${AFF_POD_A}=${aff_hits_a}, ${AFF_POD_B}=${aff_hits_b})"

# Drives one POST with a 256 KiB body and a 256 KiB reply through a front and
# checks, on the wire at the Geneve underlay (`lo`, since the backend node is
# this node): the forward option is the pod-id TLV carrying the target port,
# 12 bytes for a v4 pod and 24 for a v6 pod; a full-size (1500-byte inner)
# packet crossed in BOTH directions (the return echo has the same per-family
# length); and neither payload was corrupted.
#   $1 label  $2 nc family flag  $3 pod ip  $4 backend port  $5 front url
#   $6 pod ip as 32 hex chars (v4 pods v4-mapped)  $7 target port as 4 hex chars (wire order)
FULL_PAYLOAD="/tmp/beep-smoke-full-payload.bin"
FULL_REPLY="/tmp/beep-smoke-full-reply.bin"
FULL_REQUEST_SEEN="/tmp/beep-smoke-full-request.bin"
FULL_GOT="/tmp/beep-smoke-full-got.bin"
full_size_leg() {
  local label="$1" ncflag="$2" pod="$3" port="$4" url="$5" pod_hex="$6" port_hex="$7"
  local cap_opt=/tmp/beep-smoke-cap-opt.txt cap_fwd=/tmp/beep-smoke-cap-fwd.txt cap_ret=/tmp/beep-smoke-cap-ret.txt
  # Captures select this leg's frames by pod IP (option data, udp offset 20) and
  # Geneve protocol type (udp offset 10), so a late frame from the previous leg
  # cannot satisfy them. Option length, Geneve opt-len word, address bytes and
  # frame length depend on the pod's family: 14 outer eth + 20 IP + 8 UDP + 8
  # Geneve + option + 1500 inner IP.
  local ethertype=0x0800 opt_len=12 opt_words=03 type_len=0102 addr_hex="${pod_hex:24:8}"
  local pod_match="udp[20:4] = 0x${pod_hex:24:8}"
  if [ "$ncflag" = "-6" ]; then
    ethertype=0x86dd opt_len=24 opt_words=06 type_len=0105 addr_hex="$pod_hex"
    pod_match="udp[20:4] = 0x${pod_hex:0:8} and udp[24:4] = 0x${pod_hex:8:8} and udp[28:4] = 0x${pod_hex:16:8} and udp[32:4] = 0x${pod_hex:24:8}"
  fi
  local FULL_FRAME_BYTES=$((14 + 20 + 8 + 8 + opt_len + 1500))
  rm -f "$cap_opt" "$cap_fwd" "$cap_ret" "$FULL_REQUEST_SEEN" "$FULL_GOT"
  nohup bash -c "{ sleep 2; printf 'HTTP/1.1 200 OK\r\nContent-Length: 262144\r\nConnection: close\r\n\r\n'; cat ${FULL_REPLY}; } | nc ${ncflag} -l -N ${pod} ${port} >${FULL_REQUEST_SEEN} 2>/dev/null" >/dev/null 2>&1 &
  disown
  wait_for_listener "$port" 5 "$pod"
  local wire=0
  if have_tcpdump "${label} wire assertions (option bytes, ${FULL_FRAME_BYTES}-byte frames)"; then
    wire=1
    rm -f "$cap_opt.err" "$cap_fwd.err" "$cap_ret.err"
    timeout 30 tcpdump -nn -l -U -i lo -c 1 -xx "udp dst port 6081 and udp[14:1] = 100 and ${pod_match}" >"$cap_opt" 2>"$cap_opt.err" &
    local opt_pid=$!
    timeout 30 tcpdump -nn -l -U -i lo -c 1 "udp dst port 6081 and udp[14:1] = 100 and udp[10:2] = ${ethertype} and len = ${FULL_FRAME_BYTES}" >"$cap_fwd" 2>"$cap_fwd.err" &
    local fwd_pid=$!
    timeout 30 tcpdump -nn -l -U -i lo -c 1 "udp dst port 6081 and udp[14:1] = 200 and udp[10:2] = ${ethertype} and len = ${FULL_FRAME_BYTES}" >"$cap_ret" 2>"$cap_ret.err" &
    local ret_pid=$!
    wait_tcpdump_listening "$cap_opt.err" "$cap_fwd.err" "$cap_ret.err"
  fi
  ip netns exec smoke-client curl -sS -g -m 30 -H 'Expect:' --data-binary "@${FULL_PAYLOAD}" -o "$FULL_GOT" "$url" || {
    echo "FAIL: ${label} full-size round trip did not complete" >&2
    exit 1
  }
  [ "$wire" -eq 0 ] || wait "$opt_pid" "$fwd_pid" "$ret_pid" || true
  cmp -s "$FULL_GOT" "$FULL_REPLY" || {
    echo "FAIL: ${label} reply body differs from the 256 KiB sent by the backend" >&2
    exit 1
  }
  tail -c 262144 "$FULL_REQUEST_SEEN" | cmp -s - "$FULL_PAYLOAD" || {
    echo "FAIL: ${label} request body the backend received differs from the 256 KiB the client sent" >&2
    exit 1
  }
  if [ "$wire" -eq 0 ]; then
    echo "FULL-SIZE ${label}: PARTIAL (BEEP_SMOKE_ALLOW_NO_TCPDUMP=1: wire-option/frame-size assertions SKIPPED; payload integrity PASS, 256 KiB each way)"
    return 0
  fi
  # Geneve header (8 bytes at frame offset 42: opt-len in 4-byte words, inner
  # protocol type 0x0800/0x86dd, VNI 100) then the option: class ffff, type 01,
  # data words (2 for v4, 5 for v6), pod ip (4 or 16 bytes), target port,
  # 2 pad bytes.
  local hex want
  hex=$(sed -n 's/^[[:space:]]*0x[0-9a-f]*:[[:space:]]*//p' "$cap_opt" | tr -d ' \n')
  want="${opt_words}00${ethertype#0x}00006400ffff${type_len}${addr_hex}${port_hex}0000"
  [ "${hex:84:$((16 + opt_len * 2))}" = "$want" ] || {
    echo "FAIL: ${label} forward Geneve header+option on the wire is '${hex:84:$((16 + opt_len * 2))}', expected '${want}' -- the forward option must be ${opt_len} bytes and carry the target port so decap needs no front lookup" >&2
    exit 1
  }
  [ -s "$cap_fwd" ] || {
    echo "FAIL: ${label} no forward-leg Geneve frame of exactly ${FULL_FRAME_BYTES} bytes seen on lo -- a full-size (1500-byte inner) packet with the ${opt_len}-byte option never crossed" >&2
    exit 1
  }
  [ -s "$cap_ret" ] || {
    echo "FAIL: ${label} no return-leg Geneve frame of exactly ${FULL_FRAME_BYTES} bytes seen on lo" >&2
    exit 1
  }
  echo "FULL-SIZE ${label}: PASS (forward option on the wire = ${opt_len} B carrying port ${port_hex}; ${FULL_FRAME_BYTES}-byte Geneve frames crossed both directions; 256 KiB each way intact)"
}

echo "==> full-size packets: single-segment skbs so TCP emits 1500-byte packets instead of GSO aggregates"
head -c 262144 /dev/urandom > "$FULL_PAYLOAD"
head -c 262144 /dev/urandom > "$FULL_REPLY"
ip link set smoke-veth0 gso_max_size 1500
ip netns exec smoke-client ip link set smoke-veth1 gso_max_size 1500
full_size_leg "v4" "-4" "$POD_IP" "$TARGET_PORT" "http://${FRONT_IP}:${FRONT_PORT}/" \
  "00000000000000000000ffffc6336435" "$(printf '%04x' "$TARGET_PORT")"
full_size_leg "v6" "-6" "$POD6_A" "$PIN6_TARGET_PORT" "http://[${FRONT_IP6}]:${PIN6_FRONT_PORT}/" \
  "20010db8000600000000000000000053" "$(printf '%04x' "$PIN6_TARGET_PORT")"
ip link set smoke-veth0 gso_max_size 65536
ip netns exec smoke-client ip link set smoke-veth1 gso_max_size 65536

echo "==> starting a backend responder for the second uplink's front on ${POD_IP}:${UPLINK2_TARGET_PORT}"
printf 'HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOK3' > "$UPLINK2_RESPONSE_FILE"
nohup nc -l -N "$POD_IP" "$UPLINK2_TARGET_PORT" < "$UPLINK2_RESPONSE_FILE" >"$UPLINK2_BACKEND_LOG" 2>&1 &
disown
wait_for_listener "$UPLINK2_TARGET_PORT" 5 "$POD_IP"

echo "==> driving a round trip through the SECOND configured uplink ($UPLINK2_IFACE)"
# The whole point of this check: if try_geneve_decap_return's redirect used
# the wrong ifindex (e.g. always the FIRST uplink's, a regression to the old
# single-uplink CONFIG.get(0) read), this response would be redirected out
# smoke-veth0 instead of $UPLINK2_IFACE -- landing on smoke-client's netns,
# which has no route to $UPLINK2_CLIENT_IP's subnet, not on $UPLINK2_NETNS.
# The client here would then simply time out rather than see a wrong body,
# so a plain success/failure check on THIS specific netns is enough to prove
# symmetric per-uplink return, with no extra ifindex introspection needed.
body3=$(ip netns exec "$UPLINK2_NETNS" curl -sS -m 5 "http://${UPLINK2_FRONT_IP}:${UPLINK2_FRONT_PORT}/")
[ "$body3" = "OK3" ] || {
  echo "FAIL: expected response body 'OK3' via the second uplink ($UPLINK2_IFACE), got: $body3 -- either this uplink was never admitted (UPLINK_CONFIG miss), or its return leg redirected out the wrong uplink's ifindex" >&2
  exit 1
}
echo "SECOND-UPLINK ROUND-TRIP: PASS (client ${UPLINK2_CLIENT_IP} via ${UPLINK2_IFACE} -> front ${UPLINK2_FRONT_IP}:${UPLINK2_FRONT_PORT} -> backend ${POD_IP}:${UPLINK2_TARGET_PORT} -> response 'OK3', returned via the SAME uplink it arrived on)"

echo "==> cold neighbor cache: the return leg's bpf_redirect_neigh must resolve a client the host has NO neighbour entry for"
# The client's own SYN normally warms the host's neighbour cache (the client
# ARPs for FRONT_IP, the host learns the client from the request), which is
# why the plain round trips above can't exercise resolution at all. A
# permanent client-side entry for the host removes that ARP, so nothing but
# the return leg itself can populate the host's entry for CLIENT_IP.
COLD_RESPONSE_FILE="/tmp/beep-smoke-response-cold.http"
COLD_BACKEND_LOG="/tmp/beep-smoke-backend-cold.log"
host_mac=$(cat /sys/class/net/smoke-veth0/address)
ip netns exec smoke-client ip neigh replace "$FRONT_IP" lladdr "$host_mac" dev smoke-veth1 nud permanent
printf 'HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nCOLD' > "$COLD_RESPONSE_FILE"

host_neigh() { ip -4 neigh show "$CLIENT_IP" dev smoke-veth0; }
flush_host_neigh_and_assert_absent() {
  ip neigh del "$CLIENT_IP" dev smoke-veth0 2>/dev/null || true
  local entry
  entry=$(host_neigh)
  [ -z "$entry" ] || {
    echo "FAIL: host still has a neighbour entry for ${CLIENT_IP} after flush ('$entry') -- the cold-cache premise does not hold" >&2
    exit 1
  }
}

echo "==> control: client answers no ARP (arp off), so a cold return leg CANNOT resolve -- the round trip must fail"
ip netns exec smoke-client ip link set smoke-veth1 arp off
nohup nc -l -N "$POD_IP" "$COLD_TARGET_PORT" < "$COLD_RESPONSE_FILE" >"$COLD_BACKEND_LOG" 2>&1 &
cold_nc_pid=$!
disown
wait_for_listener "$COLD_TARGET_PORT" 5 "$POD_IP"
flush_host_neigh_and_assert_absent
if control_body=$(ip netns exec smoke-client curl -sS -m 3 "http://${FRONT_IP}:${COLD_FRONT_PORT}/" 2>&1); then
  echo "FAIL: cold-neighbor control succeeded ('$control_body') although the client could never answer ARP -- the return leg is NOT depending on neighbour resolution, so the variant below proves nothing" >&2
  exit 1
fi
control_entry=$(host_neigh)
case "$control_entry" in
  *lladdr*) echo "FAIL: control resolved ${CLIENT_IP} ('$control_entry') despite arp off on the client" >&2; exit 1 ;;
  *INCOMPLETE*|*FAILED*) ;;
  *) echo "FAIL: control left host neighbour for ${CLIENT_IP} '${control_entry:-absent}', expected INCOMPLETE|FAILED -- the return leg never attempted resolution, so the control's failure is not about ARP" >&2; exit 1 ;;
esac
echo "COLD-NEIGHBOR CONTROL: PASS (unresolvable client => round trip failed and host neighbour is '${control_entry:-absent}' -- success below can only come from real resolution)"
kill "$cold_nc_pid" 2>/dev/null || true
wait_for_port_free "$COLD_TARGET_PORT" 5 "$POD_IP"
ip netns exec smoke-client ip link set smoke-veth1 arp on

echo "==> cold-cache round trip: flush the host's entry for ${CLIENT_IP}, then drive the flow"
nohup nc -l -N "$POD_IP" "$COLD_TARGET_PORT" < "$COLD_RESPONSE_FILE" >"$COLD_BACKEND_LOG" 2>&1 &
cold_nc_pid=$!
disown
wait_for_listener "$COLD_TARGET_PORT" 5 "$POD_IP"
flush_host_neigh_and_assert_absent
cold_body=$(ip netns exec smoke-client curl -sS -m 8 "http://${FRONT_IP}:${COLD_FRONT_PORT}/") || {
  echo "FAIL: round trip with a cold host neighbour cache did not complete -- bpf_redirect_neigh failed to resolve ${CLIENT_IP} on the return leg" >&2
  exit 1
}
[ "$cold_body" = "COLD" ] || {
  echo "FAIL: expected body 'COLD' on the cold-cache round trip, got: $cold_body" >&2
  exit 1
}
cold_entry=$(host_neigh)
case "$cold_entry" in
  *lladdr*) ;;
  *) echo "FAIL: reply was delivered but the host's neighbour for ${CLIENT_IP} is '${cold_entry:-absent}', not resolved (no lladdr)" >&2; exit 1 ;;
esac
kill "$cold_nc_pid" 2>/dev/null || true
ip netns exec smoke-client ip neigh del "$FRONT_IP" dev smoke-veth1 2>/dev/null || true
echo "COLD-NEIGHBOR ROUND-TRIP: PASS (neighbour for ${CLIENT_IP} absent before the flow, '${cold_entry}' after; response 'COLD' delivered)"

# bpftool exits nonzero AND still prints a JSON error object to stdout for a
# missing pin (`{"error": "..."}`) -- piping that straight into `jq length`
# would report 1 (one key), a false-positive "entry" that would silently
# defeat every check below. Only trust jq's count once bpftool itself
# reports success.
map_entry_count() {
  local json
  json=$(bpftool map dump pinned "$1" --json 2>/dev/null) || { echo ""; return; }
  jq 'length' <<<"$json" 2>/dev/null || echo ""
}

# Same fallback-on-missing-pin caution as map_entry_count above.
map_json() {
  bpftool map dump pinned "$1" --json 2>/dev/null || echo "[]"
}

# `beep_common::wire_ip_v6`'s embedding: a jq array-literal of the "0xXX"
# hex-string tokens bpftool's --json dump uses for each byte (NOT plain
# integers -- confirmed against a live dump). Natural (non-reversed) octet
# order at bytes 12..16 -- the SAME convention POD_TARGETS' key,
# FWD_PENDING/FLOW_TABLE's Forward-tagged VALUE (`ForwardFlowValue.backend.
# pod_ip`), and FLOW_TABLE's Reverse/PortMemo-tagged KEY (`other_ip`) all
# use, unlike NODE_ALLOW's host-native REVERSED form (a different map, not
# touched by this eviction sweep).
pod_ip_v6_json_bytes() {
  local IFS=.
  local octets=($1)
  printf '["0x00","0x00","0x00","0x00","0x00","0x00","0x00","0x00","0x00","0x00","0xff","0xff","0x%02x","0x%02x","0x%02x","0x%02x"]' \
    "${octets[0]}" "${octets[1]}" "${octets[2]}" "${octets[3]}"
}

# True (jq -e exit 0) if POD_TARGETS still has an entry for pod IP $1.
pod_targets_has_pod() {
  local want
  want=$(pod_ip_v6_json_bytes "$1")
  map_json "$PIN_DIR/POD_TARGETS" | jq -e --argjson want "$want" 'any(.[]; .key == $want)' >/dev/null
}

# True if FWD_PENDING still has a row whose value's backend pod_ip (bytes
# 16..32 of `ForwardFlowValue`) is pod IP $1 -- FWD_PENDING's key never
# carries pod identity at all, only the value does.
fwd_pending_has_pod() {
  local want
  want=$(pod_ip_v6_json_bytes "$1")
  map_json "$PIN_DIR/FWD_PENDING" | jq -e --argjson want "$want" 'any(.[]; .value[16:32] == $want)' >/dev/null
}

# True if FLOW_TABLE still has a row decoding to pod IP $1 for ANY of its
# three roles: Forward-tagged (key[37] == "0x00") rows match on the VALUE's
# pod_ip (bytes 16..32, same layout as FWD_PENDING above); Reverse- and
# PortMemo-tagged rows (key[37] != "0x00") match on the KEY's own bytes
# 16..32 instead (`decode_tcp_flow_key`'s `other_ip`) -- both share the
# identical key-based match, so one clause covers both tags.
flow_table_has_pod() {
  local want
  want=$(pod_ip_v6_json_bytes "$1")
  map_json "$PIN_DIR/FLOW_TABLE" | jq -e --argjson want "$want" '
    any(.[];
      (.key[37] == "0x00" and .value[16:32] == $want) or
      (.key[37] != "0x00" and .key[16:32] == $want)
    )
  ' >/dev/null
}

echo "==> port remap: a second front onto the same pod:targetPort from the same client source port must round-trip AND persist a zero-tailed port_memo entry"
remap_started=$SECONDS
# Fixed client port 40000 to front A then front B: both flows decap to the same
# reverse key (client, 40000, pod, target), so front B's flow is remapped and
# its decision memoized under key tag 02. The memo's value is 2 bytes of a 40
# byte slot; the other 38 must be zero rather than eBPF stack residue.
#
# Flow A must still hold a live row when B arrives, and a cleanly closed
# connection's row is marked closed. So A's pod-side listener is frozen
# (SIGSTOP) after accepting: the client's FIN is acknowledged by the kernel
# but the pod never closes, leaving A half-closed with its row alive. Flow
# B's body arrives after a pause so its memo can be read while B is live,
# then B closes cleanly and its row must be marked closed.
#
# nc listens with SO_REUSEPORT, so A's frozen listener would keep winning a
# share of B's SYNs and B would hang unanswered. A listens on the wildcard
# address and B on the pod IP: the kernel always prefers the exact-address
# listener, so only A's own SYN can reach A's listener.
nohup nc -l -d "$REMAP_TARGET_PORT" >/dev/null 2>&1 &
remap_srv_a=$!
disown
wait_for_listener "$REMAP_TARGET_PORT"
# Process substitution, not a pipe: `wait` on a pipeline also waits for its
# input side, which would hold the client's stdin open (and this step) 10s.
ip netns exec smoke-client nc -p "$REMAP_CLIENT_PORT" "$FRONT_IP" "$REMAP_FRONT_PORT_A" \
  < <(printf 'GET / HTTP/1.0\r\nHost: beep\r\n\r\n'; sleep 10) >/dev/null 2>&1 &
remap_cli_a=$!
remap_a_rows_live() {
  [ -n "$(ss -tnH state established "( sport = :${REMAP_TARGET_PORT} )")" ] &&
    map_json "$PIN_DIR/FLOW_TABLE" | jq -e --arg hi "$(printf '0x%02x' $((REMAP_CLIENT_PORT >> 8)))" --arg lo "$(printf '0x%02x' $((REMAP_CLIENT_PORT & 255)))" '
      any(.[]; .key[37] == "0x00" and .key[32] == $hi and .key[33] == $lo) and
      any(.[]; .key[37] == "0x01" and .key[32] == $hi and .key[33] == $lo)' >/dev/null
}
poll_until 5 remap_a_rows_live || {
  echo "FAIL: flow A never reached ESTABLISHED with Forward+Reverse FLOW_TABLE rows -- harness problem, not a datapath result" >&2
  exit 1
}
kill -STOP "$remap_srv_a"
remap_srv_stopped() { [ "$(ps -o stat= -p "$remap_srv_a" | cut -c1)" = T ]; }
poll_until 2 remap_srv_stopped || {
  echo "FAIL: flow A's pod listener did not stop -- harness problem, not a datapath result" >&2
  exit 1
}
pkill -f "^nc -p ${REMAP_CLIENT_PORT} ${FRONT_IP} ${REMAP_FRONT_PORT_A}" 2>/dev/null || true
remap_cli_a_exited() { case "$(ps -o stat= -p "$remap_cli_a" 2>/dev/null)" in "" | Z*) return 0 ;; *) return 1 ;; esac; }
poll_until 5 remap_cli_a_exited || {
  echo "FAIL: flow A's client nc (pid $remap_cli_a) survived pkill -- harness problem, not a datapath result" >&2
  exit 1
}
wait "$remap_cli_a" || true
# `ss -K` on a socket whose FIN is not yet ACKed sends an RST, which would
# mark flow A closed; once the frozen pod's kernel ACKs the FIN the socket is a
# bare FIN_WAIT2 and is destroyed silently.
remap_cli_fin_acked() { [ -n "$(ip netns exec smoke-client ss -Htan state fin-wait-2 sport = ":${REMAP_CLIENT_PORT}")" ]; }
poll_until 5 remap_cli_fin_acked || {
  echo "FAIL: the frozen pod never ACKed flow A's FIN -- harness problem, not a datapath result" >&2
  exit 1
}
# The killed client's socket lingers on the fixed source port and curl's
# explicit bind() cannot reuse it (rc 45, EADDRINUSE). Destroy it if the
# kernel allows, else wait it out.
ip netns exec smoke-client ss -K -tan sport = ":${REMAP_CLIENT_PORT}" >/dev/null 2>&1 || true
if [ -n "$(ip netns exec smoke-client ss -Htan sport = ":${REMAP_CLIENT_PORT}")" ]; then
  echo "WARN: ss -K did not free client port ${REMAP_CLIENT_PORT} (kernel likely lacks CONFIG_INET_DIAG_DESTROY); waiting out the lingering socket (up to 70s)" >&2
fi
for _ in $(seq 1 70); do
  [ -z "$(ip netns exec smoke-client ss -Htan sport = ":${REMAP_CLIENT_PORT}")" ] && break
  sleep 1
done
remap_release_file=/tmp/beep-smoke-remap-release-B
rm -f "$remap_release_file"
{ printf 'HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n'; for _ in $(seq 1 400); do [ -e "$remap_release_file" ] && break; sleep 0.05; done; printf 'REMAPB'; } \
  | nohup nc -l "$POD_IP" "$REMAP_TARGET_PORT" >/dev/null 2>&1 &
disown
wait_for_listener "$REMAP_TARGET_PORT" 5 "$POD_IP"
remap_rc_file=/tmp/beep-smoke-remap-rc-B
rm -f "$remap_rc_file"
( rc=0; ip netns exec smoke-client curl -sS -m 30 --local-port "$REMAP_CLIENT_PORT" \
    "http://${FRONT_IP}:${REMAP_FRONT_PORT_B}/" > /tmp/beep-smoke-remap-body-B 2> /tmp/beep-smoke-remap-err-B || rc=$?
  echo "$rc" > "$remap_rc_file" ) &
remap_pid=$!
remap_memo_filter='[.[] | select(.key[37] == "0x02" and .key[32] == $hi and .key[33] == $lo)]'
remap_memo_jq_args=(--arg hi "$(printf '0x%02x' $((REMAP_CLIENT_PORT >> 8)))" --arg lo "$(printf '0x%02x' $((REMAP_CLIENT_PORT & 255)))")
remap_memo_rows() { map_json "$PIN_DIR/FLOW_TABLE" | jq -e "${remap_memo_jq_args[@]}" "$remap_memo_filter | length > 0" >/dev/null; }
poll_until 5 remap_memo_rows || true
remap_memos=$(map_json "$PIN_DIR/FLOW_TABLE" | jq -c "${remap_memo_jq_args[@]}" "$remap_memo_filter")
# Flow B stays live until the memo has been read.
touch "$remap_release_file"
echo "port_memo entries while flow B is live (key tag 02): $remap_memos"
[ "$(jq 'length' <<<"$remap_memos")" -ge 1 ] || {
  echo "FAIL: no port_memo (key tag 02) FLOW_TABLE entry after two fronts onto ${POD_IP}:${REMAP_TARGET_PORT} from client port ${REMAP_CLIENT_PORT} -- the remap path was never exercised, so the zero-tail check proves nothing" >&2
  exit 1
}
jq -e 'all(.[]; (.value | length) == 40 and all(.value[2:40][]; . == "0x00"))' <<<"$remap_memos" >/dev/null || {
  echo "FAIL: a port_memo value has non-zero bytes in 2..40 (or is not 40 bytes) -- the FlowValue constructor leaks eBPF stack into the map" >&2
  exit 1
}
wait "$remap_pid"
[ "$(cat "$remap_rc_file")" = "0" ] || {
  echo "FAIL: remap round trip via front ${FRONT_IP}:${REMAP_FRONT_PORT_B} (client port ${REMAP_CLIENT_PORT}) did not complete: $(cat /tmp/beep-smoke-remap-err-B)" >&2
  map_json "$PIN_DIR/FLOW_TABLE" | jq -c '.[]' >&2 || true
  exit 1
}
[ "$(cat /tmp/beep-smoke-remap-body-B)" = "REMAPB" ] || {
  echo "FAIL: expected body 'REMAPB' via front ${REMAP_FRONT_PORT_B}, got: $(cat /tmp/beep-smoke-remap-body-B)" >&2
  exit 1
}
# A closed connection's row is marked closed (bit 0x10 of the flags word at
# value byte 38), not deleted: it keeps passing retransmits until the sweep.
# Of the reverse rows carrying the fixed client port, A's (half-closed) must be
# live and B's must be closed.
remap_closed_flags() {
  map_json "$PIN_DIR/FLOW_TABLE" | jq -c '
  def hexb: ltrimstr("0x") | ascii_downcase | explode | map(if . > 96 then . - 87 else . - 48 end) | .[0] * 16 + .[1];
  [.[] | select(.key[37] == "0x01"
      and ((.value[34] == "0x40" and .value[35] == "0x9c") or (.value[34] == "0x9c" and .value[35] == "0x40")))
    | ((.value[38] | hexb) / 16 | floor) % 2 == 1] | sort'
}
remap_closed_as_expected() { [ "$(remap_closed_flags)" = "[false,true]" ]; }
poll_until 5 remap_closed_as_expected || true
remap_closed=$(remap_closed_flags)
[ "$remap_closed" = "[false,true]" ] || {
  echo "FAIL: reverse rows for client port ${REMAP_CLIENT_PORT} closed-flags (live=false, closed=true) are ${remap_closed}, want [false,true] -- the cleanly closed remapped connection must be marked closed while the half-closed one stays live" >&2
  map_json "$PIN_DIR/FLOW_TABLE" | jq -c '.[]' >&2 || true
  exit 1
}
kill -9 "$remap_srv_a" 2>/dev/null || true
# The killed listener's accepted socket is orphaned (its client is gone) and
# would retransmit its FIN to the client for minutes; destroy it silently.
remap_orphan_socks() { ss -tanH sport = ":${REMAP_TARGET_PORT}" dport = ":${REMAP_CLIENT_PORT}" | grep -v TIME-WAIT || true; }
ss -K -tan sport = ":${REMAP_TARGET_PORT}" dport = ":${REMAP_CLIENT_PORT}" >/dev/null 2>&1 || true
remap_orphans_gone() { [ -z "$(remap_orphan_socks)" ]; }
poll_until 5 remap_orphans_gone || {
  echo "FAIL: the killed PORT-REMAP listener left a pod-side socket for ${REMAP_TARGET_PORT} -> client port ${REMAP_CLIENT_PORT}; its retransmitted FIN would land in a later capture: $(remap_orphan_socks)" >&2
  exit 1
}
echo "PORT-REMAP: PASS in $((SECONDS - remap_started))s (both fronts round-tripped from client port ${REMAP_CLIENT_PORT}; port_memo value bytes 2..40 are zero; the closed connection's row is marked closed and the half-closed one stays live)"

echo "==> demonstrating the anti-flush property: a burst of new-flow-only packets must never evict an established FLOW_TABLE entry"
# The three round trips above (two fronts on the first uplink, one on the
# second) already promoted their flows into FLOW_TABLE (forward-tagged) and
# wrote their reverse-tagged counterparts. Flood a FOURTH, never-returning
# front (FRONT_PORT3, see its definition above for why the flood can never
# produce a return leg, and therefore never reaches FLOW_TABLE at all --
# FLOOD_BACKEND_NODE_IP answers to nothing) from many distinct client
# source ports -- a stand-in for an off-path spoofed-source flood -- and
# confirm FLOW_TABLE's established entries survive untouched while
# FWD_PENDING absorbs the churn.
#
# The round trips above closed cleanly, so their rows are marked closed. Hold
# three fresh connections open (one per front, one on the second uplink) so
# their forward and reverse rows exist for the flood to (not) evict.
for hold in "${POD_IP}:${TARGET_PORT}:smoke-client:${FRONT_IP}:${FRONT_PORT}" \
            "${POD_IP}:${TARGET_PORT2}:smoke-client:${FRONT_IP}:${FRONT_PORT2}" \
            "${POD_IP}:${UPLINK2_TARGET_PORT}:${UPLINK2_NETNS}:${UPLINK2_FRONT_IP}:${UPLINK2_FRONT_PORT}"; do
  IFS=: read -r hold_pod hold_target hold_ns hold_front hold_front_port <<<"$hold"
  wait_for_port_free "$hold_target" 5 "$hold_pod"
  nohup bash -c "sleep 40 | nc -l -N ${hold_pod} ${hold_target} >/dev/null 2>&1" >/dev/null 2>&1 &
  disown
  wait_for_listener "$hold_target" 5 "$hold_pod"
  nohup ip netns exec "$hold_ns" bash -c "{ printf 'hold'; sleep 40; } | nc ${hold_front} ${hold_front_port} >/dev/null 2>&1" >/dev/null 2>&1 &
  disown
done
sleep 1.5
flow_before=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
pending_before=$(map_entry_count "$PIN_DIR/FWD_PENDING")
[ -n "$flow_before" ] && [ "$flow_before" -ge 6 ] || {
  echo "FAIL: expected at least 6 FLOW_TABLE entries before the flood (forward+reverse tags for the three round trips above), got '$flow_before'" >&2
  exit 1
}
echo "before flood: FLOW_TABLE=$flow_before entries, FWD_PENDING=$pending_before entries"

FLOOD_COUNT=200
ip netns exec smoke-client bash -c "
  for i in \$(seq 1 $FLOOD_COUNT); do
    printf 'flood' | nc -u -q0 '$FRONT_IP' '$FRONT_PORT3' 2>/dev/null
  done
  true
"

flow_after=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
pending_after=$(map_entry_count "$PIN_DIR/FWD_PENDING")
echo "after flood: FLOW_TABLE=$flow_after entries, FWD_PENDING=$pending_after entries"

[ -n "$pending_after" ] && [ "$pending_after" -gt "$pending_before" ] || {
  echo "FAIL: FWD_PENDING gained no entries from the $FLOOD_COUNT-packet flood ($pending_before -> $pending_after) -- the flood fixture itself never reached admission control, so this run proves nothing about the anti-flush property" >&2
  exit 1
}
[ "$flow_after" = "$flow_before" ] || {
  echo "FAIL: FLOW_TABLE entry count changed ($flow_before -> $flow_after) after a burst of $FLOOD_COUNT new-flow-only UDP packets that never received a return leg -- admission control must confine an unpromoted flood to FWD_PENDING and must never let it touch an established flow's FLOW_TABLE entry" >&2
  exit 1
}
echo "ANTI-FLUSH: PASS (FLOW_TABLE unchanged at $flow_after entries across a $FLOOD_COUNT-packet forward-only flood that grew FWD_PENDING from $pending_before to $pending_after)"
pkill -f "nc ${FRONT_IP} ${FRONT_PORT}" 2>/dev/null || true
pkill -f "nc ${FRONT_IP} ${FRONT_PORT2}" 2>/dev/null || true
pkill -f "nc ${UPLINK2_FRONT_IP} ${UPLINK2_FRONT_PORT}" 2>/dev/null || true
pkill -f "nc -l -N ${POD_IP} ${TARGET_PORT}" 2>/dev/null || true
pkill -f "nc -l -N ${POD_IP} ${TARGET_PORT2}" 2>/dev/null || true
pkill -f "nc -l -N ${POD_IP} ${UPLINK2_TARGET_PORT}" 2>/dev/null || true
wait_for_port_free "$TARGET_PORT" 5 "$POD_IP"
wait_for_port_free "$TARGET_PORT2" 5 "$POD_IP"
wait_for_port_free "$UPLINK2_TARGET_PORT" 5 "$POD_IP"

echo "==> table capacity: new connections that never complete must not push established flows out of a full FLOW_TABLE (--flow-table-max-entries ${CAP_TABLE_ENTRIES})"
# Established flows are held idle on a FLOW_TABLE far smaller than the burst, then
# ~${CAP_TCP_CONNECTIONS} TCP connections whose SYN-ACK the client never answers and
# ~${CAP_UDP_DATAGRAMS} UDP datagrams from distinct source ports hit the fronts at
# a normal pace. Unconfirmed flows may only churn FWD_PENDING/REV_PENDING; the held flows'
# rows must survive and their pods' later replies must still reach the client
# with the front as source (a lost reverse row sends the reply out with the pod
# IP instead, and the client resets it).
# The held UDP flow is flooded only by unconfirmed UDP (an unbound pod port
# never replies); a REPLYING UDP pod against a full table is the TABLE-FULL leg
# below.
stop_loader
# The earlier legs leave dead rows nothing sweeps here (no controller runs in
# this fixture); migrated into the small table they would fill it, and a
# non-evicting table then refuses the legs' own flows.
rm -f "$PIN_DIR/FLOW_TABLE"
LOADER_EXTRA_ARGS=(--flow-table-max-entries "$CAP_TABLE_ENTRIES")
start_loader "$LOADER_LOG.capacity"
wait_for_attach "$LOADER_LOG.capacity"
LOADER_EXTRA_ARGS=()
cap_max_entries=$(bpftool map show pinned "$PIN_DIR/FLOW_TABLE" --json | jq '.max_entries')
[ "$cap_max_entries" = "$CAP_TABLE_ENTRIES" ] || {
  echo "FAIL: FLOW_TABLE max_entries is '$cap_max_entries' after the capacity restart, expected $CAP_TABLE_ENTRIES -- the leg would not test a full table" >&2
  exit 1
}

nohup nc -l "$POD_IP" "$CAP_TARGET_PORT" </dev/null >/dev/null 2>&1 &
disown
wait_for_listener "$CAP_TARGET_PORT" 5 "$POD_IP"

# The pod answers on demand: it reads its stdin from a fifo it also holds open
# for writing, so `printf msg > fifo` makes it send msg down the connection.
cap_hold() { # <idx> <pod-target-port> <client-netns> <front-ip> <front-port>
  local idx="$1" tport="$2" ns="$3" fip="$4" fport="$5"
  local fifo="/tmp/beep-smoke-cap-fifo-$idx" out="/tmp/beep-smoke-cap-out-$idx"
  rm -f "$fifo" "$out"
  mkfifo "$fifo"
  nohup bash -c "exec 7<>${fifo}; exec nc -l -N ${POD_IP} ${tport} <&7 >/dev/null 2>&1" >/dev/null 2>&1 &
  disown
  wait_for_listener "$tport" 5 "$POD_IP"
  nohup ip netns exec "$ns" bash -c "{ printf 'hold'; sleep 120; } | nc ${fip} ${fport} > ${out} 2>&1" >/dev/null 2>&1 &
  disown
}
cap_pod_says() { # <idx> <text>: the pod sends <text>; waits until the client holds it
  local idx="$1" text="$2" i
  printf '%s\n' "$text" > "/tmp/beep-smoke-cap-fifo-$idx"
  for ((i = 0; i < 50; i++)); do
    grep -q "$text" "/tmp/beep-smoke-cap-out-$idx" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}
cap_client_port() { # <netns> <front-ip> <front-port>
  local line _a _b local_addr
  line=$(ip netns exec "$1" ss -tnH state established dst "$2:$3" | head -n1)
  read -r _a _b local_addr _ <<<"$line"
  echo "${local_addr##*:}"
}
# True if FLOW_TABLE holds both the Forward and the Reverse row of the flow
# whose client source port is $1 (key bytes 32..34, network order).
cap_rows_present() { # <client-port>
  local hi lo
  hi=$(printf '0x%02x' $(($1 >> 8)))
  lo=$(printf '0x%02x' $(($1 & 255)))
  map_json "$PIN_DIR/FLOW_TABLE" | jq -e --arg hi "$hi" --arg lo "$lo" '
    any(.[]; .key[37] == "0x00" and .key[32] == $hi and .key[33] == $lo) and
    any(.[]; .key[37] == "0x01" and .key[32] == $hi and .key[33] == $lo)
  ' >/dev/null
}

cap_hold 1 "$TARGET_PORT" smoke-client "$FRONT_IP" "$FRONT_PORT"
cap_hold 2 "$TARGET_PORT2" smoke-client "$FRONT_IP" "$FRONT_PORT2"
cap_hold 3 "$UPLINK2_TARGET_PORT" "$UPLINK2_NETNS" "$UPLINK2_FRONT_IP" "$UPLINK2_FRONT_PORT"
cap_ports=()
for idx in 1 2 3; do
  cap_cp_args=(smoke-client "$FRONT_IP" "$FRONT_PORT")
  [ "$idx" = 2 ] && cap_cp_args=(smoke-client "$FRONT_IP" "$FRONT_PORT2")
  [ "$idx" = 3 ] && cap_cp_args=("$UPLINK2_NETNS" "$UPLINK2_FRONT_IP" "$UPLINK2_FRONT_PORT")
  cap_port=""
  for _ in $(seq 1 30); do
    cap_port=$(cap_client_port "${cap_cp_args[@]}")
    [ -n "$cap_port" ] && break
    sleep 0.2
  done
  [ -n "$cap_port" ] || {
    echo "FAIL: held connection $idx never reached ESTABLISHED -- harness problem, not a datapath result" >&2
    exit 1
  }
  cap_pod_says "$idx" "pre-$idx" || {
    echo "FAIL: held connection $idx (client port $cap_port) did not receive the pod's message before the flood -- harness problem, not a datapath result" >&2
    exit 1
  }
  cap_rows_present "$cap_port" || {
    echo "FAIL: FLOW_TABLE lacks the Forward or Reverse row of held connection $idx (client port $cap_port) before the flood -- the established flow was never confirmed into the table" >&2
    exit 1
  }
  cap_ports+=("$cap_port")
done

# Held UDP flow (idx 4): the client speaks first so the pod's nc learns its
# peer, then the pod replies, which confirms the flow into FLOW_TABLE.
rm -f /tmp/beep-smoke-cap-fifo-4 /tmp/beep-smoke-cap-out-4
mkfifo /tmp/beep-smoke-cap-fifo-4
nohup bash -c "exec 7<>/tmp/beep-smoke-cap-fifo-4; exec nc -u -l ${POD_IP} ${CAP_UDP_HELD_TARGET_PORT} <&7 >/dev/null 2>&1" >/dev/null 2>&1 &
disown
wait_for_listener "$CAP_UDP_HELD_TARGET_PORT" 5 "$POD_IP"
nohup ip netns exec smoke-client bash -c "{ printf 'hold'; sleep 120; } | nc -u -p ${CAP_UDP_HELD_CLIENT_PORT} ${FRONT_IP} ${CAP_UDP_HELD_FRONT_PORT} > /tmp/beep-smoke-cap-out-4 2>&1" >/dev/null 2>&1 &
disown
cap_udp_peer_learned() { [ -n "$(ss -uanH state established "( sport = :${CAP_UDP_HELD_TARGET_PORT} )")" ]; }
poll_until 5 cap_udp_peer_learned || true
cap_pod_says 4 "pre-4" || {
  echo "FAIL: held UDP flow (client port $CAP_UDP_HELD_CLIENT_PORT) did not receive the pod's reply before the flood -- harness problem, not a datapath result" >&2
  exit 1
}
cap_rows_present "$CAP_UDP_HELD_CLIENT_PORT" || {
  echo "FAIL: FLOW_TABLE lacks the Forward or Reverse row of the held UDP flow (client port $CAP_UDP_HELD_CLIENT_PORT) before the flood -- the pod's reply never confirmed it" >&2
  exit 1
}
cap_ports+=("$CAP_UDP_HELD_CLIENT_PORT")
echo "before flood: held client ports ${cap_ports[*]}; FLOW_TABLE=$(map_entry_count "$PIN_DIR/FLOW_TABLE")/${CAP_TABLE_ENTRIES} entries"

cap_pending_before=$(map_entry_count "$PIN_DIR/FWD_PENDING")
# The client's kernel would complete every handshake; dropping the SYN-ACKs is what a
# source that never answers (or a spoofed one) looks like to beep.
ip netns exec smoke-client iptables -I INPUT -p tcp --sport "$CAP_FRONT_PORT" -j DROP
ip netns exec smoke-client bash -c "
  for i in \$(seq 1 $CAP_TCP_CONNECTIONS); do
    timeout 4 bash -c 'exec 3<>/dev/tcp/${FRONT_IP}/${CAP_FRONT_PORT}' >/dev/null 2>&1 &
    sleep 0.02
  done
"
# Every attempt must be parked in SYN_SENT (SYN out, SYN-ACK dropped) before
# the abort; aborting from SYN_SENT sends nothing, whereas letting the 4s
# timeouts run past the DROP rule's removal would complete retransmitted handshakes.
cap_syns_parked() { [ "$(ip netns exec smoke-client ss -tnH state syn-sent "( dport = :${CAP_FRONT_PORT} )" | wc -l)" -ge "$CAP_TCP_CONNECTIONS" ]; }
poll_until 5 cap_syns_parked || true
pkill -f "bash -c exec 3<>/dev/tcp/${FRONT_IP}/${CAP_FRONT_PORT}" 2>/dev/null || true
ip netns exec smoke-client bash -c "
  for i in \$(seq 1 $CAP_UDP_DATAGRAMS); do
    exec 3>/dev/udp/${FRONT_IP}/${CAP_UDP_FRONT_PORT}
    printf x >&3
    sleep 0.01
  done
"
ip netns exec smoke-client iptables -D INPUT -p tcp --sport "$CAP_FRONT_PORT" -j DROP
cap_pending_after=$(map_entry_count "$PIN_DIR/FWD_PENDING")
echo "after flood: FLOW_TABLE=$(map_entry_count "$PIN_DIR/FLOW_TABLE")/${CAP_TABLE_ENTRIES} entries, FWD_PENDING $cap_pending_before -> $cap_pending_after"
[ -n "$cap_pending_after" ] && [ "$cap_pending_after" -ge "$((cap_pending_before + CAP_UDP_DATAGRAMS / 2))" ] || {
  echo "FAIL: FWD_PENDING grew only $cap_pending_before -> $cap_pending_after across ${CAP_UDP_DATAGRAMS} UDP datagrams from distinct source ports -- the flood never reached the fronts, so this run proves nothing" >&2
  exit 1
}

for idx in 1 2 3 4; do
  cap_port="${cap_ports[$((idx - 1))]}"
  cap_rows_present "$cap_port" || {
    echo "FAIL: held connection $idx (client port $cap_port) lost its FLOW_TABLE row after ~$((CAP_TCP_CONNECTIONS + CAP_UDP_DATAGRAMS)) unconfirmed flows hit a ${CAP_TABLE_ENTRIES}-entry table -- unconfirmed flows must not evict established ones" >&2
    exit 1
  }
  cap_pod_says "$idx" "post-$idx" || {
    echo "FAIL: the pod's reply on held connection $idx (client port $cap_port) never reached the client after the flood -- its reverse row was lost, so the reply left with the pod IP as source" >&2
    exit 1
  }
done
echo "TABLE-CAPACITY: PASS (3 held TCP connections and 1 held UDP flow kept their Forward+Reverse rows and still received pod replies after $CAP_TCP_CONNECTIONS never-completed TCP connections and $CAP_UDP_DATAGRAMS UDP datagrams hit a ${CAP_TABLE_ENTRIES}-entry FLOW_TABLE; FWD_PENDING $cap_pending_before -> $cap_pending_after)"

echo "==> table full: ordinary completed connections fill the ${CAP_TABLE_ENTRIES}-entry FLOW_TABLE; a further new flow is refused, established ones keep working, closed ones free their slots"
full_started=$SECONDS
# One slot of the per-CPU FRONT_MISSES array, summed over CPUs. Values dump as
# 8 little-endian "0xXX" byte tokens.
front_misses_slot() { # <slot>
  bpftool map dump pinned "$PIN_DIR/FRONT_MISSES" --json 2>/dev/null | jq --argjson slot "$1" '
    def hexb: ascii_downcase | ltrimstr("0x") | explode | map(if . >= 97 then . - 87 else . - 48 end) | .[0] * 16 + .[1];
    [ .[] | select((.key | if type == "array" then (map(hexb) | .[0]) else . end) == $slot)
      | .values[].value
      | if type == "array" then (map(hexb) | to_entries | map(.value * pow(256; .key)) | add) else . end
    ] | add // 0' 2>/dev/null || echo ""
}
# `flow_table_full_refused`: slot 1.
flow_table_refused() { front_misses_slot 1; }
FULL_HOLD_MAX=40
FULL_UDP_DATAGRAMS=30
pkill -f "nc -l ${POD_IP} ${CAP_TARGET_PORT}" 2>/dev/null || true
wait_for_port_free "$CAP_TARGET_PORT" 5 "$POD_IP"
# A pod that greets every accepted connection, so a connection whose final
# handshake ACK beep dropped (the pod never sees it) gets no greeting.
nohup socat "TCP-LISTEN:${CAP_TARGET_PORT},bind=${POD_IP},fork,reuseaddr" "SYSTEM:echo FULLLEG-banner; exec cat" >/dev/null 2>&1 &
disown
wait_for_listener "$CAP_TARGET_PORT" 5 "$POD_IP"
nohup socat "UDP4-RECVFROM:${CAP_UDP_TARGET_PORT},bind=${POD_IP},fork" "SYSTEM:exec cat # FULLLEG" >/dev/null 2>&1 &
disown
wait_for_listener "$CAP_UDP_TARGET_PORT" 5 "$POD_IP"

full_rows_before=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
full_refused_before=$(flow_table_refused)
[ -n "$full_refused_before" ] || {
  echo "FAIL: could not read the flow_table_full_refused counter (FRONT_MISSES slot 1) -- the table-full leg cannot observe a refusal" >&2
  exit 1
}
full_ok=0
full_refused_conn=0
for i in $(seq 1 "$FULL_HOLD_MAX"); do
  full_out="/tmp/beep-smoke-full-out-$i"
  rm -f "$full_out"
  nohup ip netns exec smoke-client bash -c "exec 3<>/dev/tcp/${FRONT_IP}/${CAP_FRONT_PORT}; read -t 3 -u 3 line; echo \"\$line\" > ${full_out}; exec sleep 101" >/dev/null 2>&1 &
  disown
  for _ in $(seq 1 300); do
    [ -e "$full_out" ] && break
    sleep 0.02
  done
  if grep -q FULLLEG-banner "$full_out" 2>/dev/null; then
    full_ok=$((full_ok + 1))
  else
    full_refused_conn=$i
    break
  fi
done
echo "table full: $full_ok completed connections held (table ${full_rows_before} -> $(map_entry_count "$PIN_DIR/FLOW_TABLE")/${CAP_TABLE_ENTRIES} rows); first connection without a greeting: ${full_refused_conn:-none}"
[ "$full_ok" -ge 10 ] || {
  echo "FAIL: only $full_ok connections completed before one failed -- harness problem, not a datapath result" >&2
  exit 1
}
[ "$full_refused_conn" != 0 ] || {
  echo "FAIL: all $FULL_HOLD_MAX connections completed against a ${CAP_TABLE_ENTRIES}-entry FLOW_TABLE -- a full table must refuse a new flow, not make room by evicting established ones" >&2
  exit 1
}
full_rows=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
[ -n "$full_rows" ] && [ "$full_rows" -ge "$((CAP_TABLE_ENTRIES - 2))" ] || {
  echo "FAIL: the connection was refused with FLOW_TABLE at ${full_rows}/${CAP_TABLE_ENTRIES} rows -- it was not refused for being full" >&2
  exit 1
}
full_refused_tcp=$(flow_table_refused)
[ "$full_refused_tcp" -gt "$full_refused_before" ] || {
  echo "FAIL: the refused connection did not advance flow_table_full_refused ($full_refused_before -> $full_refused_tcp)" >&2
  exit 1
}
for idx in 1 2 3 4; do
  cap_port="${cap_ports[$((idx - 1))]}"
  cap_rows_present "$cap_port" || {
    echo "FAIL: held connection $idx (client port $cap_port) lost its FLOW_TABLE row once the table filled -- a full table must refuse new flows, not evict established ones" >&2
    exit 1
  }
  cap_pod_says "$idx" "full-$idx" || {
    echo "FAIL: the pod's reply on held connection $idx (client port $cap_port) never reached the client once the table filled" >&2
    exit 1
  }
done

# A replying UDP pod confirms every flow it answers: against an evicting table
# this flushed the held flows; against a full non-evicting one the replies are
# refused and the held flows are untouched.
ip netns exec smoke-client bash -c "
  for i in \$(seq 1 $FULL_UDP_DATAGRAMS); do
    exec 3>/dev/udp/${FRONT_IP}/${CAP_UDP_FRONT_PORT}
    printf x >&3
    sleep 0.05
  done
"
full_udp_refusals_counted() { [ "$(flow_table_refused)" -ge "$((full_refused_tcp + FULL_UDP_DATAGRAMS))" ]; }
poll_until 2 full_udp_refusals_counted || true
full_refused_udp=$(flow_table_refused)
[ "$full_refused_udp" -gt "$full_refused_tcp" ] || {
  echo "FAIL: $FULL_UDP_DATAGRAMS datagrams from distinct client ports to a replying UDP pod did not advance flow_table_full_refused ($full_refused_tcp -> $full_refused_udp) -- the replies were not refused by the full table" >&2
  exit 1
}
for idx in 1 2 3 4; do
  cap_port="${cap_ports[$((idx - 1))]}"
  cap_rows_present "$cap_port" || {
    echo "FAIL: held connection $idx (client port $cap_port) lost its FLOW_TABLE row to a replying UDP pod's flows -- established flows must survive a full table" >&2
    exit 1
  }
  cap_pod_says "$idx" "udp-$idx" || {
    echo "FAIL: the pod's reply on held connection $idx (client port $cap_port) never reached the client after the replying-UDP burst" >&2
    exit 1
  }
done

# Close every filler connection: both FINs mark their rows closed, and the
# closed-row sweep (two passes CLOSED_TCP_TIMEOUT apart, as the controller runs
# it) must free the slots.
pkill -f "sleep 101" 2>/dev/null || true
full_filler_conns_gone() {
  [ -z "$(ss -tnH state established "( sport = :${CAP_TARGET_PORT} )")" ] &&
    [ -z "$(ip netns exec smoke-client ss -tnH state established "( dport = :${CAP_FRONT_PORT} )")" ]
}
poll_until 5 full_filler_conns_gone || true
full_closed_rows=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
# The sweep reclaims a row on the second pass that sees it closed; the pass
# spacing is wall-clock only, not part of the condition under test.
"$BIN" sweep-closed --pin-dir "$PIN_DIR" --interval-secs 1 2>&1 | tee "$LOADER_LOG.sweep-closed"
full_rows_after=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
[ -n "$full_rows_after" ] && [ "$full_rows_after" -le "$((full_rows_before + 2))" ] || {
  echo "FAIL: FLOW_TABLE held $full_closed_rows rows after the filler connections closed and ${full_rows_after} after two closed-row sweep passes, expected at most $((full_rows_before + 2)) -- closed connections must free their slots within the closed-row timeout" >&2
  exit 1
}
for idx in 1 2 3 4; do
  cap_port="${cap_ports[$((idx - 1))]}"
  cap_rows_present "$cap_port" || {
    echo "FAIL: the closed-row sweep deleted the row of held connection $idx (client port $cap_port), which never closed" >&2
    exit 1
  }
done
full_after_out="/tmp/beep-smoke-full-out-after"
rm -f "$full_after_out"
ip netns exec smoke-client bash -c "exec 3<>/dev/tcp/${FRONT_IP}/${CAP_FRONT_PORT}; read -t 3 -u 3 line; echo \"\$line\" > ${full_after_out}"
grep -q FULLLEG-banner "$full_after_out" 2>/dev/null || {
  echo "FAIL: a new connection was still refused after the closed rows were swept (${full_rows_after}/${CAP_TABLE_ENTRIES} rows)" >&2
  exit 1
}
echo "TABLE-FULL: PASS in $((SECONDS - full_started))s ($full_ok completed connections filled the ${CAP_TABLE_ENTRIES}-entry table to ${full_rows}; connection $full_refused_conn was refused (flow_table_full_refused $full_refused_before -> $full_refused_tcp), a replying UDP pod's flows were refused too (-> $full_refused_udp), the 3 held TCP connections and the held UDP flow kept their rows and replies; closed connections freed the table to $full_rows_after rows and a new connection then completed)"
pkill -f "FULLLEG" 2>/dev/null || true

pkill -f "nc ${FRONT_IP} ${FRONT_PORT}" 2>/dev/null || true
pkill -f "nc ${FRONT_IP} ${FRONT_PORT2}" 2>/dev/null || true
pkill -f "nc ${UPLINK2_FRONT_IP} ${UPLINK2_FRONT_PORT}" 2>/dev/null || true
pkill -f "nc -l -N ${POD_IP} ${TARGET_PORT}" 2>/dev/null || true
pkill -f "nc -l -N ${POD_IP} ${TARGET_PORT2}" 2>/dev/null || true
pkill -f "nc -l -N ${POD_IP} ${UPLINK2_TARGET_PORT}" 2>/dev/null || true
pkill -f "nc -l ${POD_IP} ${CAP_TARGET_PORT}" 2>/dev/null || true
pkill -f "nc -u -p ${CAP_UDP_HELD_CLIENT_PORT} " 2>/dev/null || true
pkill -f "nc -u -l ${POD_IP} ${CAP_UDP_HELD_TARGET_PORT}" 2>/dev/null || true
wait_for_port_free "$TARGET_PORT" 5 "$POD_IP"
wait_for_port_free "$TARGET_PORT2" 5 "$POD_IP"
wait_for_port_free "$UPLINK2_TARGET_PORT" 5 "$POD_IP"
rm -f /tmp/beep-smoke-cap-*
stop_loader
start_loader "$LOADER_LOG.capacity-restore"
wait_for_attach "$LOADER_LOG.capacity-restore"
sleep 1

echo "==> establishing a flow to hold open across a loader restart (a DaemonSet rollout/eviction/OOM kill must not silently drop an established connection)"
# The backend sends chunk 1, then blocks on a single `read` from a second
# fifo instead of polling a marker file -- chunk 2 only goes out once THIS
# script has independently confirmed (via bpftool, kernel truth rather than
# nc's own stdio buffering) that the restart completed, so there's no
# guessed delay to race against. A busy-poll loop here was found to spin up
# a fresh `sleep` subprocess every 100ms for the whole test's duration,
# racing this script's own foreground bpftool/jq pipelines for SIGCHLD and
# intermittently wedging bash in `wait()` (reproduced live: parked
# indefinitely with `do_wait` as the sole wchan and no runnable children) --
# a single blocking read has no such steady-state forking.
# No further forward-direction traffic occurs while it waits (client has
# nothing to ACK until chunk 2 arrives), so the restart can only be masked
# by FLOW_TABLE surviving it, not by a fresh forward packet re-populating it.
#
# Baseline captured BEFORE the fixture below starts, not a bare ">0" gate
# after: FLOW_TABLE already holds the three earlier round trips' forward-
# and reverse-tagged entries, so this flow's own arrival must be seen as an
# INCREASE of (at least) 2 -- one forward-tagged entry from its return-leg
# promotion, one reverse-tagged entry from the backend's forward-decap --
# over that pre-existing count. Capturing it any later races the fixture:
# on a fast local VM the handshake below can complete (and both tags land)
# before this script gets back around to reading FLOW_TABLE, which would
# silently fold the very entries this check is waiting for into the
# "baseline" and make the +2 threshold unreachable.
flow_baseline=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
rm -f "$RESTART_FIFO" "$RESTART_SIGNAL_FIFO"
mkfifo "$RESTART_FIFO" "$RESTART_SIGNAL_FIFO"
nohup nc -l -N "$POD_IP" "$TARGET_PORT" < "$RESTART_FIFO" >"$RESTART_BACKEND_LOG" 2>&1 &
disown
( printf '%s' "$RESTART_CHUNK1"; read -r _ < "$RESTART_SIGNAL_FIFO"; printf '%s' "$RESTART_CHUNK2" ) > "$RESTART_FIFO" &
disown
wait_for_listener "$TARGET_PORT" 5 "$POD_IP"

ip netns exec smoke-client bash -c "timeout 30 nc ${FRONT_IP} ${FRONT_PORT} > ${RESTART_CLIENT_OUT}" &
# Not disowned: `wait` on a disowned pid returns 0 immediately without
# waiting, which would read the body below before chunk 2 has been delivered.
restart_client_pid=$!

for _ in $(seq 1 30); do
  fwd_before=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
  [ -n "$fwd_before" ] && [ "$fwd_before" -ge "$((flow_baseline + 2))" ] && break
  sleep 0.2
done
[ -n "$fwd_before" ] && [ "$fwd_before" -ge "$((flow_baseline + 2))" ] || {
  echo "FAIL: FLOW_TABLE (pinned at $PIN_DIR/FLOW_TABLE) never gained both a forward- and reverse-tagged entry for the restart-preservation flow within 6s (baseline $flow_baseline, saw $fwd_before) -- its handshake's return leg should have promoted the forward entry, and the backend's decap should have written the reverse entry, well before this timeout" >&2
  exit 1
}
echo "conntrack before restart: FLOW_TABLE=$fwd_before entries (baseline $flow_baseline)"

echo "==> restarting the loader against the same --pin-dir (simulates a DaemonSet image rollout/eviction/OOM kill)"
stop_loader
start_loader "$RESTART_LOADER_LOG"
wait_for_attach "$RESTART_LOADER_LOG"
echo "RESTART VERIFIER-ACCEPT: PASS"

fwd_after=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
# Non-decreasing, not exact equality: an already-established flow's forward
# packets (e.g. a delayed TCP ACK) skip the FLOW_TABLE forward-tagged write
# entirely (admission control only writes it via return-leg promotion), but
# other legitimate traffic landing during the restart window can still mint
# a fresh entry for an unrelated flow -- observed live, harmlessly, on a
# correctly-fixed loader. What must never happen is entries LOST, especially
# a reset to zero, which is exactly what an unpinned restart does.
[ "$fwd_after" -ge "$fwd_before" ] || {
  echo "FAIL: conntrack entries did not survive the loader restart -- FLOW_TABLE ${fwd_before}->${fwd_after}. A restart must reuse the pinned maps, not swap in an empty set that silently drops every established flow." >&2
  exit 1
}
echo "RESTART MAP PRESERVATION: PASS (FLOW_TABLE=$fwd_after entries, unchanged or grown across the restart)"

# Only now does the backend send chunk 2 -- strictly after the restart is
# confirmed complete, so the second chunk's return leg genuinely exercises
# the NEW loader instance's programs, not a lucky timing window.
release_restart_signal

wait "$restart_client_pid" || true
kill -0 "$restart_client_pid" 2>/dev/null && {
  echo "FAIL: restart client (pid $restart_client_pid) still running after wait -- the body below would be read before the flow finished" >&2
  exit 1
}
restart_body="$(cat "$RESTART_CLIENT_OUT" 2>/dev/null || true)"
[ "$restart_body" = "${RESTART_CHUNK1}${RESTART_CHUNK2}" ] || {
  echo "FAIL: the flow held open across the loader restart stopped routing -- expected '${RESTART_CHUNK1}${RESTART_CHUNK2}', got '$restart_body'. Lost conntrack means the return leg is dropped/misrouted, even though the connection never closed." >&2
  exit 1
}
echo "RESTART FLOW CONTINUITY: PASS (client received both chunks across the loader restart: '$restart_body')"

echo "==> cap-change restart: an established front flow must survive a loader restart that recreates the front maps (changed --max-fronts), with nothing repopulating them before attach"
# Ingress passes a FRONT_META miss to the host, so a recreated-empty front map
# resets every established front flow until a controller reconciles. A
# fixture-less loader never repopulates the maps, so only the loader's own
# snapshot/restore can keep the flow alive. Data is sent AFTER the restart:
# the forward leg is the one that looks the front up.
CAPCHG_PING_BEFORE="capchg-ping-before"
CAPCHG_PING_AFTER="capchg-ping-after"
CAPCHG_CLIENT_FIFO="/tmp/beep-smoke-capchg-client-fifo"
CAPCHG_BACKEND_LOG="/tmp/beep-smoke-capchg-backend.log"
CAPCHG_LOADER_LOG="/tmp/beep-smoke-loader-capchg.log"
rm -f "$CAPCHG_CLIENT_FIFO" "$CAPCHG_BACKEND_LOG"
mkfifo "$CAPCHG_CLIENT_FIFO"
wait_for_port_free "$TARGET_PORT" 5 "$POD_IP"
nohup nc -l -N "$POD_IP" "$TARGET_PORT" < <(sleep 40) >"$CAPCHG_BACKEND_LOG" 2>&1 &
disown
wait_for_listener "$TARGET_PORT" 5 "$POD_IP"
( printf '%s' "$CAPCHG_PING_BEFORE"; read -r _ < "$RESTART_SIGNAL_FIFO"; printf '%s' "$CAPCHG_PING_AFTER"; sleep 10 ) > "$CAPCHG_CLIENT_FIFO" &
disown
ip netns exec smoke-client bash -c "timeout 35 nc ${FRONT_IP} ${FRONT_PORT} < ${CAPCHG_CLIENT_FIFO} > /dev/null" &
capchg_client_pid=$!
disown

capchg_backend_has() { grep -q "$1" "$CAPCHG_BACKEND_LOG" 2>/dev/null; }
for _ in $(seq 1 30); do
  capchg_backend_has "$CAPCHG_PING_BEFORE" && break
  sleep 0.2
done
capchg_backend_has "$CAPCHG_PING_BEFORE" || {
  echo "FAIL: the cap-change flow never reached the backend before the restart (backend log: $(cat "$CAPCHG_BACKEND_LOG" 2>/dev/null))" >&2
  exit 1
}
capchg_fronts_before=$(map_entry_count "$PIN_DIR/FRONT_META")

stop_loader
nohup "$BIN" \
  --uplink-iface smoke-veth0 --uplink-iface "$UPLINK2_IFACE" --geneve-iface geneve0 \
  --pin-dir "$PIN_DIR" \
  --pod-cidr "$POD_CIDR" --node-ip "$FRONT_IP" \
  --max-fronts 512 \
  >"$CAPCHG_LOADER_LOG" 2>&1 &
loader_pid=$!
disown
wait_for_attach "$CAPCHG_LOADER_LOG"

capchg_fronts_after=$(map_entry_count "$PIN_DIR/FRONT_META")
[ "$capchg_fronts_after" = "$capchg_fronts_before" ] && [ "$capchg_fronts_after" -gt 0 ] || {
  echo "FAIL: FRONT_META held $capchg_fronts_before fronts before a recreating restart and $capchg_fronts_after after, with no fixture to refill it -- established front flows would pass to the host until a controller reconciles. Loader log:" >&2
  cat "$CAPCHG_LOADER_LOG" >&2
  exit 1
}
release_restart_signal
for _ in $(seq 1 30); do
  capchg_backend_has "$CAPCHG_PING_AFTER" && break
  sleep 0.2
done
capchg_backend_has "$CAPCHG_PING_AFTER" || {
  echo "FAIL: the established flow broke across a cap-change loader restart -- data sent after it never reached the backend (backend log: $(cat "$CAPCHG_BACKEND_LOG" 2>/dev/null)). Loader log:" >&2
  cat "$CAPCHG_LOADER_LOG" >&2
  exit 1
}
echo "CAP-CHANGE RESTART FLOW CONTINUITY: PASS (FRONT_META kept $capchg_fronts_after fronts across a recreating restart; the held flow still delivered '$CAPCHG_PING_AFTER')"
kill "$capchg_client_pid" 2>/dev/null || true

echo "==> crash-safe migration: a loader that dies after unpinning the old front maps and before restoring them must not lose the entries"
# The fault hook aborts after the new maps exist and before the restore. Without
# the _migrating pin the next start finds matching, empty maps and keeps them.
CRASH_LOADER_LOG="/tmp/beep-smoke-loader-crash.log"
CRASH_RECOVER_LOG="/tmp/beep-smoke-loader-crash-recover.log"
stop_loader
crash_fronts_before=$(map_entry_count "$PIN_DIR/FRONT_META")
[ "$crash_fronts_before" -gt 0 ] || {
  echo "FAIL: FRONT_META is empty before the crash-safe migration stage; nothing to protect" >&2
  exit 1
}
if timeout 30 env BEEP_FAULT_ABORT_BEFORE_RESTORE=1 "$BIN" \
  --uplink-iface smoke-veth0 --uplink-iface "$UPLINK2_IFACE" --geneve-iface geneve0 \
  --pin-dir "$PIN_DIR" \
  --pod-cidr "$POD_CIDR" --node-ip "$FRONT_IP" \
  --max-fronts 1024 \
  >"$CRASH_LOADER_LOG" 2>&1; then
  echo "FAIL: the loader survived the injected pre-restore fault. Loader log:" >&2
  cat "$CRASH_LOADER_LOG" >&2
  exit 1
fi
grep -q "BEEP_FAULT_ABORT_BEFORE_RESTORE" "$CRASH_LOADER_LOG" || {
  echo "FAIL: the loader exited without hitting the injected fault (timeout or another error; if the log has no BEEP_FAULT line, the loader was probably built without --features fault-hooks). Loader log:" >&2
  cat "$CRASH_LOADER_LOG" >&2
  exit 1
}
[ -e "$PIN_DIR/FRONT_META_migrating" ] || {
  echo "FAIL: no FRONT_META_migrating pin after the crash; the old entries are only in the dead loader's memory" >&2
  exit 1
}
nohup "$BIN" \
  --uplink-iface smoke-veth0 --uplink-iface "$UPLINK2_IFACE" --geneve-iface geneve0 \
  --pin-dir "$PIN_DIR" \
  --pod-cidr "$POD_CIDR" --node-ip "$FRONT_IP" \
  --max-fronts 1024 \
  >"$CRASH_RECOVER_LOG" 2>&1 &
loader_pid=$!
disown
wait_for_attach "$CRASH_RECOVER_LOG"
crash_fronts_after=$(map_entry_count "$PIN_DIR/FRONT_META")
[ "$crash_fronts_after" = "$crash_fronts_before" ] || {
  echo "FAIL: FRONT_META held $crash_fronts_before fronts before the crashed migration and $crash_fronts_after after the recovery restart. Loader log:" >&2
  cat "$CRASH_RECOVER_LOG" >&2
  exit 1
}
[ ! -e "$PIN_DIR/FRONT_META_migrating" ] && [ ! -e "$PIN_DIR/FRONT_ENDPOINTS_migrating" ] || {
  echo "FAIL: a _migrating pin outlived a successful restore" >&2
  exit 1
}
echo "CRASH-SAFE MIGRATION: PASS (FRONT_META recovered $crash_fronts_after fronts after a loader crash between unpin and restore)"

echo "==> restarting the loader with the standard fixtures and default caps (migrates back, refills fixtures)"
stop_loader
start_loader "$LOADER_LOG.capchg-restore"
wait_for_attach "$LOADER_LOG.capchg-restore"

echo "==> selective conntrack eviction: establishing a flow on a DEDICATED front to evict"
# A front of its own (EVICT_FRONT_PORT/EVICT_TARGET_PORT), not reused from the
# round trips above, so this section's before/after assertions aren't
# confounded by conntrack rows those other flows already wrote for POD_IP.
printf 'HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nEVICT1' > "$EVICT_RESPONSE_FILE"
nohup nc -l -N "$POD_IP" "$EVICT_TARGET_PORT" < "$EVICT_RESPONSE_FILE" >"$EVICT_BACKEND_LOG" 2>&1 &
disown
wait_for_listener "$EVICT_TARGET_PORT" 5 "$POD_IP"
evict_body=$(ip netns exec smoke-client curl -sS -m 5 "http://${FRONT_IP}:${EVICT_FRONT_PORT}/")
[ "$evict_body" = "EVICT1" ] || {
  echo "FAIL: expected response body 'EVICT1' from the dedicated eviction-test front, got: $evict_body" >&2
  exit 1
}
echo "EVICTION-FIXTURE ROUND-TRIP: PASS (established FWD_PENDING/promoted FLOW_TABLE forward+reverse state for pod ${POD_IP})"

echo "==> running the hidden 'beep evict-pod' one-shot for pod ${POD_IP}"
"$BIN" evict-pod --pin-dir "$PIN_DIR" "$POD_IP" || {
  echo "FAIL: 'beep evict-pod ${POD_IP}' exited nonzero" >&2
  exit 1
}

pod_targets_has_pod "$POD_IP" && {
  echo "FAIL: POD_TARGETS still contains an entry for evicted pod ${POD_IP}" >&2
  exit 1
}
echo "EVICTION ASSERTION 1/2 (POD_TARGETS): PASS (no entry for evicted pod ${POD_IP})"

fwd_pending_has_pod "$POD_IP" && {
  echo "FAIL: FWD_PENDING still has a row for evicted pod ${POD_IP} -- a departed pod's pre-promotion forward entry survived the sweep and could still be promoted into FLOW_TABLE by a later packet" >&2
  exit 1
}
flow_table_has_pod "$POD_IP" && {
  echo "FAIL: FLOW_TABLE still has a row (Forward-tagged value or Reverse/PortMemo-tagged key) for evicted pod ${POD_IP} -- the sweep left stale conntrack state that could misroute a future flow reusing this pod IP" >&2
  exit 1
}
echo "EVICTION ASSERTION 2/2 (FWD_PENDING + FLOW_TABLE): PASS (zero rows decode to evicted pod ${POD_IP} across all three roles: Forward/Reverse/PortMemo)"

echo "==> restarting the loader with a REPLACEMENT pod at the same front and confirming the sweep didn't wedge it"
EVICT_FRONT_POD_IP="$REPLACEMENT_POD_IP"
stop_loader
start_loader "$EVICT_LOADER_LOG_REPLACEMENT"
wait_for_attach "$EVICT_LOADER_LOG_REPLACEMENT"
printf 'HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nREPLACEMENT' > "$REPLACEMENT_RESPONSE_FILE"
nohup nc -l -N "$REPLACEMENT_POD_IP" "$EVICT_TARGET_PORT" < "$REPLACEMENT_RESPONSE_FILE" >"$REPLACEMENT_BACKEND_LOG" 2>&1 &
disown
wait_for_listener "$EVICT_TARGET_PORT" 5 "$REPLACEMENT_POD_IP"
replacement_body=$(ip netns exec smoke-client curl -sS -m 5 "http://${FRONT_IP}:${EVICT_FRONT_PORT}/")
[ "$replacement_body" = "REPLACEMENT" ] || {
  echo "FAIL: expected response body 'REPLACEMENT' after re-pointing the front at a new backend pod, got: $replacement_body -- the eviction sweep must not wedge the front against a replacement endpoint" >&2
  exit 1
}
echo "REPLACEMENT-POD ROUND-TRIP: PASS (front now correctly reaches the replacement pod ${REPLACEMENT_POD_IP})"

echo "==> restarting the loader again, reusing the ORIGINAL (evicted) pod IP, and confirming the fresh flow isn't a resurrected stale one"
EVICT_FRONT_POD_IP="$POD_IP"
stop_loader
start_loader "$EVICT_LOADER_LOG_REUSE"
wait_for_attach "$EVICT_LOADER_LOG_REUSE"
# A cleanly closed connection's rows are marked closed, so the row is checked
# while the response is still pending.
wait_for_port_free "$EVICT_TARGET_PORT" 5 "$POD_IP"
{ printf 'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n'; sleep 4; printf 'REUSE'; } \
  | nohup nc -l -N "$POD_IP" "$EVICT_TARGET_PORT" >"$REUSE_BACKEND_LOG" 2>&1 &
disown
wait_for_listener "$EVICT_TARGET_PORT" 5 "$POD_IP"
ip netns exec smoke-client curl -sS -m 15 "http://${FRONT_IP}:${EVICT_FRONT_PORT}/" > "$REUSE_RESPONSE_FILE" 2>&1 &
reuse_pid=$!
sleep 2
flow_table_has_pod "$POD_IP" || {
  echo "FAIL: FLOW_TABLE has no row decoding to pod ${POD_IP} while the reused-IP flow is live -- the flow can't have actually routed through beep-ebpf's conntrack path, so this isn't proving anything about pod-IP reuse" >&2
  exit 1
}
wait "$reuse_pid" || true
reuse_body=$(cat "$REUSE_RESPONSE_FILE")
[ "$reuse_body" = "REUSE" ] || {
  echo "FAIL: expected response body 'REUSE' from the reused pod IP, got: $reuse_body" >&2
  exit 1
}
echo "POD-IP-REUSE ROUND-TRIP: PASS (fresh flow through reused pod IP ${POD_IP} routes correctly; provably NOT a resurrected stale entry, since the EVICTION ASSERTION above already proved zero rows for this pod survived before this new flow was ever established)"

echo "==> pin steering: a flow held open while its front is re-pointed at another pod must keep reaching the pod that holds its state"
PIN_STEER_FIFO="/tmp/beep-smoke-pin-steer-fifo"
PIN_DRAIN_FIFO="/tmp/beep-smoke-pin-drain-fifo"
PIN_STEER_BACKEND_IN="/tmp/beep-smoke-pin-steer-backend.in"
PIN_STEER_MSG="PINMSG"
PIN_DRAIN_MSG="PINDRAIN"
PIN_DRAIN2_FIFO="/tmp/beep-smoke-pin-drain2-fifo"
PIN_DRAIN2_MSG="PINSWAP2"
rm -f "$PIN_STEER_FIFO" "$PIN_DRAIN_FIFO" "$PIN_DRAIN2_FIFO" "$PIN_STEER_BACKEND_IN"
mkfifo "$PIN_STEER_FIFO" "$PIN_DRAIN_FIFO" "$PIN_DRAIN2_FIFO"
pin_flows_before=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
wait_for_port_free "$EVICT_TARGET_PORT" 5 "$POD_IP"
nohup bash -c "sleep 60 | nc -l -N ${POD_IP} ${EVICT_TARGET_PORT} >${PIN_STEER_BACKEND_IN} 2>&1" >/dev/null 2>&1 &
disown
wait_for_listener "$EVICT_TARGET_PORT" 5 "$POD_IP"
nohup ip netns exec smoke-client bash -c "( read -r _ < ${PIN_STEER_FIFO}; printf '%s' ${PIN_STEER_MSG}; read -r _ < ${PIN_DRAIN_FIFO}; printf '%s' ${PIN_DRAIN_MSG}; read -r _ < ${PIN_DRAIN2_FIFO}; printf '%s' ${PIN_DRAIN2_MSG} ) | timeout 60 nc ${FRONT_IP} ${EVICT_FRONT_PORT} >/dev/null 2>&1" >/dev/null 2>&1 &
disown
for _ in $(seq 1 30); do
  pin_flows_now=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
  [ -n "$pin_flows_now" ] && [ "$pin_flows_now" -ge "$((pin_flows_before + 2))" ] && break
  sleep 0.2
done
[ -n "$pin_flows_now" ] && [ "$pin_flows_now" -ge "$((pin_flows_before + 2))" ] || {
  echo "FAIL: pin-steering flow never established in FLOW_TABLE (before $pin_flows_before, saw $pin_flows_now)" >&2
  exit 1
}
pin_want=$(pod_ip_v6_json_bytes "$POD_IP")
echo "FLOW_TABLE forward entries pinned to ${POD_IP} (bpftool):"
map_json "$PIN_DIR/FLOW_TABLE" | jq -c --argjson want "$pin_want" '.[] | select(.key[37] == "0x00" and .value[16:32] == $want)' | tail -n 2

PIN6_FIFO="/tmp/beep-smoke-pin6-fifo"
PIN6_BACKEND_IN="/tmp/beep-smoke-pin6-backend.in"
PIN6_MSG="PIN6MSG"
PEND_BACKEND_OUT="/tmp/beep-smoke-pend-backend.out"
rm -f "$PIN6_FIFO" "$PIN6_BACKEND_IN" "$PEND_BACKEND_OUT"
mkfifo "$PIN6_FIFO"
pin6_flows_before=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
nohup bash -c "sleep 60 | nc -6 -l -N ${POD6_A} ${PIN6_TARGET_PORT} >${PIN6_BACKEND_IN} 2>&1" >/dev/null 2>&1 &
disown
wait_for_listener "$PIN6_TARGET_PORT" 5 "$POD6_A"
nohup ip netns exec smoke-client bash -c "( read -r _ < ${PIN6_FIFO}; printf '%s' ${PIN6_MSG} ) | timeout 60 nc -6 ${FRONT_IP6} ${PIN6_FRONT_PORT} >/dev/null 2>&1" >/dev/null 2>&1 &
disown
for _ in $(seq 1 30); do
  pin6_flows_now=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
  [ -n "$pin6_flows_now" ] && [ "$pin6_flows_now" -ge "$((pin6_flows_before + 2))" ] && break
  sleep 0.2
done
[ -n "$pin6_flows_now" ] && [ "$pin6_flows_now" -ge "$((pin6_flows_before + 2))" ] || {
  echo "FAIL: v6 pin-steering flow never established in FLOW_TABLE (before $pin6_flows_before, saw $pin6_flows_now)" >&2
  exit 1
}

# One packet of a flow that can never be promoted: its backend node answers to
# nothing, so the flow stays FWD_PENDING-only.
pend_before=$(map_entry_count "$PIN_DIR/FWD_PENDING")
printf 'PENDPKT1' | ip netns exec smoke-client nc -u -q0 -p "$PEND_CLIENT_PORT" "$FRONT_IP" "$PEND_FRONT_PORT" 2>/dev/null || true
sleep 0.5
pend_after=$(map_entry_count "$PIN_DIR/FWD_PENDING")
[ -n "$pend_after" ] && [ "$pend_after" -gt "$pend_before" ] || {
  echo "FAIL: the pending-pin flow's first packet minted no FWD_PENDING entry ($pend_before -> $pend_after) -- the leg below would not exercise the pending branch" >&2
  exit 1
}

forward_rows_for_bytes() {
  map_json "$PIN_DIR/FLOW_TABLE" | jq --argjson want "$1" '[.[] | select(.key[37] == "0x00" and .value[16:32] == $want)] | length'
}
pin6_want='["0x20","0x01","0x0d","0xb8","0x00","0x06","0x00","0x00","0x00","0x00","0x00","0x00","0x00","0x00","0x00","0x53"]'
pin_v4_rows_before=$(forward_rows_for_bytes "$pin_want")
pin6_rows_before=$(forward_rows_for_bytes "$pin6_want")
echo "FLOW_TABLE forward rows pinned to ${POD6_A} (bpftool):"
map_json "$PIN_DIR/FLOW_TABLE" | jq -c --argjson want "$pin6_want" '.[] | select(.key[37] == "0x00" and .value[16:32] == $want)' | tail -n 2
[ "$pin6_rows_before" -ge 1 ] || {
  echo "FAIL: no forward-tagged FLOW_TABLE row pinned to ${POD6_A} -- the v6 flow's pin was never stored, so the v6 leg below proves nothing" >&2
  exit 1
}

EVICT_FRONT_POD_IP="$REPLACEMENT_POD_IP"
PIN6_FRONT_POD_IP="$POD6_B"
PEND_BACKEND_NODE_IP="$FRONT_IP"
stop_loader
start_loader "$EVICT_LOADER_LOG_REPLACEMENT"
wait_for_attach "$EVICT_LOADER_LOG_REPLACEMENT"
pin_v4_rows_after=$(forward_rows_for_bytes "$pin_want")
pin6_rows_after=$(forward_rows_for_bytes "$pin6_want")
echo "RESTART-EVICTION (log only): forward rows pinned to old pod ${POD_IP} ${pin_v4_rows_before} -> ${pin_v4_rows_after}; to old pod ${POD6_A} ${pin6_rows_before} -> ${pin6_rows_after}"
printf '\n' 1<>"$PIN_STEER_FIFO"
for _ in $(seq 1 25); do
  grep -q "$PIN_STEER_MSG" "$PIN_STEER_BACKEND_IN" 2>/dev/null && break
  sleep 0.2
done
grep -q "$PIN_STEER_MSG" "$PIN_STEER_BACKEND_IN" 2>/dev/null || {
  echo "FAIL: after the front was re-pointed at ${REPLACEMENT_POD_IP}, a packet of the established flow did not reach its pinned pod ${POD_IP} (backend received: '$(cat "$PIN_STEER_BACKEND_IN" 2>/dev/null)'). Ingress re-resolved the front instead of following the pin, so a live connection would land on a pod with no state for it." >&2
  exit 1
}
echo "PIN-STEERING (established): PASS (flow kept pod ${POD_IP} after its front was re-pointed at ${REPLACEMENT_POD_IP})"
printf 'HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nREPLACEMENT' > "$REPLACEMENT_RESPONSE_FILE"
wait_for_port_free "$EVICT_TARGET_PORT" 5 "$REPLACEMENT_POD_IP"
nohup nc -l -N "$REPLACEMENT_POD_IP" "$EVICT_TARGET_PORT" < "$REPLACEMENT_RESPONSE_FILE" >"$REPLACEMENT_BACKEND_LOG" 2>&1 &
disown
wait_for_listener "$EVICT_TARGET_PORT" 5 "$REPLACEMENT_POD_IP"
pin_new_body=$(ip netns exec smoke-client curl -sS -m 5 "http://${FRONT_IP}:${EVICT_FRONT_PORT}/")
[ "$pin_new_body" = "REPLACEMENT" ] || {
  echo "FAIL: a NEW flow after the re-point must reach ${REPLACEMENT_POD_IP}, got: $pin_new_body" >&2
  exit 1
}
echo "PIN-STEERING (new flow): PASS (a fresh flow followed the new endpoint ${REPLACEMENT_POD_IP})"

printf '\n' 1<>"$PIN6_FIFO"
for _ in $(seq 1 25); do
  grep -q "$PIN6_MSG" "$PIN6_BACKEND_IN" 2>/dev/null && break
  sleep 0.2
done
grep -q "$PIN6_MSG" "$PIN6_BACKEND_IN" 2>/dev/null || {
  echo "FAIL: after the v6 front was re-pointed at ${POD6_B}, a packet of the established v6 flow did not reach its pinned pod ${POD6_A} (backend received: '$(cat "$PIN6_BACKEND_IN" 2>/dev/null)'). The v6 ingress path re-resolved the front instead of following the pin." >&2
  exit 1
}
echo "PIN-STEERING (v6 established): PASS (v6 flow kept pod ${POD6_A} after its front was re-pointed at ${POD6_B})"
pkill -P "$(pgrep -f "sleep 60 \| nc -6 -l -N ${POD6_A} ${PIN6_TARGET_PORT}" | head -n1)" 2>/dev/null || true
pkill -f "sleep 60 \| nc -6 -l -N ${POD6_A} ${PIN6_TARGET_PORT}" 2>/dev/null || true
pkill -f "timeout 60 nc -6 ${FRONT_IP6} ${PIN6_FRONT_PORT}" 2>/dev/null || true
printf 'HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nREPLACEMENT6' > /tmp/beep-smoke-response-pin6.http
nohup nc -6 -l -N "$POD6_B" "$PIN6_TARGET_PORT" < /tmp/beep-smoke-response-pin6.http >/dev/null 2>&1 &
disown
wait_for_listener "$PIN6_TARGET_PORT" 5 "$POD6_B"
pin6_new_body=$(ip netns exec smoke-client curl -sS -g -m 5 "http://[${FRONT_IP6}]:${PIN6_FRONT_PORT}/")
[ "$pin6_new_body" = "REPLACEMENT6" ] || {
  echo "FAIL: a NEW v6 flow after the re-point must reach ${POD6_B}, got: $pin6_new_body -- without this the v6 pin check above could pass because the front was never re-pointed" >&2
  exit 1
}
echo "PIN-STEERING (v6 new flow): PASS (a fresh v6 flow followed the new endpoint ${POD6_B})"

nohup nc -u -l "$POD_IP" "$PEND_TARGET_PORT" >"$PEND_BACKEND_OUT" 2>&1 &
disown
wait_for_listener "$PEND_TARGET_PORT" 5 "$POD_IP"
printf 'PENDPKT2' | ip netns exec smoke-client nc -u -q0 -p "$PEND_CLIENT_PORT" "$FRONT_IP" "$PEND_FRONT_PORT" 2>/dev/null || true
sleep 1
! grep -q PENDPKT2 "$PEND_BACKEND_OUT" || {
  echo "FAIL: after the front was re-pointed at this node, a later packet of a still-FWD_PENDING flow reached the NEW endpoint instead of its pending-pinned backend node ${FLOOD_BACKEND_NODE_IP}. Re-resolving a pre-promotion flow could move it to a backend the first packet never reached." >&2
  exit 1
}
printf 'NEWFLOW' | ip netns exec smoke-client nc -u -q0 -p "$((PEND_CLIENT_PORT + 1))" "$FRONT_IP" "$PEND_FRONT_PORT" 2>/dev/null || true
poll_until 5 grep -q NEWFLOW "$PEND_BACKEND_OUT" 2>/dev/null || {
  echo "FAIL: a NEW flow to the re-pointed UDP front never reached the new endpoint (backend saw: '$(cat "$PEND_BACKEND_OUT" 2>/dev/null)') -- without this the pending-pin check above could pass because the front was never re-pointed" >&2
  exit 1
}
echo "PIN-STEERING (pending): PASS (a still-FWD_PENDING flow kept its original backend node after the re-point; a fresh flow reached the new endpoint)"

# Drain: the front's ready count drops to 0 (rolling update) while the pinned
# flow is still open. It must keep forwarding; only a NEW connection is silently dropped.
# Exercises the dataplane path directly: next generation, count 0, the previous
# generation's rows left in FRONT_ENDPOINTS. The controller does not yet write
# count 0 (it deletes FRONT_META for an empty set).
DRAIN_FRONT_KEY="0 0 0 0 0 0 0 0 0 0 255 255 $(echo "${FRONT_IP}" | tr . ' ') $((EVICT_FRONT_PORT >> 8)) $((EVICT_FRONT_PORT & 255)) 6 0"
drain_front_to_next_generation() {
  local gen_bytes gen
  gen_bytes=($(bpftool -j map lookup pinned "$PIN_DIR/FRONT_META" key $DRAIN_FRONT_KEY | jq -r '.value[0:4][]'))
  gen=$((gen_bytes[0] | gen_bytes[1] << 8 | gen_bytes[2] << 16 | gen_bytes[3] << 24))
  gen=$(((gen + 1) & 0xffffffff))
  bpftool map update pinned "$PIN_DIR/FRONT_META" key $DRAIN_FRONT_KEY value $((gen & 255)) $(((gen >> 8) & 255)) $(((gen >> 16) & 255)) $(((gen >> 24) & 255)) 0 0 0 0 0 0 0 0 || {
    echo "FAIL: could not zero the ready count of front ${FRONT_IP}:${EVICT_FRONT_PORT}" >&2
    exit 1
  }
}
drain_front_to_next_generation
printf '\n' 1<>"$PIN_DRAIN_FIFO"
for _ in $(seq 1 25); do
  grep -q "$PIN_DRAIN_MSG" "$PIN_STEER_BACKEND_IN" 2>/dev/null && break
  sleep 0.2
done
grep -q "$PIN_DRAIN_MSG" "$PIN_STEER_BACKEND_IN" 2>/dev/null || {
  echo "FAIL: after the front's ready count dropped to 0, a packet of the established flow did not reach its pinned pod ${POD_IP} (backend received: '$(cat "$PIN_STEER_BACKEND_IN" 2>/dev/null)'). A draining front must keep forwarding pinned flows; resetting them breaks live connections during a rolling update." >&2
  exit 1
}
echo "PIN-DRAIN (established): PASS (pinned flow kept forwarding with the front at count 0)"
drain_rc=0
ip netns exec smoke-client curl -sS -m 2 "http://${FRONT_IP}:${EVICT_FRONT_PORT}/" >/dev/null 2>&1 || drain_rc=$?
[ "$drain_rc" -eq 28 ] || {
  echo "FAIL: a NEW connection to the count-0 front must be silently dropped (curl rc 28), got rc=$drain_rc (7 = RST, 0/1/52 = reached a backend or the host)" >&2
  exit 1
}
echo "PIN-DRAIN (new flow): PASS (new connection timed out, rc=28)"
# A second swap at count 0: the controller deletes every non-live generation,
# so no endpoint row of the pinned flow's front survives. The backend must
# still deliver, because the target port travels in the Geneve option.
drain_front_to_next_generation
printf '\n' 1<>"$PIN_DRAIN2_FIFO"
for _ in $(seq 1 25); do
  grep -q "$PIN_DRAIN2_MSG" "$PIN_STEER_BACKEND_IN" 2>/dev/null && break
  sleep 0.2
done
grep -q "$PIN_DRAIN2_MSG" "$PIN_STEER_BACKEND_IN" 2>/dev/null || {
  echo "FAIL: after a second swap at count 0 left no endpoint rows for the front, a packet of the pinned flow did not reach ${POD_IP} (backend received: '$(cat "$PIN_STEER_BACKEND_IN" 2>/dev/null)'). Decap must take the target port from the forward Geneve option, not look the front up." >&2
  exit 1
}
echo "PIN-DRAIN (second swap): PASS (pinned flow kept forwarding with no endpoint rows left for its front)"
EVICT_FRONT_POD_IP="$POD_IP"
PIN6_FRONT_POD_IP="$POD6_A"
PEND_BACKEND_NODE_IP="$FLOOD_BACKEND_NODE_IP"
stop_loader
start_loader "$EVICT_LOADER_LOG_REUSE"
wait_for_attach "$EVICT_LOADER_LOG_REUSE"
pkill -f "nc -l -N ${POD_IP} ${EVICT_TARGET_PORT}" 2>/dev/null || true
rm -f "$PIN_STEER_FIFO" "$PIN_DRAIN_FIFO" "$PIN_DRAIN2_FIFO" "$PIN_STEER_BACKEND_IN" "$PIN6_FIFO" "$PIN6_BACKEND_IN" "$PEND_BACKEND_OUT"

echo "==> non-LB node egress: with this node's own address in POD_TARGETS (a hostNetwork backend), a fresh outbound connection from it must still leave the uplink"
# A hostNetwork backend's pod IP IS the node's address, so POD_TARGETS holds
# it; the node's own SSH/kubelet/apiserver connections then pass the hook-3
# source gate yet never have a Reverse FLOW_TABLE entry. Inserted directly
# (bpftool) rather than via --fixture so no other phase's state changes.
NODE_EGRESS_PORT="19200"
NODE_EGRESS_OUT="/tmp/beep-smoke-node-egress.out"
NODE_EGRESS_KEY="0 0 0 0 0 0 0 0 0 0 255 255 $(echo "${FRONT_IP}" | tr . ' ')"
bpftool map update pinned "$PIN_DIR/POD_TARGETS" key $NODE_EGRESS_KEY value 1 || {
  echo "FAIL: could not insert node address ${FRONT_IP} into POD_TARGETS (key bytes: $NODE_EGRESS_KEY)" >&2
  exit 1
}
rm -f "$NODE_EGRESS_OUT"
nohup ip netns exec smoke-client timeout 6 nc -l -N "$CLIENT_IP" "$NODE_EGRESS_PORT" >"$NODE_EGRESS_OUT" 2>&1 &
disown
wait_for_listener "$NODE_EGRESS_PORT" 5 "$CLIENT_IP" smoke-client
echo "node-egress-payload" | nc -s "$FRONT_IP" -w 3 "$CLIENT_IP" "$NODE_EGRESS_PORT" >/dev/null 2>&1 || true
poll_until 5 grep -q "node-egress-payload" "$NODE_EGRESS_OUT" || true
bpftool map delete pinned "$PIN_DIR/POD_TARGETS" key $NODE_EGRESS_KEY || true
grep -q "node-egress-payload" "$NODE_EGRESS_OUT" || {
  echo "FAIL: a fresh connection from the node's own address ${FRONT_IP} (present in POD_TARGETS like a hostNetwork backend) never reached ${CLIENT_IP}:${NODE_EGRESS_PORT} -- hook 3 must pass anything that is not a FLOW_TABLE reverse hit, otherwise the node's own SSH/kubelet egress dies on a hostNetwork-backend node" >&2
  exit 1
}
echo "NODE-EGRESS: PASS (fresh connection from ${FRONT_IP}, a POD_TARGETS member, passed hook 3 with no FLOW_TABLE reverse entry)"

echo "==> count-0 drop: an owned front with no ready backends must silently drop new flows (no RST, no ICMP, never the host stack)"
# Each owned front gets a FRONT_META row with count 0 (inserted directly, like
# the node-egress phase above) AND a live host listener on the same address:port.
# A pass-through would connect (TCP) or land in the UDP listener's file, and a
# reject would RST / send ICMP; only a silent drop leaves the client timing out
# with nothing on the wire and nothing delivered to the host.
FRONT_IP6_KEY="32 1 13 184 0 5 0 0 0 0 0 0 0 0 0 1"
FRONT_IP4_KEY="0 0 0 0 0 0 0 0 0 0 255 255 $(echo "${FRONT_IP}" | tr . ' ')"
DROP_TCP4_PORT=19300
DROP_UDP4_PORT=19301
DROP_TCP6_PORT=19302
DROP_UDP6_PORT=19303
CONTROL_TCP4_PORT=19304
CONTROL_TCP6_PORT=19305
DROP_CAPTURE="/tmp/beep-smoke-drop-capture.txt"
DROP_UDP4_RX="/tmp/beep-smoke-drop-udp4-rx.txt"
DROP_UDP6_RX="/tmp/beep-smoke-drop-udp6-rx.txt"
DROP_PROBE_SECS=2

# Prints the lines of a `tcpdump -vv` capture that answer a count-0 probe: a
# RST or SYN-ACK whose SOURCE port is a count-0 port, or any ICMP(v6)
# unreachable. The port is anchored as the source (`.1930N >`) because an
# unanchored match also hits digits inside timestamps/seq numbers, and NDP/MLD
# noise (router solicitations) never matches either alternative.
count0_wire_replies() { # <capture-file>
  grep -E "\.1930[0-3] > .*Flags \[(R|S\.)|unreachable" "$1" || true
}

set_front_count_zero() { # <key-ip-bytes> <port> <proto-number>
  bpftool map update pinned "$PIN_DIR/FRONT_META" key $1 $(($2 >> 8)) $(($2 & 255)) $3 0 value 0 0 0 0 0 0 0 0 0 0 0 0 || {
    echo "FAIL: could not insert a count-0 FRONT_META row (key ip bytes '$1', port $2)" >&2
    exit 1
  }
}
host_listener() { # <tcp|udp> <4|6> <addr> <port> [rx-file]
  if [ "$1" = tcp ]; then
    nohup timeout 40 bash -c "printf HOSTPASS | nc -$2 -l -N $3 $4" >/dev/null 2>&1 &
  else
    nohup timeout 40 nc -$2 -u -l "$3" "$4" >"$5" 2>/dev/null &
  fi
  disown
  wait_for_listener "$4" 5 "$3"
}
: >"$DROP_UDP4_RX"
: >"$DROP_UDP6_RX"
set_front_count_zero "$FRONT_IP4_KEY" "$DROP_TCP4_PORT" 6
set_front_count_zero "$FRONT_IP4_KEY" "$DROP_UDP4_PORT" 17
set_front_count_zero "$FRONT_IP6_KEY" "$DROP_TCP6_PORT" 6
set_front_count_zero "$FRONT_IP6_KEY" "$DROP_UDP6_PORT" 17
host_listener tcp 4 "$FRONT_IP" "$DROP_TCP4_PORT"
host_listener udp 4 "$FRONT_IP" "$DROP_UDP4_PORT" "$DROP_UDP4_RX"
host_listener tcp 6 "$FRONT_IP6" "$DROP_TCP6_PORT"
host_listener udp 6 "$FRONT_IP6" "$DROP_UDP6_PORT" "$DROP_UDP6_RX"
host_listener tcp 4 "$FRONT_IP" "$CONTROL_TCP4_PORT"
host_listener tcp 6 "$FRONT_IP6" "$CONTROL_TCP6_PORT"

DROP_CAPTURE_PID=""
if have_tcpdump "on-the-wire silence capture (client-side behaviour is still asserted)"; then
  ip netns exec smoke-client tcpdump -nn -l -vv -i smoke-veth1 >"$DROP_CAPTURE" 2>&1 &
  DROP_CAPTURE_PID=$!
  wait_tcpdump_listening "$DROP_CAPTURE"
fi

assert_tcp_dropped() { # <label> <curl-url> [curl-extra-arg]
  local rc=0
  ip netns exec smoke-client curl -sS -m "$DROP_PROBE_SECS" ${3:-} "$2" >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq 28 ] || {
    echo "FAIL: $1: expected the client to time out (curl rc 28) against a silently dropped count-0 front, got rc=$rc (rc 7 = beep answered with a RST; rc 0/1/52 = the packet passed to the host listener)" >&2
    exit 1
  }
  echo "DROP-TCP ($1): PASS (curl rc=28, timed out with no answer)"
}
assert_udp_dropped() { # <label> <addr> <port> <host-listener-rx-file>
  local out rc=0
  out=$(ip netns exec smoke-client timeout $((DROP_PROBE_SECS + 4)) bash -c 'exec 3<>"/dev/udp/$0/$1"; printf probe >&3; read -r -t "$2" -u 3 _' "$2" "$3" "$DROP_PROBE_SECS" 2>&1) || rc=$?
  case "$out" in
    *"Connection refused"*)
      echo "FAIL: $1: the UDP probe to the count-0 front ${2}:${3} got an ICMP port unreachable; a drop must be silent" >&2
      exit 1
      ;;
  esac
  [ "$rc" -gt 128 ] || {
    echo "FAIL: $1: expected the UDP probe to time out silently (read rc > 128), got rc=$rc, output '$out'" >&2
    exit 1
  }
  [ ! -s "$4" ] || {
    echo "FAIL: $1: the datagram reached the host listener on ${2}:${3}; a count-0 front must drop it before the host stack" >&2
    exit 1
  }
  echo "DROP-UDP ($1): PASS (read timed out, no ICMP, nothing reached the host listener)"
}
# Each probe is a fixed silence window that cannot be polled to success; the
# four use disjoint ports, fronts and rx files, so they run concurrently.
assert_tcp_dropped "v4" "http://${FRONT_IP}:${DROP_TCP4_PORT}/" &
drop_pids=($!)
assert_udp_dropped "v4" "$FRONT_IP" "$DROP_UDP4_PORT" "$DROP_UDP4_RX" &
drop_pids+=($!)
assert_tcp_dropped "v6" "http://[${FRONT_IP6}]:${DROP_TCP6_PORT}/" -g &
drop_pids+=($!)
assert_udp_dropped "v6" "$FRONT_IP6" "$DROP_UDP6_PORT" "$DROP_UDP6_RX" &
drop_pids+=($!)
for drop_pid in "${drop_pids[@]}"; do
  wait "$drop_pid" || exit 1
done

control4=$(ip netns exec smoke-client nc -w 3 "$FRONT_IP" "$CONTROL_TCP4_PORT" </dev/null 2>&1 || true)
control6=$(ip netns exec smoke-client nc -6 -w 3 "$FRONT_IP6" "$CONTROL_TCP6_PORT" </dev/null 2>&1 || true)
[ "$control4" = "HOSTPASS" ] && [ "$control6" = "HOSTPASS" ] || {
  echo "FAIL: a front beep does not own (no FRONT_META row) must still pass to the host stack; v4 got '$control4', v6 got '$control6', expected HOSTPASS" >&2
  exit 1
}
echo "DROP-CONTROL: PASS (non-owned fronts on v4 and v6 still reach the host listener)"

if [ -n "$DROP_CAPTURE_PID" ]; then
  sleep 0.5
  kill "$DROP_CAPTURE_PID" 2>/dev/null || true
  wait "$DROP_CAPTURE_PID" 2>/dev/null || true
  # The probes must be visible (else a dead capture would pass vacuously);
  # nothing from the node on the count-0 ports (the control ports legitimately
  # answer) may be a RST, a SYN-ACK or an ICMP(v6) unreachable. The client's
  # own packets are not judged.
  # Counted per family: retries from one family must not satisfy the other's bar.
  syn4_count=$(grep -cF "> ${FRONT_IP}.${DROP_TCP4_PORT}: Flags [S]," "$DROP_CAPTURE" || true)
  syn6_count=$(grep -cF "> ${FRONT_IP6}.${DROP_TCP6_PORT}: Flags [S]," "$DROP_CAPTURE" || true)
  if [ "$syn4_count" -lt 1 ] || [ "$syn6_count" -lt 1 ]; then
    echo "FAIL: capture saw $syn4_count v4 and $syn6_count v6 client SYN(s), expected at least 1 of each: the capture is not seeing the probes of every family" >&2
    cat "$DROP_CAPTURE" >&2
    exit 1
  fi
  replies=$(count0_wire_replies "$DROP_CAPTURE")
  if [ -n "$replies" ]; then
    echo "FAIL: the node answered a count-0 front on the wire; a silent drop must leave no RST, SYN-ACK or unreachable:" >&2
    echo "$replies" >&2
    cat "$DROP_CAPTURE" >&2
    exit 1
  fi
  echo "DROP-WIRE: PASS (client saw $syn4_count v4 + $syn6_count v6 SYN(s) and no RST, SYN-ACK or unreachable from the node)"
fi
pkill -f "nc -[46] -l -N ${FRONT_IP}" 2>/dev/null || true
if [ -n "$DROP_CAPTURE_PID" ]; then
  echo "DROP: PASS (owned count-0 fronts silently drop TCP and UDP on v4+v6; non-owned fronts still pass to the host)"
else
  echo "DROP: PARTIAL (BEEP_SMOKE_ALLOW_NO_TCPDUMP=1: DROP-WIRE capture SKIPPED; client-side drop and host-pass control PASS)"
fi

echo "==> unlisted-VNI drop: a Geneve frame with a VNI beep never emits, from a non-peer source, must not be delivered on geneve0"
# geneve0 is `external` and accepts any VNI; NODE_ALLOW is consulted only for
# beep's own two VNIs. The probe is a VNI-3 Geneve datagram from the client
# netns (CLIENT_IP, absent from NODE_ALLOW) whose inner frame is a UDP packet
# with a forged source addressed to a host listener. If it reaches the
# listener, an off-cluster host can inject traffic onto the node.
hex_bytes() { # <hex-string>: write the bytes to stdout
  local h="$1" i
  for ((i = 0; i < ${#h}; i += 2)); do printf "\\x${h:i:2}"; done
}
ipv4_csum() { # <16-bit-word>...: header checksum (checksum field passed as 0)
  local sum=0 w
  for w in "$@"; do sum=$((sum + w)); done
  sum=$(((sum & 0xffff) + (sum >> 16)))
  sum=$(((sum & 0xffff) + (sum >> 16)))
  printf '%04x' $((~sum & 0xffff))
}
VNI_PROBE_PORT=19310
VNI_PROBE_RX="/tmp/beep-smoke-vni-probe-rx.txt"
VNI_PROBE_PKT="/tmp/beep-smoke-vni-probe.bin"
: >"$VNI_PROBE_RX"
host_listener udp 4 "$FRONT_IP" "$VNI_PROBE_PORT" "$VNI_PROBE_RX"
vni_ip_csum=$(ipv4_csum 0x4500 0x0024 0 0 0x4011 0 0xc612 0x0009 0xcb00 0x7101)
{
  hex_bytes "00000800""000003""00"
  hex_bytes "45000024""00000000""4011""${vni_ip_csum}""c6120009""cb007101"
  hex_bytes "9c40$(printf '%04x' "$VNI_PROBE_PORT")""00100000"
  printf 'VNIPROBE'
} >"$VNI_PROBE_PKT"
ip netns exec smoke-client bash -c "cat '$VNI_PROBE_PKT' >/dev/udp/${FRONT_IP}/6081"
sleep 1
if grep -q VNIPROBE "$VNI_PROBE_RX"; then
  echo "FAIL: a VNI-3 Geneve frame from non-peer ${CLIENT_IP} was delivered on geneve0 to a host listener; geneve_ingress must drop every VNI other than beep's own two" >&2
  exit 1
fi
pkill -f "nc -4 -u -l ${FRONT_IP} ${VNI_PROBE_PORT}" 2>/dev/null || true
echo "VNI-DROP: PASS (unlisted-VNI Geneve frame from non-peer ${CLIENT_IP} never reached the host listener)"

echo "==> IPv4 fragments: a fragmented datagram to a front must mint no FWD_PENDING/FLOW_TABLE row, and a non-first fragment's payload bytes must never be read as ports"
# The client sends one 1488-byte UDP datagram (UDP header + 1480 data bytes)
# over a 1500-MTU link: fragment 1 carries the UDP header (a real client port,
# the front port) and fragment 2 carries data bytes 1472..1480, which are
# chosen to read as a UDP header too (source port 43210, destination = the
# UDP flood front). Parsed as L4, either fragment mints a FWD_PENDING row.
FRAG_SPORT_HEX=$(printf '%04x' 43210)
FRAG_DPORT_HEX=$(printf '%04x' "$FRONT_PORT3")
FRAG_PKT="/tmp/beep-smoke-frag-payload.bin"
{
  head -c 1472 /dev/zero
  hex_bytes "${FRAG_SPORT_HEX}${FRAG_DPORT_HEX}""00080000"
} >"$FRAG_PKT"
frag_pending_before=$(map_entry_count "$PIN_DIR/FWD_PENDING")
frag_flow_before=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
ip netns exec smoke-client bash -c "cat '$FRAG_PKT' >/dev/udp/${FRONT_IP}/${FRONT_PORT3}"
sleep 1
frag_pending_after=$(map_entry_count "$PIN_DIR/FWD_PENDING")
frag_flow_after=$(map_entry_count "$PIN_DIR/FLOW_TABLE")
[ "$frag_pending_after" = "$frag_pending_before" ] && [ "$frag_flow_after" = "$frag_flow_before" ] || {
  echo "FAIL: a fragmented UDP datagram to front ${FRONT_IP}:${FRONT_PORT3} changed conntrack (FWD_PENDING ${frag_pending_before} -> ${frag_pending_after}, FLOW_TABLE ${frag_flow_before} -> ${frag_flow_after}); fragments must never be parsed as L4 headers" >&2
  exit 1
}
echo "FRAGMENT: PASS (fragmented UDP datagram to a front left FWD_PENDING at ${frag_pending_after} and FLOW_TABLE at ${frag_flow_after})"

echo "==> backend reply fragments: a pod's fragmented reply to an external client must be dropped (no packet with the pod's source reaches the client), while in-cluster and node-address fragments are delivered"
# NODE_ALLOW's key is `[u8; 16]` (widened for dual-stack), holding the
# host-native (`u32::from(Ipv4Addr)`, not `wire_ip` --
# `beep_common::DesiredEntries::node_allow`'s doc comment) value wrapped in
# `ipv4_mapped_v6`: a `::ffff:0:0/96`-prefixed IPv6 address (10 zero bytes,
# then `0xff 0xff`) with the host-native u32 copied verbatim into the last 4
# bytes. On this little-endian target that u32 serializes to an IP's own
# octets in REVERSE (LSB-first) order -- e.g. 203.0.113.1 -> trailing bytes
# [1, 113, 0, 203]. bpftool's `key` argument takes exactly that raw
# in-memory 16-byte sequence.
node_allow_key_bytes() {
  local IFS=.
  local octets=($1)
  echo "0 0 0 0 0 0 0 0 0 0 255 255 ${octets[3]} ${octets[2]} ${octets[1]} ${octets[0]}"
}
# POD_TARGETS keys are the wire-token embedding: the address octets in order.
pod_targets_key_bytes() {
  local IFS=.
  local octets=($1)
  echo "0 0 0 0 0 0 0 0 0 0 255 255 ${octets[0]} ${octets[1]} ${octets[2]} ${octets[3]}"
}
if have_tcpdump "backend reply fragment assertions (no src=PodIP packet may reach the client)"; then
  head -c 4000 /dev/zero >"$FRAGREPLY_BIN"
  FRAGREPLY_CAP=""
  FRAGREPLY_CAP_PID=""
  start_client_capture() { # <name>
    FRAGREPLY_CAP="/tmp/beep-smoke-fragreply-$1.txt"
    : >"$FRAGREPLY_CAP"
    ip netns exec smoke-client tcpdump -nn -l -U -i smoke-veth1 >"$FRAGREPLY_CAP" 2>"$FRAGREPLY_CAP.err" &
    FRAGREPLY_CAP_PID=$!
    wait_tcpdump_listening "$FRAGREPLY_CAP.err"
  }
  # Waits for <ready-cmd> (up to 2s), then 0.2s more so tcpdump has printed
  # whatever followed the awaited packet: absence cannot be polled, only
  # bounded by the packets that must precede it.
  stop_client_capture() { # <ready-cmd>...
    poll_until 2 "$@" || true
    sleep 0.2
    kill "$FRAGREPLY_CAP_PID" 2>/dev/null || true
    wait "$FRAGREPLY_CAP_PID" 2>/dev/null || true
  }
  # Packets the client saw sourced from <addr>: an unfragmented or first
  # fragment prints `<addr>.<port> >`, a v6 first/non-first fragment or a v4
  # non-first one prints `<addr> >`. TCP lines (`Flags [`) are excluded: only
  # UDP/ICMP datagrams and fragments count, never a stray pod-side TCP segment.
  cap_from() { # <v4|v6> <addr>
    local tag="IP" udp
    [ "$1" = v6 ] && tag="IP6"
    udp=$(grep -vF "Flags [" "$FRAGREPLY_CAP" || true)
    echo $(($(grep -cF "$tag $2." <<<"$udp" || true) + $(grep -cF "$tag $2 >" <<<"$udp" || true)))
  }
  fragreply_drop_counted() { [ "$(($(front_misses_slot 3) - drops_before))" -ge 1 ] && [ "$(cap_from "$1" "$2")" -ge 1 ]; } # <v4|v6> <addr>: counted, and the unfragmented control was captured
  fragreply_delivered() { [ "$(cap_from "$1" "$2")" -ge 3 ]; } # <v4|v6> <addr>
  fragreply_fail() {
    echo "FAIL: $1" >&2
    cat "$FRAGREPLY_CAP" >&2
    echo "--- host neighbours" >&2
    ip neigh show >&2 || true
    ip -6 neigh show >&2 || true
    echo "--- client neighbours" >&2
    ip netns exec smoke-client ip neigh show >&2 || true
    ip netns exec smoke-client ip -6 neigh show >&2 || true
    echo "--- link stats" >&2
    ip -s link show smoke-veth0 >&2 || true
    ip netns exec smoke-client ip -s link show smoke-veth1 >&2 || true
    echo "--- last 60 neigh/link events (ip -ts monitor since fixture setup)" >&2
    tail -n 60 "$NEIGH_MON_LOG" >&2 || true
    exit 1
  }
  # The in-cluster controls send to an address only a static neighbour entry
  # can resolve (the client will not answer ARP/NDP from the pod source), so a
  # lost entry would read as a dropped fragment burst.
  assert_static_neigh() { # <v4|v6> <addr>
    local flag="-4" entry
    [ "$1" = v6 ] && flag="-6"
    entry=$(ip "$flag" neigh show "$2" dev smoke-veth0)
    case "$entry" in
      *lladdr*PERMANENT*) ;;
      *) fragreply_fail "static neighbour for $2 on smoke-veth0 is '${entry:-absent}', not PERMANENT: the control would stall on ARP/NDP the client never answers" ;;
    esac
  }
  # <label> <v4|v6> <src> <dst>: the pod-side source sends one 4000-byte UDP
  # datagram (DF clear) over the 1500-MTU veth, i.e. 3 fragments.
  send_big() {
    local fam="$2" src="$3" dst="$4"
    local nc_flag=""
    [ "$fam" = v6 ] && nc_flag="-6"
    nc $nc_flag -u -q0 -s "$src" "$dst" 9 <"$FRAGREPLY_BIN" 2>/dev/null || true
  }
  send_small() { # <v4|v6> <src> <dst>
    local nc_flag=""
    [ "$1" = v6 ] && nc_flag="-6"
    printf 'small' | nc $nc_flag -u -q0 -s "$2" "$3" 9 2>/dev/null || true
  }

  # Leak, v4, through a real front: the pod's reply to a small request is far
  # bigger than the MTU. A small datagram from the same pod first proves the
  # capture and the egress path are live.
  nohup nc -u -l "$POD_IP" "$FRAGREPLY_TARGET_PORT" <"$FRAGREPLY_BIN" >/dev/null 2>&1 &
  disown
  wait_for_listener "$FRAGREPLY_TARGET_PORT" 5 "$POD_IP"
  drops_before=$(front_misses_slot 3)
  [ -n "$drops_before" ] || { echo "FAIL: could not read the egress-fragment-drop counter (FRONT_MISSES slot 3)" >&2; exit 1; }
  start_client_capture leak4
  send_small v4 "$POD_IP" "$CLIENT_IP"
  printf 'ask' | ip netns exec smoke-client nc -u -q1 "$FRONT_IP" "$FRAGREPLY_FRONT_PORT" >/dev/null 2>&1 || true
  stop_client_capture fragreply_drop_counted v4 "$POD_IP"
  pod_pkts=$(cap_from v4 "$POD_IP")
  drops_after=$(front_misses_slot 3)
  [ "$pod_pkts" = 1 ] || fragreply_fail "the client saw $pod_pkts packets sourced from the pod ${POD_IP} (expected exactly the 1 unfragmented control datagram): a fragmented backend reply left the node with the raw pod source address"
  [ "$((drops_after - drops_before))" -ge 1 ] || fragreply_fail "no egress-fragment drop was counted (slot 3 $drops_before -> $drops_after): the fragmented pod reply never reached the hook, so the zero above proves nothing"
  pkill -f "nc -u -l ${POD_IP} ${FRAGREPLY_TARGET_PORT}" 2>/dev/null || true
  echo "FRAGREPLY-LEAK-V4: PASS (front reply of 4000 B: 0 fragments with src=${POD_IP} reached ${CLIENT_IP}; $((drops_after - drops_before)) counted drop(s))"

  # Leak, v6: same traffic shape, from a v6 pod address (POD6_A is in
  # POD_TARGETS via the PIN6 fixtures) to an external v6 client.
  drops_before=$(front_misses_slot 3)
  start_client_capture leak6
  send_small v6 "$POD6_A" "$CLIENT_IP6"
  send_big x v6 "$POD6_A" "$CLIENT_IP6"
  stop_client_capture fragreply_drop_counted v6 "$POD6_A"
  pod_pkts=$(cap_from v6 "$POD6_A")
  drops_after=$(front_misses_slot 3)
  [ "$pod_pkts" = 1 ] || fragreply_fail "the client saw $pod_pkts v6 packets sourced from the pod ${POD6_A} (expected exactly the 1 unfragmented control datagram): fragmented v6 pod traffic left the node with the raw pod source address"
  [ "$((drops_after - drops_before))" -ge 1 ] || fragreply_fail "no v6 egress-fragment drop was counted (slot 3 $drops_before -> $drops_after)"
  echo "FRAGREPLY-LEAK-V6: PASS (4000 B datagram from ${POD6_A}: 0 fragments reached ${CLIENT_IP6}; $((drops_after - drops_before)) counted drop(s))"

  # Controls: each changes exactly one condition of the leak case and must
  # arrive intact (3 fragments) with no drop counted.
  expect_delivered() { # <label> <v4|v6> <src>
    local pkts drops
    pkts=$(cap_from "$2" "$3")
    drops=$(($(front_misses_slot 3) - drops_before))
    [ "$pkts" -ge 3 ] || fragreply_fail "$1: only $pkts fragments sourced from $3 reached the client (expected 3)"
    [ "$drops" = 0 ] || fragreply_fail "$1: $drops fragment(s) were counted as dropped; this traffic is not a backend reply to an external client"
    echo "$1: PASS ($pkts fragments from $3 delivered, 0 counted drops)"
  }

  drops_before=$(front_misses_slot 3)
  start_client_capture incluster4
  assert_static_neigh v4 "$INCLUSTER_IP"
  send_big x v4 "$POD_IP" "$INCLUSTER_IP"
  stop_client_capture fragreply_delivered v4 "$POD_IP"
  expect_delivered "FRAGREPLY-CONTROL-INCLUSTER-V4" v4 "$POD_IP"

  drops_before=$(front_misses_slot 3)
  start_client_capture incluster6
  assert_static_neigh v6 "$INCLUSTER_IP6"
  send_big x v6 "$POD6_A" "$INCLUSTER_IP6"
  stop_client_capture fragreply_delivered v6 "$POD6_A"
  expect_delivered "FRAGREPLY-CONTROL-INCLUSTER-V6" v6 "$POD6_A"

  # Destination is a node address: same pod and client as the leak case, the
  # client's address is added to NODE_ALLOW for the duration.
  client_key=$(node_allow_key_bytes "$CLIENT_IP")
  bpftool map update pinned "$PIN_DIR/NODE_ALLOW" key $client_key value 0x01
  drops_before=$(front_misses_slot 3)
  start_client_capture nodedst
  send_big x v4 "$POD_IP" "$CLIENT_IP"
  stop_client_capture fragreply_delivered v4 "$POD_IP"
  bpftool map delete pinned "$PIN_DIR/NODE_ALLOW" key $client_key
  expect_delivered "FRAGREPLY-CONTROL-NODE-DST" v4 "$POD_IP"

  # Source is a node address that is also in POD_TARGETS: a hostNetwork
  # backend (pod IP == node IP). FRONT_IP is this node's own --node-ip.
  node_key=$(pod_targets_key_bytes "$FRONT_IP")
  bpftool map update pinned "$PIN_DIR/POD_TARGETS" key $node_key value 0x01
  drops_before=$(front_misses_slot 3)
  start_client_capture nodesrc
  send_big x v4 "$FRONT_IP" "$CLIENT_IP"
  stop_client_capture fragreply_delivered v4 "$FRONT_IP"
  bpftool map delete pinned "$PIN_DIR/POD_TARGETS" key $node_key
  expect_delivered "FRAGREPLY-CONTROL-NODE-SRC" v4 "$FRONT_IP"

  # Inner protocol is ICMPv6, not TCP/UDP: same pod and external client as the
  # v6 leak case, and it must arrive intact.
  drops_before=$(front_misses_slot 3)
  start_client_capture icmp6
  ping -6 -c 1 -W 1 -s 4000 -I "$POD6_A" "$CLIENT_IP6" >/dev/null 2>&1 || true
  stop_client_capture fragreply_delivered v6 "$POD6_A"
  expect_delivered "FRAGREPLY-CONTROL-ICMPV6" v6 "$POD6_A"

  echo "FRAGREPLY: PASS (pod reply fragments dropped for external clients on v4+v6; in-cluster, node-destined, node-sourced and ICMPv6 fragments delivered)"
else
  echo "FRAGREPLY: SKIPPED (BEEP_SMOKE_ALLOW_NO_TCPDUMP=1: no wire capture)"
fi

echo "==> anti-spoof negative test: removing this fixture's own NODE_ALLOW entry and confirming geneve_ingress now DROPS its (unchanged) outer tunnel source"
# This fixture is a self-loop (FRONT_IP is also this node's own address, and
# `--node-ip $FRONT_IP` seeded NODE_ALLOW with it), so every Geneve packet
# geneve_ingress decaps here genuinely arrives with outer source == FRONT_IP.
# Deleting FRONT_IP's NODE_ALLOW entry directly (bpftool, not a loader
# restart) changes ONLY the peer-attestation gate under test -- a restart
# with a different --node-ip would ALSO re-prune POD_TARGETS (scoped to
# node_ip too), confounding which gate caused a subsequent drop.
FRONT_NODE_ALLOW_KEY=$(node_allow_key_bytes "$FRONT_IP")
bpftool map delete pinned "$PIN_DIR/NODE_ALLOW" key $FRONT_NODE_ALLOW_KEY || {
  echo "FAIL: could not delete FRONT_IP's NODE_ALLOW entry (key bytes: $FRONT_NODE_ALLOW_KEY) -- either bpftool's key syntax is wrong or NODE_ALLOW never contained this fixture's own outer tunnel source in the first place" >&2
  exit 1
}

spoof_rc=0
spoof_body=$(ip netns exec smoke-client curl -sS -m 3 "http://${FRONT_IP}:${FRONT_PORT}/" 2>/dev/null) || spoof_rc=$?
[ "$spoof_rc" -ne 0 ] && [ "$spoof_body" != "OK" ] || {
  echo "FAIL: client round trip through front ${FRONT_IP}:${FRONT_PORT} unexpectedly SUCCEEDED (body '$spoof_body', curl rc $spoof_rc) after this fixture's real outer tunnel source (${FRONT_IP}) was removed from NODE_ALLOW -- geneve_ingress must drop a decap whose outer source (tkey.remote_ipv4) has no NODE_ALLOW entry, not decap and deliver it" >&2
  exit 1
}
echo "ANTI-SPOOF: PASS (round trip through front ${FRONT_IP}:${FRONT_PORT} correctly dropped once its own NODE_ALLOW entry was removed -- curl rc=$spoof_rc)"

echo "==> geneve0 re-creation: a loader restart must replace the severed pinned links, not crash-loop"
stop_loader
ip link del geneve0
ip link add geneve0 type geneve external innerprotoinherit
ip link set geneve0 up
# udev's per-interface sysctl rule re-applies the distro default rp_filter to a
# new device asynchronously and would clobber the 0 set below.
udevadm settle
sysctl -w net.ipv4.conf.geneve0.rp_filter=0 >/dev/null
GENEVE_RECREATE_LOG=/tmp/beep-smoke-loader-geneve-recreate.log
start_loader "$GENEVE_RECREATE_LOG"
wait_for_attach "$GENEVE_RECREATE_LOG"
grep -q "is severed" "$GENEVE_RECREATE_LOG" || {
  echo "FAIL: loader attached after geneve0 re-creation without reporting a severed pinned link -- the stale-pin path was not exercised" >&2
  cat "$GENEVE_RECREATE_LOG" >&2
  exit 1
}
pkill -f "nc -l -N ${POD_IP} ${TARGET_PORT}" 2>/dev/null || true
wait_for_port_free "$TARGET_PORT" 5 "$POD_IP"
nohup nc -l -N "$POD_IP" "$TARGET_PORT" < "$RESPONSE_FILE" >"$BACKEND_LOG" 2>&1 &
disown
wait_for_listener "$TARGET_PORT" 5 "$POD_IP"
recreate_body=$(ip netns exec smoke-client curl -sS -m 5 "http://${FRONT_IP}:${FRONT_PORT}/") || recreate_body=""
[ "$recreate_body" = "OK" ] || {
  echo "FAIL: expected response body 'OK' through front ${FRONT_IP}:${FRONT_PORT} after geneve0 was re-created, got: '$recreate_body' -- the loader logged a re-attach but traffic does not flow through the re-pinned links" >&2
  exit 1
}
echo "GENEVE-RECREATE: PASS (loader re-attached and re-pinned links after geneve0 was deleted and re-created; round trip through front ${FRONT_IP}:${FRONT_PORT} -> 'OK')"

echo "==> sampling eBPF map memory + loader RSS (after round trip, before cleanup)"
bash "$MEMORY_SCRIPT" once --pin-dir "$PIN_DIR" --out-dir "$MEMORY_OUT_DIR" || echo "WARN: eBPF memory sampling failed -- continuing (monitoring gap, not a smoke-test failure)" >&2

echo "==> ebpf-map-memory.csv:"
cat "$MEMORY_OUT_DIR/ebpf-map-memory.csv" 2>/dev/null || echo "  (not captured -- see WARN above)"
echo "==> loader-rss.csv:"
cat "$MEMORY_OUT_DIR/loader-rss.csv" 2>/dev/null || echo "  (not captured -- see WARN above)"
