#!/usr/bin/env bash
# Collects the beep (B) evidence from docs/verification/real-cloud.md on ONE node.
# Run as root on each node (e.g. over ssh) around the request under test:
#
#   real-cloud-evidence.sh before <dir>      snapshot into <dir>/before/
#   real-cloud-evidence.sh pcap-start <dir>  background tcpdumps, one pcap per iface:
#                                            geneve.pcap (-i any, udp port 6081 plus IP
#                                            fragments) and, when WireGuard is present,
#                                            <wg>.pcap (same filter on the wg iface) and
#                                            <nic>-underlay.pcap (ALL udp plus IP
#                                            fragments on the NIC routing to the wg peer
#                                            endpoint, to show only WireGuard crosses
#                                            it); plus cni0.pcap (icmp or icmp6, for PTB
#                                            to the pod) when cni0 exists, else
#                                            cni0-skipped.txt
#   real-cloud-evidence.sh pod-probe <dir> <netns-name|pid> <client-ip>
#                                            write <dir>/pod/ from inside that netns
#   ... drive the request ...
#   real-cloud-evidence.sh pcap-stop <dir>
#   real-cloud-evidence.sh after <dir>       snapshot into <dir>/after/, write
#                                            <dir>/geneve0-delta.json, exit 1 unless
#                                            geneve0 rx and tx packets both grew
#                                            (only meaningful on nodes the plan names
#                                            as carrying the flow; others legitimately
#                                            exit 1)
#
# Output interface per <dir> (one per checklist item and node), safe to rely on:
#   before/, after/        each: geneve0.json (ip -s -j link show), flow_table.json
#                          (bpftool dump), rp_filter.txt, kernel.txt, and with
#                          WireGuard wg-<iface>.txt (wg show, no keys),
#                          wg-<iface>-handshakes.txt, wg-<iface>-transfer.txt;
#                          nstat.txt (nstat -asz of the IP frag/reasm and ICMP
#                          counters), front_misses.json (bpftool dump of
#                          FRONT_MISSES: 4 per-CPU slots: misses, table-full,
#                          new-flow, egress-frag-drop)
#   geneve0-delta.json     written by `after`
#   nstat-delta.json       written by `after`: {<counter>: {before, after, delta}},
#                          null where the kernel does not expose the counter or its
#                          value is not numeric; absent when before/ or after/ has
#                          no nstat.txt
#   before/nstat-skipped.txt, after/nstat-skipped.txt   written instead of nstat.txt
#                          when nstat is not installed
#   before/front_misses-skipped.txt, after/front_misses-skipped.txt   written instead
#                          of front_misses.json when FRONT_MISSES is not pinned
#   geneve.pcap, <wg>.pcap, <nic>-underlay.pcap, cni0.pcap   written by pcap-start/stop
#   cni0-skipped.txt       written by pcap-start when cni0 does not exist
# The IPv6 fragment filter (ip6[6] == 44) only matches a Fragment header directly
# after the base header; fragments behind other extension headers are not captured.
#   pod/                   written by pod-probe: nstat.txt (TcpRetransSegs), ss.txt
#                          (ss -ti), route-get.txt (ip route get <client-ip>),
#                          link-stats.txt (ip -s link)
# Not an interface: tcpdump-*.log, tcpdump.pid, pcaps.txt.
#
# Env: BEEP_PIN_DIR (default /sys/fs/bpf/beep), BEEP_EVIDENCE_PCAP_SECS (pcap
# time bound, default 300), BEEP_EVIDENCE_WG_IFACE (wg iface; default: first of
# `wg show interfaces`, none if wg is not installed). Requires ip, jq, bpftool,
# sysctl, tcpdump, timeout (nstat for snapshots is optional, see the skip notes;
# required for pod-probe) (and wg for WireGuard evidence; ss and, for a
# pid, nsenter for pod-probe).
set -euo pipefail

PIN_DIR="${BEEP_PIN_DIR:-/sys/fs/bpf/beep}"
PCAP_SECS="${BEEP_EVIDENCE_PCAP_SECS:-300}"

die() { echo "real-cloud-evidence: $*" >&2; exit 1; }
need() { for t in "$@"; do command -v "$t" >/dev/null 2>&1 || die "required tool missing: $t"; done; }

default_iface() {
  ip -j route show default | jq -er '.[0].dev // empty' 2>/dev/null ||
    ip -6 -j route show default | jq -er '.[0].dev // empty' 2>/dev/null
}

wg_iface() {
  if [ -n "${BEEP_EVIDENCE_WG_IFACE:-}" ]; then echo "$BEEP_EVIDENCE_WG_IFACE"; return; fi
  command -v wg >/dev/null 2>&1 || return 0
  wg show interfaces | awk '{print $1}'
}

underlay_iface() { # underlay_iface <wg>: dev routing to the first wg peer endpoint
  local ep addr
  ep="$(wg show "$1" endpoints | awk '$2 != "(none)" {print $2; exit}')"
  [ -n "$ep" ] || die "wireguard iface $1 has no peer endpoint; cannot pick the underlay NIC"
  addr="${ep%:*}"
  addr="${addr#[}"
  addr="${addr%]}"
  ip -j route get "$addr" | jq -er '.[0].dev // empty' || die "no route to wireguard endpoint $addr"
}

[ "$(id -u)" -eq 0 ] || die "must run as root"
usage="usage: $0 before|after|pcap-start|pcap-stop <dir> | pod-probe <dir> <netns-name|pid> <client-ip>"
[ "$#" -ge 2 ] || die "$usage"
cmd="$1"
dir="$2"
if [ "$cmd" = pod-probe ]; then
  [ "$#" -eq 4 ] || die "$usage"
else
  [ "$#" -eq 2 ] || die "$usage"
fi

NSTAT_NAMES="IpFragCreates IpFragOKs IpFragFails IpReasmReqds IpReasmOKs IpReasmFails IcmpOutDestUnreachs IcmpInDestUnreachs Icmp6OutPktTooBigs Icmp6InPktTooBigs"

nstat_json() { # nstat_json <file>: {counter: value} from nstat's "name value rate" lines
  jq -R -n '[inputs | select(startswith("#") | not) | split(" +"; null) | select(length >= 2)
    | {key: .[0], value: (.[1] | tonumber? // null)}] | from_entries' "$1"
}

snapshot() { # snapshot <subdir>
  local out="$dir/$1" iface wg
  need ip jq bpftool sysctl uname
  ip link show geneve0 >/dev/null 2>&1 || die "geneve0 does not exist (beep not running on this node?)"
  [ -e "$PIN_DIR/FLOW_TABLE" ] || die "$PIN_DIR/FLOW_TABLE is not pinned"
  iface="$(default_iface)" || die "no default-route interface (v4 or v6)"
  mkdir -p "$out"
  wg="$(wg_iface)"
  if [ -n "$wg" ]; then
    wg show "$wg" >"$out/wg-$wg.txt"
    wg show "$wg" latest-handshakes >"$out/wg-$wg-handshakes.txt"
    wg show "$wg" transfer >"$out/wg-$wg-transfer.txt"
  fi
  ip -s -j link show geneve0 >"$out/geneve0.json"
  bpftool map dump pinned "$PIN_DIR/FLOW_TABLE" --json >"$out/flow_table.json"
  jq -e . "$out/flow_table.json" >/dev/null || die "FLOW_TABLE dump is not valid JSON"
  if [ -e "$PIN_DIR/FRONT_MISSES" ]; then
    bpftool map dump pinned "$PIN_DIR/FRONT_MISSES" --json >"$out/front_misses.json"
    jq -e . "$out/front_misses.json" >/dev/null || die "FRONT_MISSES dump is not valid JSON"
  else
    echo "$PIN_DIR/FRONT_MISSES is not pinned; no front_misses.json" >"$out/front_misses-skipped.txt"
  fi
  if command -v nstat >/dev/null 2>&1; then
    # -a absolute counters, -s leaves the nstat history file untouched so
    # successive snapshots (and other nstat users) cannot skew each other.
    # shellcheck disable=SC2086
    nstat -asz $NSTAT_NAMES >"$out/nstat.txt"
  else
    echo "nstat is not installed; no nstat.txt" >"$out/nstat-skipped.txt"
  fi
  sysctl "net.ipv4.conf.all.rp_filter" "net.ipv4.conf.default.rp_filter" \
    "net.ipv4.conf.$iface.rp_filter" >"$out/rp_filter.txt"
  uname -r >"$out/kernel.txt"
}

case "$cmd" in
  before) snapshot before ;;
  after)
    snapshot after
    jq -n --slurpfile b "$dir/before/geneve0.json" --slurpfile a "$dir/after/geneve0.json" '
      ($b[0][0].stats64) as $x | ($a[0][0].stats64) as $y
      | {rx_packets: {before: $x.rx.packets, after: $y.rx.packets, delta: ($y.rx.packets - $x.rx.packets)},
         tx_packets: {before: $x.tx.packets, after: $y.tx.packets, delta: ($y.tx.packets - $x.tx.packets)}}
    ' >"$dir/geneve0-delta.json"
    if [ -e "$dir/before/nstat.txt" ] && [ -e "$dir/after/nstat.txt" ]; then
      jq -n --arg names "$NSTAT_NAMES" --argjson b "$(nstat_json "$dir/before/nstat.txt")" \
        --argjson a "$(nstat_json "$dir/after/nstat.txt")" '
        $names | split(" ") | map({key: ., value: {before: $b[.], after: $a[.],
          delta: (if $b[.] != null and $a[.] != null then $a[.] - $b[.] else null end)}})
        | from_entries' >"$dir/nstat-delta.json"
    fi
    cat "$dir/geneve0-delta.json"
    jq -e '.rx_packets.delta > 0 and .tx_packets.delta > 0' "$dir/geneve0-delta.json" >/dev/null ||
      die "geneve0 rx and tx packets did not both grow; the request did not traverse Geneve on this node"
    ;;
  pcap-start)
    need tcpdump timeout
    mkdir -p "$dir"
    if [ -e "$dir/tcpdump.pid" ]; then
      while read -r p; do
        ! kill -0 "$p" 2>/dev/null || die "$dir/tcpdump.pid lists live pid $p; pcap already started"
      done <"$dir/tcpdump.pid"
      rm -f "$dir/tcpdump.pid"
    fi
    started_ok=0
    kill_started() {
      [ "$started_ok" -eq 1 ] || [ ! -f "$dir/tcpdump.pid" ] ||
        while read -r p; do kill "$p" 2>/dev/null || true; done <"$dir/tcpdump.pid"
    }
    trap kill_started EXIT
    capture() { # capture <iface> <pcap> <filter>
      setsid timeout "$PCAP_SECS" tcpdump -nn -U -i "$1" -w "$dir/$2" "$3" \
        >"$dir/tcpdump-$2.log" 2>&1 </dev/null &
      echo $! >>"$dir/tcpdump.pid"
      echo "$2" >>"$dir/pcaps.txt"
    }
    wg="$(wg_iface)"
    nic=""
    if [ -n "$wg" ]; then
      nic="$(underlay_iface "$wg")"
      [ "$nic" != "$wg" ] || die "underlay NIC resolved to the wireguard iface $wg; cannot capture the encrypted side separately"
    fi
    : >"$dir/pcaps.txt"
    frag='(ip[6:2] & 0x3fff != 0) or (ip6 and ip6[6] == 44)'
    capture any geneve.pcap "udp port 6081 or $frag"
    if [ -n "$wg" ]; then
      capture "$wg" "$wg.pcap" "udp port 6081 or $frag"
      capture "$nic" "$nic-underlay.pcap" "udp or $frag"
    fi
    if ip link show cni0 >/dev/null 2>&1; then
      capture cni0 cni0.pcap 'icmp or icmp6'
    else
      echo "cni0 does not exist on this node; no PTB-to-pod capture" >"$dir/cni0-skipped.txt"
    fi
    sleep 1
    while read -r p; do
      kill -0 "$p" 2>/dev/null || die "tcpdump exited at start: $(cat "$dir"/tcpdump-*.log)"
    done <"$dir/tcpdump.pid"
    started_ok=1
    ;;
  pcap-stop)
    [ -f "$dir/tcpdump.pid" ] || die "$dir/tcpdump.pid missing; pcap-start was not run"
    [ -f "$dir/pcaps.txt" ] || die "$dir/pcaps.txt missing; $dir was not written by pcap-start"
    while read -r pid; do kill -INT "$pid" 2>/dev/null || true; done <"$dir/tcpdump.pid"
    for _ in 1 2 3 4 5; do
      alive=0
      while read -r pid; do ! kill -0 "$pid" 2>/dev/null || alive=1; done <"$dir/tcpdump.pid"
      [ "$alive" -eq 1 ] || break
      sleep 1
    done
    rm -f "$dir/tcpdump.pid"
    while read -r f; do
      [ -e "$dir/$f" ] || die "$dir/$f is missing"
    done <"$dir/pcaps.txt"
    [ -s "$dir/geneve.pcap" ] || die "$dir/geneve.pcap is missing or empty"
    ;;
  pod-probe)
    target="$3"
    client="$4"
    need ip nstat ss
    case "$client" in "" | -*) die "invalid client ip: '$client'" ;; esac
    case "$target" in
      "" | -*) die "invalid netns name or pid: '$target'" ;;
      *[!0-9]*)
        ip netns list | awk '{print $1}' | grep -qxF -- "$target" || die "netns $target does not exist"
        in_ns() { ip netns exec "$target" "$@"; }
        ;;
      *)
        need nsenter
        kill -0 "$target" 2>/dev/null || die "pid $target does not exist"
        in_ns() { nsenter -t "$target" -n -- "$@"; }
        ;;
    esac
    # A failing probe (e.g. no route to the client) is itself evidence: keep
    # its output and exit status, and still run the remaining probes.
    probe() { # probe <file> <cmd...>
      local f="$1" rc=0
      shift
      in_ns "$@" >"$f" 2>&1 || rc=$?
      [ "$rc" -eq 0 ] || echo "exit status $rc" >>"$f"
    }
    mkdir -p "$dir/pod"
    probe "$dir/pod/nstat.txt" nstat -asz TcpRetransSegs
    probe "$dir/pod/ss.txt" ss -ti
    probe "$dir/pod/route-get.txt" ip route get "$client"
    probe "$dir/pod/link-stats.txt" ip -s link
    ;;
  *) die "unknown subcommand: $cmd" ;;
esac
