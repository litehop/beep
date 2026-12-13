---
as_of: 2026-09-07
kind: initiative-state
---

# u7s eBPF LB dataplane — mechanism

Phase-1 datapath mechanism for the ServiceLB dataplane (`bd show
mayor-2et9d`, supersedes `mayor-fhfro`); implements
`docs/decisions/servicelb-ebpf-geneve-dataplane.md` (this dataplane IS the
ServiceLB), `servicelb-symmetric-geneve-return.md` (symmetric, not DSR),
and `ebpf-toolchain-aya.md` (`aya`). Service-level semantics from `bd show
mayor-0gpqp` (front-IP model, `externalTrafficPolicy`, IPv6/dual-stack,
node-selector scoping) carry over unchanged.

Must work across four underlay scenarios, none assumed: WireGuard/
Tailscale mesh; disjoint subnets; a node behind NAT; all colocated, no
encapsulation. The operator's fleet exercises the first three at once;
sizing below is one instance.

## Hooks

Four attachment points, all tc-bpf (clsact), none XDP:

| Hook | Where |
|---|---|
| Ingress classifier | Physical uplink, every node (forward leg) |
| Ingress classifier on `geneve0` | Backend node (forward leg, decap) |
| Egress classifier | Physical uplink, backend node (return leg) |
| Ingress classifier on `geneve0` | Ingress node (return leg, decap) |

**Why tc-bpf, not XDP.** The ingress classifier needs skb context for
`bpf_skb_set_tunnel_key` (no XDP equivalent); XDP also has no egress
hook for backend capture, and is unreliable over WireGuard (no
guaranteed tunnel-device driver support; generic-XDP loses tc-bpf's
only edge).

**Hook topology (settled, `bd show mayor-bguco`):** a future L7 TPROXY
return leg gets its own hook, sharing existing programs and maps, not a
merged one. Node-local traffic (a same-node proxy dialing the node's own
front IP) never crosses the uplink qdisc; it needs its own, kernel-forced
`lo` attach point. Separate hooks are also cheaper — each tc program
runs only on its own device's traffic, and maps stay shared by name
regardless of hook count. Deferred until the L7 tier is scoped.

## Packet flow

**Forward:** (1) Client → `NODE_IP:SVC_PORT` — an address the receiving
node owns (its primary IP, or a prefix statically routed to it), dialed
directly; no floating IP, no ARP/BGP announcement (servicelb ADR). DNS
publishes each node's own address and every node accepts the service
port, so the packet lands on whichever node the client dialed — the
"ingress node." `NODE_IP:SVC_PORT` **is the LB front IP**: node-owned,
not necessarily virtual, never assumed to sit behind a cloud LB. The
controller derives two separate address sets per node from Node
`status.addresses`, each rule applied per address family: the front address
is the ExternalIP when configured, else the InternalIP; the underlay
address (Geneve remote, `NODE_ALLOW`) is the InternalIP when configured,
else the ExternalIP. (2)
Ingress picks a backend (see Backend selection), writes a flow-affinity
entry keyed on the forward tuple `(CLIENT_IP, SRC_PORT, FRONT_IP,
FRONT_PORT, proto)`, and (3) stamps Geneve metadata (remote = backend
node, fixed VNI, a pod-identifier option carrying pod IP and
target port: 12 bytes for a v4 pod, 24 for a v6 pod), redirects to `geneve0`; inner packet untouched.
(4) Backend decaps, reads `FRONT_IP:FRONT_PORT` off the still-untouched
inner dst *before* rewriting anything, writes a reverse-flow entry
storing that front IP plus the ingress node's address, rewrites dst to
`PodIP:TargetPort` (`src` unchanged), forwards via flannel's routing to
the veth. **Pod sees the real client IP at L3.**

**Return:** (5) Pod replies ordinarily. (6) Backend's egress classifier
looks up the reverse-flow entry (same pair, read in reverse — nothing
rewrote either side here), stamps Geneve metadata back to the ingress
node **echoing the stored `FRONT_IP:FRONT_PORT`**, redirects to
`geneve0`. (7) Ingress decaps, reads `CLIENT_IP:SRC_PORT` off the inner
dst and `FRONT_IP:FRONT_PORT` off the echo, looks up its step-2 entry,
rewrites `src` to the recovered front IP, routes.

## Backend selection

The controller writes each front's endpoints as dense slots `0..count-1`
in `FRONT_ENDPOINTS` plus one `FRONT_META` row (`generation`, `count`,
`local_count`); committing the `FRONT_META` replace swaps generations
atomically. Ingress, per packet, in this order:

1. **No `FRONT_META` row**: not a front; pass to the host.
2. **Existing pin** (`FLOW_TABLE` forward entry, else `FWD_PENDING`): the
   pinned backend and its target port win over everything below, including
   count 0. Re-slotting after an endpoint change therefore never moves a
   live flow.
3. **Count 0**: silent drop (no RST/ICMP; nothing for a scanner to learn),
   counted in `FRONT_MISSES`. Applies to every owned front with no usable
   endpoint. `externalTrafficPolicy: Local` on a node without a local pod
   is not count 0: it forwards cluster-wide (below), unlike kube-proxy.
4. **Hash**: `slot = flow_hash(seed, client_ip, client_port, front) × N >>
   32`, where N is `local_count` if non-zero (local pods occupy slots
   `0..local_count`), else `count`. Deterministic, unweighted.

What the controller emits, from `spec.externalTrafficPolicy` and
`spec.trafficDistribution` (never EndpointSlice hints):

| Service | Slots (per front family) | `local_count` | Published node addresses (`status.loadBalancer.ingress`) |
|---|---|---|---|
| default (eTP=Cluster) | all ready, non-terminating, sorted by pod IP; none ready: all serving-terminating | 0: uniform | every node with a ready beep |
| `trafficDistribution: PreferSameNode` (`PreferClose`/`PreferSameZone` map to it: no zone model) | same, local pods first (same ready-else-serving-terminating order) | local pod count: local preferred while any exist, else uniform | every node with a ready beep |
| eTP=Local (wins over `trafficDistribution`) | local ready pods; else local serving-terminating pods; else all ready, non-terminating pods cluster-wide, else all serving-terminating pods cluster-wide (client IP preserved); none only if no pod is ready or serving anywhere | = `count` when local, 0 on the cluster-wide fallback | only nodes with a usable local pod; every node while no usable pod exists anywhere (fail-open) |

Uniform slot order depends on pod IP alone, so one flow hashes to the
same pod from any ingress node. Terminating pods get no new flows while any pod is ready;
pinned flows drain. Switching eTP between Cluster and Local does not
evict pinned flows. `healthCheckNodePort` is not served by beep.

## Source ranges

`spec.loadBalancerSourceRanges` is enforced on the ingress node, in
`uplink_ingress`, before any steering or rewrite, so the address checked is the
original client's. beep never SNATs (the Geneve inner packet keeps the client
address end to end), so `externalTrafficPolicy: Cluster` cannot hide the client
from the check.

- **Map:** `SOURCE_RANGES`, a `BPF_MAP_TYPE_LPM_TRIE` keyed
  `{prefix_len, front tuple (20 B), client address (16 B)}` with
  `prefix_len = 160 + client prefix bits`. The front part matches exactly, the
  client part by longest prefix, so one lookup answers "is this client inside
  any range of this front". Both families share the IPv4-mapped-IPv6 key
  shape; the controller programs only ranges of the front's own family so a v6
  `::/0` cannot match v4 clients through the mapped space. Value is an
  existence marker.
- **Flag:** `FrontMeta.flags & FRONT_FLAG_SOURCE_RANGES` marks a restricted
  front, so an unrestricted front pays one flag test and never touches the
  trie. A restricted front with no matching row admits nobody; this is also how
  an invalid CIDR fails closed (flag set, no rows).
- **Where:** `ingress_backend`, only when the flow has neither a
  `FLOW_TABLE` forward row nor a `FWD_PENDING` pin. A refused client gets
  `TC_ACT_SHOT` before the pending row is minted, so a flood from a disallowed
  range cannot touch conntrack. Cost: per NEW flow of a restricted front, one
  trie lookup (O(key bits), 288 at most); per packet of an admitted flow, none.
- **Established flows** are not re-checked when ranges tighten; they live until
  their rows expire. Re-checking every packet would put a trie lookup on the
  hot path for a case kube-proxy does not cover either.
- **Write order (controller):** new rows go in before the flag that requires
  them; rows for a removed range or front go out after the flag change. A
  tightening or loosening therefore never opens a window in which a restricted
  front lacks a row it should have. A loader restart that recreates an
  unmatched `SOURCE_RANGES` pin leaves the flagged fronts failing closed until
  the controller's next reconcile refills it.

## Decap trust model

Decap admits a packet if its outer source is in `NODE_ALLOW` and the
option's pod IP is in the node's local `POD_TARGETS`; it takes
`target_port` from the option with no per-front bound, so any
`NODE_ALLOW` peer can name any port on a local pod. Accepted
(operator decision 2026-10-13): the underlay is not assumed trusted but
is assumed to prevent IP spoofing (cloud VPC/VPS network, or a LAN behind
a router), so `NODE_ALLOW` source-IP admission is the trust boundary.
Reopen, adding a per-pod published-target-port check at decap, if
spoofing becomes an observable risk.

## Conntrack & affinity

**The key must include the front IP, not just the client.** A
client-only `(CLIENT_IP, SRC_PORT, proto)` key collides when a client
holds two connections to different front IPs from the same local port.
The forward tuple `(CLIENT_IP, SRC_PORT, FRONT_IP, FRONT_PORT, proto)`
fixes this — trivial at step 2, but step 7 only sees `PodIP:TargetPort`
(DNAT overwrote the front IP), so the backend captures
`FRONT_IP:FRONT_PORT` before DNATing and echoes it on return, letting
the ingress rebuild the same key. **Still one map, just a wider key.**

The backend's reverse-flow key, `(CLIENT_IP, SRC_PORT, PodIP, TargetPort,
proto)`, is rewrite-stable but says nothing about cross-flow uniqueness
(see Settled wire-format decisions). Both keys share one shape, so **one
map per protocol** covers both roles: front-IP space and pod-CIDR are
disjoint **only by configuration, not by construction** — a `hostNetwork`
Pod's IP equals its node's IP; they can collide.

`BPF_MAP_TYPE_HASH` (non-evicting: a full table refuses new flows rather
than evicting established ones; the controller's sweeps free slots), custom
(`nf_conntrack` is heavier), shared not per-CPU — `LRU_PERCPU_HASH` broke
conntrack (cross-CPU misses between forward-write and return-read).

- **TCP/UDP/QUIC share one key shape**: `(CLIENT_IP, SRC_PORT, OTHER_IP,
  OTHER_PORT, proto)` (`OTHER`=front IP or PodIP). IPv6-primary: **37
  bytes**. QUIC keys the same way — **4-tuple pass-through for the MVP,
  not a minted CID** (`bd show mayor-g3lag`, closed): the CID is
  server/backend-chosen (RFC 9000 §7.2), unmintable/unobservable by a
  non-terminating dataplane; CID-based keying is deferred, needing
  u7s-owned server_id distribution (`bd show mayor-xjy5o`). No longer
  exempt from the remap remedy below. The merged forward+reverse table
  below widens this to **38 bytes** (one added direction-tag byte) for its
  own key; the admission-only `FWD_PENDING` tier keeps the plain 37.
- **Admission + affinity** (`docs/decisions/servicelb-flow-admission-affinity.md`,
  `bd show mayor-aie31.11`/`mayor-aie31.21`): the forward map splits into
  `FWD_PENDING` (new, flood-exposed) and a promoted, established-affinity
  role (promoted once confirmed: UDP on the pod's first reply, TCP on the
  client's ACK of the pod's SYN-ACK; the backend's reverse and port-memo
  rows wait in the matching `REV_PENDING` tier); sizes DaemonSet-configurable
  at load, never hard-coded. The promoted value pins the full backend
  identity (`backend_node_ip`+`pod_ip`); eviction fires only on endpoint
  removal. The promoted-forward and reverse (backend-side un-DNAT
  conntrack) roles share one physical `FLOW_TABLE`, discriminated by an
  explicit direction-tag byte rather than address-space disjointness (see
  the Cross-node drift invariant below).
- **Cross-node drift invariant** (`bd show mayor-tavxy`): per-node
  controllers can lag on the same EndpointSlice event, so state diverges
  for seconds. The **delivery node**, not ingress, must be authoritative:
  inbound Geneve-decap validates the stamped `pod_ip` against its local
  serving-set before delivering — bounding drift to a drop, never a
  misdelivery.

| Component | Estimate (1 vCPU) | Basis |
|---|---|---|
| Userspace control-plane process | ~6.9 MiB RSS | Rust async binary; idle after reconcile. Measured, not estimated — gated by CI's `memory-smoke` job (`scripts/memory-smoke-controller.sh`). |
| eBPF programs, all tc-bpf (4 points) | ~0 MiB (kernel-resident) | JIT'd, 5–50 KiB each. |
| `FRONT_META` (front tuple -> live generation, count, flags) | ~17 KiB bucket floor + ~96 B/front used | `BPF_F_NO_PREALLOC`, so only used entries cost memory. `max_entries` = `--max-fronts` (1024 by default): nodes × Service ports. |
| `FRONT_ENDPOINTS` ((front, generation, slot) -> backend node, pod, target port) | ~129 KiB bucket floor + ~128 B/row used | `BPF_F_NO_PREALLOC`. `max_entries` = `--max-fronts` × `--endpoints-per-front` (4) × 2 = 8192 by default; the 2 is swap headroom (a front's next generation is written next to the live one; the previous one is deleted ~2 s after the commit). Full map on every node. |
| `FRONT_MISSES` | <1 KiB | Per-CPU counters. Slot 0: ingress lookups where `FRONT_META` hit but no endpoint could be chosen (count 0 with no pin, or an unreadable row): silently dropped. Slot 1 (`flow_table_full_refused`): promotions a full `FLOW_TABLE` refused; each dropped its packet. The controller sums it and logs it with the table occupancy (WARN on an increase or at 90 % full). Slot 2: forward rows promoted into `FLOW_TABLE` (successful forward promotions; can slightly overcount when two CPUs promote the same flow concurrently); the log line carries its total and rate (none on the first sample after a controller start), and `scripts/sample-ebpf-memory.sh` writes it to `flow-new-rate.csv`. |
| Other maps, shared (`FLOW_TABLE` ~2.25 MiB, `FWD_PENDING` and `REV_PENDING` ~0.30 MiB each, `POD_TARGETS`, `NODE_ALLOW`, `UPLINK_CONFIG`, `CONFIG`; `SOURCE_RANGES` is an empty-by-default no-prealloc trie, ~0) | ~2.86 MiB | Preallocated at full `max_entries`; ceilings/sizing: `servicelb-flow-admission-affinity.md`. Figure is `EXPECTED_PREALLOCATED_BYTES` in `scripts/assert-ebpf-map-memory.sh` (highest across `memory-smoke` runs). |
| **Total** | **~9.9 MiB** | ~6.9 MiB control-plane RSS (above) + ~3.0 MiB kernel map memory (`bytes_memlock` ~3.16 MB) at defaults. The 6 MiB gross ceiling in `scripts/assert-ebpf-map-memory.sh` bounds the kernel-map part only, not this total; that script also asserts per map and in total (1.15× tripwire on expected usage). Independent of vCPU count except `FRONT_MISSES` (per-CPU, <1 KiB per CPU). |

Every map except the two front maps preallocates its full ceiling —
loxilb's "cannot start on 1GB node" failure mode (gate 2) — sized for
u7s's envelope (<10 nodes/<100 Services/<1000 endpoints). The front maps
cost their bucket floor plus used rows only; the defaults (1024 fronts × 4
endpoints) are far above the envelope.

## Userspace control plane

Runs per node, not centrally (eBPF maps are local kernel memory). One
DaemonSet per node, `hostNetwork`/`CAP_BPF`/`CAP_NET_ADMIN`, no CRI
socket: loads tc-bpf programs once, watches `Service`/`EndpointSlice`,
writes maps on change, idle. Pinned under `/sys/fs/bpf` so restarts keep
flow state.

At load time the loader compares each pinned map's type, key size, value
size and `max_entries` against the embedded object's map definitions (parsed
from the ELF, plus the `--*-max-entries` overrides; no kernel objects are
created). A mismatched pin is unlinked and recreated empty, with a log line;
matching pins are reused. Conntrack maps lose their flows when recreated.
Unlinking does not touch the old map: tc programs attached by the previous
loader keep referencing it until the new loader re-attaches, so a restart
briefly serves from the old map before the new shape takes effect.

A pin that differs only in `map_flags`/`max_entries` is parked as
`<name>_migrating` and its entries are restored into the new map before any
program attaches; the parked pin is removed only after the restore. Restore
writes use `BPF_NOEXIST`, so repeating it after a crash never overwrites a
newer entry. Entries dropped by a cap shrink are logged and do not block the
unpark; any other write failure (`ENOMEM`, `EINVAL`, ...) fails the start with
the parked pin kept, and the next start retries from it. A crash-looping start
leaves the dataplane on the previous maps: the programs of the last successful
start stay attached and keep serving from the old pins. The controller posts a
best-effort `MapRestoreFailed` Warning Event (Node and Pod) with an
errno-specific remediation before exiting non-zero. Only `HASH`/`LRU_HASH`
pins are migrated (`BPF_NOEXIST` on an `ARRAY` slot never writes); any other
resized type is recreated empty. Dev/test hook (only in builds with the
`fault-hooks` cargo feature): `BEEP_FAULT_ABORT_BEFORE_RESTORE=1` makes the loader exit after creating the
new maps and before restoring them, to exercise that recovery
(`scripts/smoke-remote.sh`, "crash-safe migration").

First upgrade to the `FRONT_META` + `FRONT_ENDPOINTS` layout starts with an
empty `FRONT_META`: until the controller's first reconcile fills it, new
flows pass to the host unbalanced (an absent front is not a front).

## Prototype gates — go/no-go before Phase 3

1. **Return path works cross-node on real disjoint subnets** — Lima
   alone can't validate a Geneve round trip.
2. **Measured RSS on a real 1GB/1vCPU node**, not the ~4–7 MiB estimate
   (pre-allocation can hide a floor until run, per loxilb).
3. **Userspace RSS and kernel eBPF-map memory independently and
   continuously monitorable** (`ebpf-toolchain-aya.md`), not assumed
   stable.

## Settled wire-format decisions (2026-09-03)

- **IPv4 fragments are never L4**: a fragmented datagram to a front is
  unsupported. No hook reads ports from a fragment or creates or looks up a
  flow row for one. Ingress passes a non-first fragment (its ports are
  payload bytes, so no front can be identified) and drops a first fragment
  that hits a front; egress passes or drops a fragment per the next
  item, never translating it; Geneve decap
  drops a fragmented inner IPv4 TCP/UDP packet (the kernel reassembles a
  fragmented outer Geneve packet before decap). Clients to a front must avoid fragmentation (PMTU
  discovery, MSS clamping, or a smaller UDP payload). IPv6 fragments carry
  an extension header and are already not parsed as L4.

- **Backend replies must fit the path MTU.** A fragment has no L4 ports to
  key the reverse flow on, so beep cannot un-NAT it, and a pod's fragmented
  reply (for example a large UDP DNS answer) would leave the uplink with the
  pod's own source address: the client discards it and the pod IP leaks.
  Fragment translation (IP-ID tracking) is rejected for now. The egress hook
  instead drops a TCP/UDP fragment, IPv4 or IPv6 with the Fragment header
  directly after the base header, only when all of these hold: the source is
  one of this node's backend pods (`POD_TARGETS`); the source is not a node
  address (`NODE_ALLOW`: a hostNetwork backend's pod IP is its node IP, and
  overlay outer packets carry node addresses); and the destination is neither
  inside `--pod-cidr` (`CONFIG`, per family) nor a node address. Everything
  else passes, so in-cluster traffic is never touched. Drops are counted in
  `FRONT_MISSES` slot 3. The drop is armed by `CONFIG.node_allow_ready`, set
  once `NODE_ALLOW` holds the node addresses (controller: first complete Node
  list; loader: `--node-ip` seeding) and cleared on every start; until then
  everything passes. An IPv6 fragment whose inner protocol is not TCP/UDP
  passes. Services must therefore keep replies within the path
  MTU: clamp TCP MSS, or size UDP payloads to the pod MTU (for DNS, a smaller
  EDNS buffer so large answers truncate to TCP). A fragment behind other IPv6
  extension headers is not recognised and passes. Residual: on a routed CNI
  that does not masquerade, a pod's own fragmented UDP to an external host
  matches the same conditions and is also dropped. Node-address coverage is
  `NODE_ALLOW`, one underlay address per node and family, so a hostNetwork
  backend on an address that is not its node's recorded underlay address is
  treated as a pod.

- **Geneve option encoding**: raw pod IP plus the wire-order target port
  for the pod identifier, raw `FRONT_IP:FRONT_PORT` for the front-IP echo.
  Both TLVs have two forms of one type: 12 bytes for an IPv4 address (4 B TLV
  header, 4 B address, 2 B port, 2 B pad; length word 2) and 24 bytes for
  IPv6 (16 B address; length word 5). Decap accepts only those two
  class/type/length combinations, using the option length the kernel
  reports, and drops anything else. Inner L3 ≤ underlay MTU − overhead, where
  overhead is outer IP (20/40) + 8 + 8 + option: 48 on a v4 underlay and 68
  on v6 for IPv4 traffic, 60 and 80 for IPv6 traffic. The pod MTU is one
  value per node, so it is sized for the 24-byte option whenever any pod or
  front is IPv6. `geneve0` is an L3 device created with `innerprotoinherit`,
  so the inner packet has no Ethernet header and the Geneve protocol type is
  0x0800/0x86DD. Compact alternatives cost a map-ordering/id-collision
  surface for little savings — the echo is load-bearing (see Conntrack), not
  cosmetic. The backend's decap reads the target port from the option and
  never looks the front up.
- **Front-IP↔PodIP NAT placement**: DNAT on the backend (step 4),
  un-DNAT on the ingress (step 7), reusing the step-2 write. Gates
  Phase 2 (mayor-g7jh2).
- **Backend reverse-flow key uniqueness**: keep the full 5-tuple key; on
  a cross-Service collision (shared Pod:targetPort, reused client source
  port), remap the backend's source port, un-remapping on return —
  closes UDP. QUIC is **not** exempt (see Conntrack).
- **Flow-row reclaim and idle GC**: the remap window is 16 synthetic
  ports per front, so rows of finished flows must not live on until LRU
  eviction, or stale rows from other fronts pin it shut and new colliding
  connections are dropped. `FlowValue::flags` (forward and reverse rows)
  carries two FIN-seen bits, a closed bit and one parity bit per protocol
  class.
  - **TCP close**: no packet ever deletes a row, since the packet that
    triggers a delete can itself be lost on the underlay and leave the peer
    retransmitting into a miss (the pod's FIN into a return-path miss left
    it in LAST-ACK). Instead, on RST in either direction, or once a FIN has
    been seen in both directions, the datapath marks the row closed, like
    TIME_WAIT. A closed row keeps forwarding both ways (the pod's
    retransmitted FIN, the client's final ACK), and the controller's short
    (UDP-interval) sweep reclaims it with its port memo; a closed TCP row
    is not subject to the TCP backstop. Every packet a closed row still
    passes renews the linger. A SYN on the same 4-tuple clears the FIN and
    closed bits, so a reused tuple is a new connection, not a row doomed by
    the sweep. The remap occupancy probe treats a closed row as free, so a
    burst of short connections does not pin the 16-slot window until the
    sweep; the new connection overwrites that row. A late packet of the old
    connection (a retransmit within the linger) then meets the new flow's
    row, the same exposure as TIME_WAIT assassination. beep does not
    validate TCP sequence numbers, so a stray or out-of-window RST (one the
    endpoint kernel would ignore) still marks a live flow closed; if that
    flow then idles past the short sweep, it is reclaimed after 2-4 min and
    the connection breaks. This is milder than the earlier delete-on-RST
    behaviour; sequence-number tracking is the deferred fix, pursued only
    if measured QoS issues appear. The first FIN alone
    never closes, so a half-closed connection keeps working. An RST for a
    flow with no row creates none. (`beep_common::flow_step`.) The flag word
    is updated by whole-value read-modify-write from several paths, not
    atomically: a lost race can drop a FIN or closed bit, a stray row the
    idle sweep frees.
  - **Idle GC**: `CONFIG` holds a global parity per class (UDP, TCP). A
    matched packet copies it into its row's bit only when it differs (at
    most one write per row per interval). Every interval the controller
    deletes the class's rows whose bit differs (and memos with no surviving
    reverse row), then flips the parity; userspace only deletes. A row
    idle 1-2 intervals is reclaimed. Defaults: UDP 120 s (kernel UDP stream
    timeout), TCP backstop 12 h (kube-proxy established 24 h); both are
    configurable (`deploy/README.md`). The sweep re-reads each candidate
    right before deleting it and skips rows refreshed since its snapshot,
    runs on wall-clock interval boundaries, and the parity is kept across
    controller restarts, so restarts never starve the backstop. Accepted
    residual: a packet racing a sweep delete re-creates the row, and an idle flow swept after an
    endpoint change may re-pin to a new backend, as after a NAT timeout.

## References

`bd show mayor-0gpqp`/`mayor-fhfro`; `cni-svclb-landscape.md`;
`kubernetes-retired/blixt`; RFC 9000; `draft-ietf-quic-load-balancers-21`.
