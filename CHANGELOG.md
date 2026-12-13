# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Loader and controller hardening: `BEEP_FAULT_*` fault injection is compiled
  in only with the `fault-hooks` cargo feature (release builds ignore it);
  interface names starting with `-` or `.` are rejected; the pin dir is
  created 0700 by the controller too and a symlinked pin dir is refused;
  link pins for uplinks dropped from the config are unpinned at start;
  `geneve0` L3 detection parses the `ip -j` JSON instead of matching text.

- `geneve_ingress` decap paths read the inner IP and L4 headers with one
  `bpf_skb_pull_data` plus direct packet loads instead of a helper call per
  field: the stripped eBPF object shrinks from 127,520 B to 120,936 B. A
  packet too short for its TCP/UDP header is still dropped.
- Each Service may take at most 1/4 of the steady-state `FRONT_ENDPOINTS` rows
  and 1/4 of `FRONT_META`. An over-quota Service keeps serving, truncated to
  the endpoints with the lowest IPs (and, if its fronts alone exceed the
  share, to the lowest ports), and carries a
  `beep.litehop.io/FrontQuotaExceeded` status condition with the kept and
  total counts until it fits again.
- Node `status.addresses` keep only routable unicast addresses (unspecified,
  loopback, multicast, link-local and broadcast are dropped), at most 4 per
  type; an address already claimed by another Node stays with the first
  claimant.
- The controller logs a WARN, once per change, naming the Service and
  EndpointSlice when it drops a v4-mapped (`::ffff:`) pod address. A
  `loadBalancerSourceRanges` entry inside `::ffff:0:0/96` is now invalid (the
  `InvalidSourceRanges` condition fires, the front admits nobody); write the
  range in plain v4 notation.
- When the desired `NODE_ALLOW` or `POD_TARGETS` set exceeds the pinned map's
  capacity, the controller admits new entries in ascending key order and
  refuses the rest by name (and fails the tick), instead of losing whichever
  entries hash order tried last. Entries already in the map are never displaced.

### Fixed

- An EndpointSlice author can no longer make the controller sweep another
  tenant's flows by naming its pod IP with a made-up `targetRef.uid`. A uid is
  only used when `targetRef.kind` is `Pod`, `targetRef.namespace` (if set)
  is the slice's namespace, and the pod IP is admitted (inside `--pod-cidr` or
  a hostNetwork address); an IP reported with two different uids keeps no uid
  and logs a WARN. A genuinely reused IP is still swept. The sweep itself is
  still not scoped to one Service's fronts.
- A front with more than 65535 endpoints is refused whole instead of wrapping
  its endpoint count and aliasing slots.
- The standalone loader exits non-zero, naming the fix command, when
  `--geneve-iface` is an Ethernet (L2) Geneve device, through which a TCP
  round trip was observed to time out. The README now creates `geneve0` with
  `innerprotoinherit` (Linux >= 5.18). The check runs before the pin dir is
  created, so a rejected start leaves no empty pin dir.

### Security

- The controller's `PortNotFronted` condition and Event no longer name the
  older Service that holds a contended port; they say "already claimed by an
  older Service", so a namespace cannot learn another namespace's Service names.
- The controller's `--reserved-ports` default grows from `22,6443,10250` to
  `22,2379,6081,6443,8472,10250,51820`: Services can no longer front etcd or
  the Geneve, VXLAN and WireGuard transport ports on a node address.
- `deploy/base/daemonset.yaml`: the controller container sets
  `allowPrivilegeEscalation: false`; `deploy/README.md` documents pinning the
  image by digest.

## [0.11.0] - 2026-12-11

### Changed

- **BREAKING (wire format):** the forward pod-id and return front-echo Geneve
  options are 12 B (4 B TLV header, 4 B IPv4 address, 2 B port, 2 B pad) for
  IPv4 pods and fronts, down from 24 B; IPv6 stays 24 B. Same TLV types, told
  apart by the length word (2 vs 5); decap drops any other combination. Encap
  overhead for IPv4 traffic is 48 B (v4 underlay) / 68 B (v6); the max pod MTU
  of an IPv4-only cluster on a 1500 underlay rises from 1440/1420 to
  1452/1432. Clusters with any IPv6 pod or front keep 60/80 B (1440/1420)
  (`deploy/README.md` "MTU requirement"). Nodes must run the same version.

## [0.10.0] - 2026-12-10

### Changed

- **BREAKING (wire format, kernel):** Geneve is now L3. `geneve0` is created
  with `innerprotoinherit` (Linux >= 5.18), the inner Ethernet header is gone
  and the Geneve protocol type is 0x0800/0x86DD. Encap overhead drops 14 B to
  60 B (v4 underlay) / 80 B (v6); the max pod MTU on a 1500 underlay rises from
  1426/1406 to 1440/1420 (`deploy/README.md` "MTU requirement"). Nodes must run
  the same version: a 0.9.x peer cannot decapsulate 0.10.0 traffic. The loader
  deletes and recreates an existing `geneve0` that lacks `innerprotoinherit`.

### Documentation

- `deploy/README.md` "MTU requirement": correct the 0.9.0 outer-fragment claim.
- `deploy/README.md` "Tailscale": document the `nodivert` setup for tailnet clients.

## [0.9.0] - 2026-12-10

### Added

- Flow-table new-flow counter: `FRONT_MISSES` slot 2 counts forward rows
  promoted into `FLOW_TABLE` (successful forward promotions; can slightly
  overcount when two CPUs promote the same flow concurrently). The controller's flow-table log line gains
  `new_flows=<total> (<rate>/s)`, and `scripts/sample-ebpf-memory.sh` writes
  `flow-new-rate.csv` (`ts,new_flows_total,new_flows_per_s`).

### Security

- A backend pod's fragmented reply no longer leaves the uplink with the pod's
  source address. The egress hook drops a TCP/UDP fragment (IPv4, or IPv6 with a
  Fragment header directly after the base header) when its source is a local
  backend pod and not a node address, and its destination is outside
  `--pod-cidr` and not a node address; drops are counted in `FRONT_MISSES`
  slot 3. Replies must fit the path MTU. A routed, non-masquerading CNI's pod
  to external fragmented UDP is also dropped. Nothing is dropped until the node
  addresses are loaded (`CONFIG.node_allow_ready`, set after the controller's
  first complete Node list or the loader's `--node-ip` seeding). A hostNetwork
  backend on an address other than its node's underlay InternalIP is treated as
  a pod. IPv6 coverage needs the Fragment header directly after the base header
  and an inner protocol of TCP or UDP; ICMPv6 and other fragments pass.

### Changed (BREAKING)

- `FRONT_MISSES` grew from 2 to 4 slots. The loader recreates the mismatched
  pin on start; the counters restart at zero.
- `CONFIG` carries the cluster pod CIDR per family (value grew from 16 to 96
  bytes; the mismatched pin is recreated). The loader's `--pod-cidr` is now
  repeatable, at most one per family, like the controller's.
- The skb mark on a redirected return moved from `0xbeeb0001` to `0x00003000`,
  clear of kube-proxy (`0xc000`), Cilium (`0x0f00`), Tailscale (`0xff0000`) and
  Calico (`0xffff0000`) mark bits. Hook 3 clears it again
  on the second pass, so nothing leaves the node marked.

## [0.8.0] - 2026-12-04

### Security

- `geneve0` drops every Geneve VNI other than beep's two (100 forward, 200
  return), whatever the outer source (#382).
- IPv4 fragments are never parsed as L4: they create and match no flow row. A
  first fragment that hits a front is dropped; fragmented client traffic to a
  front is unsupported (#382).
- `loadBalancerSourceRanges` is enforced in the dataplane: a client outside the
  ranges is dropped at the front and creates no flow row. An invalid CIDR admits
  nobody and sets the `beep.litehop.io/SourceRangesInvalid` condition. Flows
  already established are not re-checked (#388).
- Conntrack flood protection: new flows stay in the pending tiers until
  confirmed, so unconfirmed flows cannot evict established ones. TCP is
  confirmed by a completed handshake, UDP by the pod's first reply (#393).
- `FLOW_TABLE` never evicts: a full table refuses new flows (packet dropped,
  pending row kept so a retransmit retries) and counts them in
  `flow_table_full_refused`. The controller logs refusals and occupancy, and
  sweeps closed TCP rows after about 10-20 s (#395).

### Changed (BREAKING)

- BPF map layouts changed: `FLOW_TABLE` is now a HASH, there are new
  `REV_PENDING` and `SOURCE_RANGES` maps, the `FWD_PENDING` value type changed,
  and `FRONT_MISSES` grew from 1 to 2 slots. The loader recreates the
  mismatched pins on start, so the upgrade does not fail, but those maps,
  including every conntrack row, restart empty: established connections through
  beep are reset once. The stock DaemonSet runs the loader and controller as
  one process, so rolling the DaemonSet upgrades both together (#388, #393,
  #395).
- `loadBalancerSourceRanges` is now enforced (it was ignored before): a Service
  that sets it starts dropping clients outside the listed ranges (#388).
- IPv4 fragments to a front and Geneve VNIs other than beep's are now dropped
  (#382).
- When `FLOW_TABLE` is full, new flows are refused instead of evicting
  established ones. A dead controller means the table fills and new flows are
  refused (#395).
- New flag `--rev-pending-max-entries` (default 2048) sizes `REV_PENDING`;
  conntrack map memory grows to about 3.1 MiB per node (#393).
- New flag `--reserved-ports` (default `22,6443,10250`, `0` disables): ports
  never fronted on a node address. Set it identically on every node (#383).
- Two `LoadBalancer` Services on the same port, protocol and family no longer
  overwrite each other: the oldest (`creationTimestamp`, ties by
  namespace/name) owns it on every node, and the others get no front for that
  port and the `PortNotFronted` condition (#383).
- The controller ClusterRole gains `events` `create` (Service Events). Custom
  RBAC manifests must add it (#383).

### Added

- Kubernetes Events on the Node (namespace `default`) for `FrontMapCapacity`,
  `FrontMapOutOfMemory`, `LeaseUnavailable` and `WatchForbidden`. Each posts one
  Warning when the fault starts, repeats it every 30 minutes while it persists,
  and posts a Normal `<Reason>Resolved` when it clears (#373).
- A `sessionAffinity: ClientIP` Service with a non-default
  `sessionAffinityConfig.clientIP.timeoutSeconds` (not 10800) carries a
  `beep.litehop.io/SessionAffinityTimeoutIgnored` condition: beep pins a client
  IP with no idle timeout (#373).
- Service conditions plus Warning Events for dropped content:
  `beep.litehop.io/UnsupportedSpecIgnored` for SCTP ports and endpoints without
  a `nodeName`, `beep.litehop.io/PortNotFronted` for ports another Service owns
  or that are reserved (#383).

### Fixed

- Lease requests are bounded at 5 s (politeia 0.6.0), so a dead shared HTTP/2
  connection can no longer expire a node's Lease (#389).
- A failed Lease renew retries after 2 s instead of the full renew interval
  (#392).
- A named `targetPort` resolves per EndpointSlice, so a rollout that renumbers
  it keeps serving both pod versions (#383).
- With no ready endpoint, every policy (not only `externalTrafficPolicy: Local`)
  falls back to serving-but-terminating endpoints, as kube-proxy does (#383).
- The controller re-opens BPF maps the loader re-pinned and forces a full
  resync every 5 minutes (#394).

### Performance

- Controller: a watch event that changes nothing skips the map apply, event
  bursts coalesce, Service ingress publishing reuses the event's object instead
  of a GET, the prune pass GETs only Services naming a dead node's address, and
  endpoints are selected once per Service and family (#392).

### Documentation

- QUIC/HTTP/3 behaviour, and the deferral of QUIC connection migration (#396).
- `deploy/README.md` "MTU requirement": pod MTU must be at most the underlay
  MTU minus 74 B (v4 underlay) or 94 B (v6 underlay). An oversized pod MTU
  relies on the underlay passing outer IP fragments, so large transfers can
  stall silently where fragments are dropped (#359).

### Dependencies

- politeia 0.5.0 to 0.6.0 (#369, #370, #389).
- Renovate: bytes 1.12.2, rustls 0.23.48, hyper 1.13.0, clap 4.6.10, anyhow
  1.0.105, Rust nightly-2026-11-30 and CI action pins.

### Internal

- Findings docs, CI and kernel-smoke changes, toolchain pinning, real-cloud
  evidence scripts and mayor tooling (no user-visible change).

## [0.7.1] - 2026-11-02

### Security

- New [kernel security page](docs/kernel-security.md) lists kernel CVEs in code paths beep depends on. First entry: CVE-2026-45932 (TCX detach skips the capability check), fixed in 6.6.160, 6.12.114 and 7.0. Patching the host kernel is your responsibility.
- The CI kernel-smoke pins now carry that fix (6.6.161, 6.12.115).

### Changed

- Updated to aya-ebpf 0.3.0, with no behaviour change.

### Fixed

- Deferred ingress clears before the startup LISTs no longer escalate the
  shared publish-retry backoff, so they no longer delay retries of genuinely
  failed `status.loadBalancer.ingress` publishes.
- The 0.7.0 upgrade note is corrected: custom manifests need only the exec
  `readinessProbe`; `--ready-file` defaults to `/tmp/beep-ready` and is passed
  only for a non-default path.

## [0.7.0] - 2026-10-31

### Upgrade notes / operator action required

- **Controller `--pod-cidr` is now repeatable, at most one per family.** On a
  dual-stack cluster pass it once per family, e.g.
  `--pod-cidr=10.42.0.0/16 --pod-cidr=fd00:42::/56`; without the v6 CIDR,
  non-hostNetwork v6 pod backends are rejected. Two CIDRs of the same family
  are a startup error. A single-stack cluster keeps its one flag unchanged.

- **Ingress is withheld until the startup LISTs complete.** The controller
  publishes no `status.loadBalancer.ingress` until its first Service,
  EndpointSlice and Node LISTs have all completed (previously it published
  `--node-ip`'s family alone from the first Service event). The stock
  DaemonSet now has an exec `readinessProbe` that checks the `--ready-file`
  path (`/tmp/beep-ready`), created at that point; pods report NotReady during
  startup. Custom manifests must add the probe; pass `--ready-file` only for a
  non-default path, and then point the probe at that path too. See deploy/README.md, "Startup readiness".

### Added

- `deploy/README.md` documents uninstalling beep, including the node-level
  residue it leaves behind.

### Changed

- Updated to aya 0.16, with the loader and controller adapted to its API.
- Updated politeia to v0.3.2.
- Dependency and CI-action bumps (Renovate).

### Fixed

- The "shares no address family" peer WARN no longer fires when this node has
  any address in a family the peer has (e.g. a dual-stack node with a v4
  `--node-ip` and a v6-only peer, which tunnels fine over v6).
- A Service that left `type=LoadBalancer` while the controller was down now has
  both of this node's ingress entries withdrawn; the clear is deferred until
  the initial LISTs complete instead of covering `--node-ip`'s family alone.

## [0.6.0] - 2026-10-19

### Upgrade notes / operator action required

- **Manifests moved to `deploy/base`.** Install with
  `kubectl apply -k deploy/base`; the client-cert opt-in is
  `kubectl apply -k deploy/overlays/client-cert`. `kubectl apply -f deploy/`
  no longer works.

- **The stock DaemonSet authenticates with its in-cluster ServiceAccount.** It
  no longer mounts the `beep-controller-kubeconfig` Secret or passes
  `--kubeconfig`. Operators who rely on a client-cert kubeconfig must apply the
  `deploy/overlays/client-cert` overlay.

- **The ServiceAccount token is mounted into the controller container only.**
  `deploy/base/daemonset.yaml` sets `automountServiceAccountToken: false` and
  mounts a projected `serviceaccount` volume into the controller container, not
  the privileged node-prep initContainer. Re-check any custom DaemonSet patches.

- **Supported platforms: systemd-based Linux only** (kernel 6.6+, little-endian
  x86-64/AArch64, latest two Kubernetes minors).

- **Nodes need `/etc/sysctl.d`.** node-prep writes `/etc/sysctl.d/60-beep.conf`
  to persist `geneve0` `rp_filter=0`.

- **Lost-node prune bounds.** A removed node leaves Service
  `status.loadBalancer.ingress` within 30 s of a graceful stop once the
  surviving controllers have run for 40 s, and up to 70 s right after a
  restart; a silently lost node within 85 s of the later of its last renewal
  and the survivor's start.

- **Published ingress for existing `externalTrafficPolicy: Local` Services
  changes.** While no node has a usable endpoint (per address family), every
  node is listed in `status.loadBalancer.ingress` (fail-open), so a Service
  created before its pods gets an ingress; new connections are dropped until a
  pod is usable. Once one is, only nodes with a usable local pod stay listed.

### Added

- Service `sessionAffinity: ClientIP` is honoured: a client stays pinned to one
  endpoint while the endpoint set is stable (`timeoutSeconds` is not honoured).

### Changed

- Loader `--fixture` repeated for one front now adds endpoints instead of
  keeping the last; an optional `:affinity` suffix requests ClientIP affinity.
- `FRONT_META.flags` bit 0 now means ClientIP affinity (no byte-layout change).
- **`externalTrafficPolicy: Local` now deviates from upstream semantics.** A
  node with no usable local pod forwards to the ready, non-terminating
  endpoints cluster-wide (client IP preserved) instead of dropping. The front
  is count 0 (drop) only when no pod is ready anywhere; a remote
  serving-but-terminating pod keeps only its own node published and is not a
  fallback target for other nodes.
- Dependency and CI-action bumps (Renovate).

### Fixed

- `geneve0` `rp_filter` no longer reverts to the distro default after the
  device is re-created on systemd hosts.
- The loader re-attaches pinned links severed by deleting the geneve device
  instead of crash-looping until `/sys/fs/bpf/beep` is cleaned by hand.
- The controller no longer logs WARN for idle watch timeouts or the startup
  initial-LIST wait; its watches request bookmarks.
- A removed node's address leaves Service `status.loadBalancer.ingress`
  promptly, and the controller handles SIGTERM by withdrawing its Lease
  addresses.

## [0.5.0] - 2026-10-15

### Upgrade notes / operator action required

- **beep must be the cluster's only L4 load balancer.** Disable k3s `servicelb`
  and do not run MetalLB, kube-vip or a cloud LB controller alongside; two
  controllers would write `status.loadBalancer.ingress` on the same Services.
  kube-proxy must run in iptables or nftables mode. See `deploy/README.md`
  ("Required per-cluster configuration & gotchas").

- **The loader refuses to start on kernels older than 6.6** (TCX attach).
  Upgrade nodes to Linux 6.6 or newer before rolling out 0.5.0.

- **New `beep-config` ConfigMap (`deploy/configmap.yaml`) holds the sizing
  caps.** Apply it before `deploy/daemonset.yaml`, which now loads it with
  `envFrom` (a missing ConfigMap fails the pod). `BEEP_MAX_FRONTS` (1024) and
  `BEEP_ENDPOINTS_PER_FRONT` (4) take effect on `kubectl rollout restart
  ds/servicelb-controller`; the front maps are recreated with their entries
  carried over and established flows survive. Every option, its default and
  memory cost is in `deploy/README.md` ("Configuration").

- **Controllers now keep a per-node Lease and prune dead nodes from Service
  ingress.** Apply the updated `deploy/rbac.yaml` (new `beep-leases`
  Namespace holding the Role for `coordination.k8s.io` leases, kept out of
  `kube-system` so beep cannot touch control-plane leader election; with a
  CSR kubeconfig also bind it in `beep-leases`, see `deploy/README.md`) and `deploy/daemonset.yaml` (`NODE_NAME`
  env). The controller requires `--node-name` (env `NODE_NAME`). A node whose
  beep pod stops renewing (40 s duration, 10 s renew) is removed from every
  Service's `status.loadBalancer.ingress` within about a minute.

- **Pinned maps are recreated on upgrade, flushing conntrack.** The loader
  deletes and recreates any pinned map whose type, key size, value size or
  `max_entries` differ from the new definition (one log line per map). This
  release changes `FLOW_TABLE` values from 36 to 40 bytes and `FRONT_META`
  from 8 to 12 bytes. Established flows are reset once.
- **`FRONT_META` and `FRONT_ENDPOINTS` are recreated on upgrade.** The loader
  now also compares a pinned map's `BPF_F_NO_PREALLOC` flag, and both front
  maps change from preallocated to no-prealloc (and `FRONT_META` from 4096 to
  1024 default entries). A pin whose type, key size and value size are
  unchanged (flag or `max_entries` change only, e.g. this upgrade or a changed
  `--max-fronts`/`--endpoints-per-front`) has its entries copied into the new
  map before any program is attached, so established flows see no gap; if a
  cap shrink does not fit, whole fronts are kept in key order, the loss is
  logged with counts, and the controller reconciles the rest. A layout change
  (key/value size) recreates the map empty, and established flows through
  fronts reset until the controller's first reconcile. Entries the previous
  loader's programs write after the snapshot (new flows) are not carried over.
- **Breaking flag change.** `--front-meta-max-entries` and
  `--front-endpoints-max-entries` are removed from `beep` and
  `beep-controller`. Use `--max-fronts` (default 1024, env `BEEP_MAX_FRONTS`)
  and `--endpoints-per-front` (default 4, env `BEEP_ENDPOINTS_PER_FRONT`):
  `FRONT_META` holds `max-fronts` rows and `FRONT_ENDPOINTS`
  `max-fronts x endpoints-per-front x 2` (the 2 is swap headroom).

### Fixed

- A Service that leaves `type: LoadBalancer` (e.g. patched to `ClusterIP`) now
  has beep's entries removed from `status.loadBalancer.ingress` and its fronts
  removed from the dataplane; previously the stale ingress stayed.
- The controller's `MapRestoreFailed` Warning Event (a failed map restore at
  upgrade) is verified live on k3s, and posting has an overall deadline so a
  slow apiserver cannot stall the controller. `BEEP_FAULT_FAIL_RESTORE_WRITE=1`
  makes the first restore write fail with `ENOMEM` to exercise it; test hook,
  never set it in production.
- New connections were refused (dropped at the backend node) once 16 closed
  connections had left stale remap state behind: two Services sharing a pod
  and a client reusing one source port across both remap the second flow's
  backend-facing source port, and the reverse/memo rows of finished flows were
  only ever freed by LRU eviction. A TCP flow's rows are now marked closed on
  RST, or once a FIN was seen in both directions (a half-closed connection
  stays live). A closed row keeps forwarding, so a retransmitted FIN or final
  ACK still finds it, and a new connection may reuse its remap slot; the short
  (UDP-interval) idle sweep then reclaims it with its port-remap memo, and the
  sweeps reclaim the rest.

### Added

- Idle `FLOW_TABLE` GC, swept by the controller: flow rows carry a parity bit
  that the dataplane copies from a global parity (`CONFIG`) when a packet
  matches; every sweep interval the controller deletes the rows whose bit
  differs (with their port-remap memos), then flips the parity. Idle UDP flows
  go after 1-2 `--udp-idle-sweep-secs` (env `BEEP_UDP_IDLE_SWEEP_SECS`, default
  120); TCP flows that vanish without a close go after 1-2
  `--tcp-idle-sweep-secs` (env `BEEP_TCP_IDLE_SWEEP_SECS`, default 43200 = 12 h).
  Both are in the `beep-config` ConfigMap, as is `BEEP_FLOW_TABLE_MAX_ENTRIES`
  (`--flow-table-max-entries`, default 16384); see `deploy/README.md`
  ("Configuration"). The sweep runs on wall-clock interval boundaries and the
  parity survives a controller restart.

- Front-map write failures are reported by cause: `E2BIG` (capacity), `ENOMEM`
  (kernel out of memory allocating a map element, transient) and other, each
  with its errno text. A front update that would not fit under the pinned
  map's `max_entries` is refused whole before any row is written, with a
  capacity error naming the map; fronts are applied shrinking first, then in
  key order, so the front that starves under pressure is deterministic. The
  front is left on its previous endpoints in every case.

- Node-local endpoint preference: `FRONT_META` carries a `local_count`, and
  selection prefers local endpoints when it is non-zero. Inert until the
  controller sets `local_count`.

- The controller emits every ready, non-terminating, same-family endpoint of a
  Service (previously one), with its target port and an `IS_LOCAL` flag, and
  honours Service policy:
  - `externalTrafficPolicy: Cluster` with no `spec.trafficDistribution`
    spreads uniformly over all ready endpoints.
  - `spec.trafficDistribution: PreferSameNode` prefers local endpoints and
    falls back to all; `PreferClose` and `PreferSameZone` are treated the same
    (beep has no zone model); an unknown value is logged and spreads uniformly.
  - `externalTrafficPolicy: Local` uses only endpoints on the ingress node
    (ignoring `trafficDistribution`); with no ready local pod it uses
    serving-but-terminating local pods, and with none at all the front is
    owned at count 0.
  - Each node's controller writes only its own address to
    `status.loadBalancer.ingress`; under `externalTrafficPolicy: Local` it
    removes it while the node has no usable local pod. Switching policy does
    not evict pinned flows; they drain naturally.

### Changed

- Owned fronts with no ready endpoints (count 0: eTP=Local with no usable
  local pod, 0-backend Services) now silently drop new flows instead of
  answering with a TCP RST / ICMP(v6) port unreachable, matching kube-proxy's
  hardened edge posture. Established and pending pinned flows still forward.
  A front with no `FRONT_META` row still passes to the host. The reject path
  (`beep_common::reject`) and its `REJECT_BUCKET` rate limiter are removed;
  the loader deletes a leftover `REJECT_BUCKET` pin on start.
- The forward Geneve option is now 24 bytes and carries the target port.
  Decap reads the port from the option and no longer consults the front maps.
- `FRONT_META` and `FRONT_ENDPOINTS` are `BPF_F_NO_PREALLOC`: memory is a
  bucket array (~16 B per slot of `max_entries`) plus ~96 B per front and
  ~128 B per endpoint row in use, instead of the full cap. At the 11-front
  smoke scale the two maps drop from 1.54 MB to ~0.15 MB.
- The previous endpoint generation is deleted about 2 s after a swap commits
  (it was kept until the next swap). Only a packet that loaded the old
  `FRONT_META` microseconds before the commit can still want it; established
  flows read their conntrack pin. Steady state holds one generation per front.
- The memory-smoke tripwire is 1.15x of the expected usage (bucket floors +
  entries x per-entry + the preallocated maps) instead of a flat 6 MiB, which
  stays as the gross ceiling.
- The controller reads its kubeconfig through the `politeia` crate (git
  dependency pinned to v0.1.1); the in-tree `beep-kubeconfig` crate is gone.
  It parses only an X.509 client-cert kubeconfig file; see `deploy/README.md`
  ("Kubeconfig").

### Known limitations

- kube-proxy IPVS mode is unsupported: kube-proxy binds the published ingress
  addresses (including node addresses) to `kube-ipvs0`, which breaks node
  connectivity. Use iptables or nftables mode.
- Minimum kernel is Linux 6.6; the loader fails fast on older kernels.
- Supported Kubernetes: the latest two minor versions (currently 1.36 and
  1.37), rolling forward with upstream. Older versions are unsupported.

## [0.4.0] - 2026-10-09

### Upgrade notes / operator action required

- **Controller RBAC.** The controller now creates and reads a cluster-wide
  flow-hash seed Secret, `servicelb-flow-hash-seed`, in `--seed-namespace`
  (default `kube-system`). `deploy/` ships a namespaced `Role`/`RoleBinding`
  (`create` on secrets, `get` on that one Secret) for the ServiceAccount. The
  default deployment runs the controller as the CSR-minted `beep-controller`
  user, which needs its own binding (`deploy/README.md`):

  ```sh
  kubectl create rolebinding beep-controller-csr-flow-hash-seed -n kube-system \
    --role=servicelb-controller-flow-hash-seed --user=beep-controller
  ```

  Without it the controller exits at startup (fail closed). Treat the Secret
  as sensitive: anyone who can read it can precompute backend placement
  (#190).
- **Loader `--pin-dir` is now required.** There is no default. Fixture mode
  (`--fixture`) now prunes fronts and `UPLINK_CONFIG` rows absent from the
  new invocation, and refuses the controller's pin directory (#198, #204).
- **Pinned maps are recreated on upgrade, flushing conntrack.** Pinned maps
  whose type, key size, value size or `max_entries` differ from the new
  definition are deleted and recreated at load time (one log line per map).
  This release changes: `CONFIG` 4 to 16 bytes (#190); `NODE_ALLOW` 16 to 32
  and `POD_TARGETS` 32 to 128 default entries (#158); the front maps are
  consolidated into `FRONT_META` and a generation-tagged `FRONT_ENDPOINTS`
  (#167); `TARGET_PORTS`, `LB_FRONT_MAP` and `EGRESS_DROPS` are removed (#156,
  #167); `REJECT_BUCKET` is added (#206). In-flight connections are reset
  once; plan the rollout accordingly.
- **CLI changes.**
  - `--uplink-iface`/`--geneve-iface` reject names that are empty, contain
    whitespace or `:`, or are otherwise invalid for an interface (#192, #197).
  - More `--uplink-iface` values than `UPLINK_CONFIG` holds (8) are rejected
    at startup instead of failing at map insert (#192).
  - New `--flow-hash-seed <u64>` on the bare loader (random if omitted;
    single-node rigs only) and `--seed-namespace` on the controller (#190).
  - New `--node-allow-max-entries` and `--pod-targets-max-entries`; the
    loader fails loud when one of those maps is full (#158).
  - The hidden test-only `evict-pod` one-shot takes several pod IPs (#179).
- **Behaviour change:** an uplink whose ARPHRD type is neither Ethernet (1)
  nor a known L3-only tunnel type (PPP, RAWIP, IPIP/IP6IP6, SIT, GRE/IP6GRE,
  NONE) is refused. Previously every non-Ethernet type silently got an L2
  header length of 0 (#171).
- **Behaviour change:** traffic to a front this node owns that has no ready
  backends is now answered with a TCP RST or ICMP/ICMPv6 port-unreachable
  instead of being passed to the host (#202). Replies are rate-limited
  (#206) and the front stays in place at count 0 so pinned flows drain
  (#208).

### Added

- Reject path for owned fronts with no ready backends: TCP RST, or ICMP type
  3/code 3 (v4) / ICMPv6 type 1/code 4 (UDP), so clients fail fast. Traffic
  to fronts this node does not own is unchanged (#202).
- Reject replies are rate-limited by a per-CPU token bucket (`REJECT_BUCKET`):
  100 replies/s with a burst of 25 per CPU, so the node-wide budget scales
  with CPU count. Over budget the packet is dropped, never passed to the
  host, so a spoofed-source flood is not reflected at the victim (#206).
- Ingress pin-steering and seeded flow-hash backend selection in the
  dataplane; selection is keyed by a cluster-wide seed so a client cannot
  precompute source ports that pile onto one backend (#178, #190, #195).
- Selective conntrack eviction: when a backend pod is removed, only its flows
  are swept, in one pass per map (#134, #135, #179).
- Controller dual-stack: honours `spec.ipFamilies`, publishes dual-stack LB
  ingress, parses dual-stack Nodes/EndpointSlices, picks underlay vs front
  node addresses by role, and programs each front with a same-family backend
  (#139, #141, #144, #154, #163). The dataplane's Geneve tunnel-key read is
  family-aware for a v6 underlay (#140).
- Configurable `NODE_ALLOW`/`POD_TARGETS` capacities (#158).
- Interim 6 MiB eBPF map-memory CI tripwire (#199).
- Smoke rigs: WireGuard-free 2-node cross-node, controller-driven dual-stack
  and IPv6-only-node round trips, cold-neighbour-cache, forward-underlay-
  follows-FIB, and deterministic restart-flow-continuity (#146, #166, #168,
  #177, #180, #186).

### Changed

- Front state is consolidated into `FRONT_META` plus a generation-tagged
  `FRONT_ENDPOINTS` table; legacy `vip_*` identifiers are renamed to "front"
  (#167, #169). One backend is still selected per front (see Known
  Limitations).
- The controller identifies the local node by Node identity rather than
  `--node-ip` equality, and admits hostNetwork pod IPs against the endpoint
  node's own addresses in every family (#157).
- Non-reply uplink egress that misses `FLOW_TABLE` now passes instead of
  being dropped; the `EGRESS_DROPS` counter is removed (#156).
- Loader derives requested map shapes from the embedded ELF and no longer
  does a probe load (#171).
- eBPF object trimmed to fit the shared stack and size budgets; the
  embedded-object gross-size ceiling is 128 KiB (#195, #202).
- Dependency and CI-action bumps (Renovate).

### Fixed

- **P1:** an ingress node now drops its flows to a remote backend pod that
  departs or whose IP is reused by a different pod, cluster-wide rather than
  only for local pods. A failed sweep withholds only the affected IPs'
  installs. Terminating-but-serving and probe-flapping pods keep their pinned
  flows until they leave the slice (graceful drain); new flows select ready
  endpoints only (#200). Draining backends are not swept early, and
  cluster-wide departures wait for a complete slice set.
- An owned front whose Service has no ready backends is kept at count 0
  instead of being deleted, so new connections are refused while pinned flows
  to draining pods keep working; the front is removed only when its Service
  goes away. Repeated count-0 reconciles do not bump the generation (#208).
- An EndpointSlice update that omits `endpoints` (sent once the last pod is
  gone) now empties the slice instead of being ignored, so the departed
  endpoint and its pins are removed (#208).
- Relists replace the watched set, so EndpointSlices deleted while the watch
  was disconnected are removed. Implausible relists (empty Services or
  slices, a Node list without this node, a paginated list) are refused and
  retried, and an unresolved peer Node is not treated as a mass departure
  (#203).
- After a controller restart, no front, endpoint or pod-target rewrites occur
  until Services, EndpointSlices and Nodes have all been listed, so live
  fronts no longer drop to count 0 on a DaemonSet rollout. Once listed, a
  one-time sweep removes pins to backends that left while the controller was
  down (#209).
- Departed pods stay pending until their flows are swept (#179).
- A failed reconcile is retried with backoff, and an armed retry is not
  postponed by later events (#183).
- The flow-hash seed converges on the stored Secret value after the Secret
  changes (#193).
- Pins are honoured before a count-0 front is rejected, and decap resolves a
  drained front's target port from the prior generation (#202).
- `CONFIG` layout and per-link-type uplink L2 header length are guarded; a
  pinned map whose shape differs is recreated rather than silently kept
  (#171, see upgrade notes).
- The embedded eBPF object is rebuilt when `common/` changes.
- Stale `UPLINK_CONFIG` rows and fixture fronts are pruned on loader restart
  (#198).

### Security

- `FLOW_TABLE` values no longer carry uninitialised kernel stack bytes;
  every field is fully initialised before insert (#185).
- Backend selection is seeded with a cluster-wide secret, so external clients
  cannot steer flows onto a chosen backend by choosing source ports (#190,
  #193, #195).

### Known Limitations

- One backend per front: the selection plumbing (hash, seed, pin-steering,
  generation-tagged endpoints) is in, but multi-endpoint selection is not
  enabled yet.
- Decap resolves a drained front's target port from the prior generation as
  an interim measure until the final design lands. It is reachable only on
  count-0 fronts and survives one generation swap.
- The reject rate limit is a compile-time constant (not a flag) and is per
  CPU; the node-wide reply budget grows with CPU count.
- The post-restart orphaned-pin sweep waits for a non-empty backend set, so
  pins to departed backends persist while the cluster has no backends at
  all.

## [0.3.0] - 2026-09-21

### Added

- Dual-stack (IPv4 + IPv6) inner services: Service VIPs, backends, and
  clients can now be IPv6 alongside existing IPv4 ones, with the real
  client source address preserved across a genuine cross-node hop (#116,
  #118, #119). This is **inner** dual-stack only — v4/v6 service, client,
  and backend addresses — carried over an **IPv4 Geneve outer/transport**.
  The IPv6 underlay is not yet supported; see Known Limitations.

### Fixed

- The Geneve return leg's client-bound redirect carried the L3 underlay's
  all-zero L2 header. Redirecting that packet onto a real Ethernet egress
  interface got it classified `PACKET_OTHERHOST` and dropped by the kernel.
  `try_geneve_decap_return` now synthesizes a valid L2 header when the
  return leg's uplink is Ethernet, fixing round trips where a bare-metal/
  Ethernet client-ingress node forwards to a WireGuard backend uplink
  (#121).

### Verified on Lima VMs

| Rig | Nodes | Client | Transport | Client-egress L2 | Family | Proves |
| --- | --- | --- | --- | --- | --- | --- |
| `smoke.sh` (+ CI memory-smoke) | 1 | co-located netns | local veth | Ethernet | v4 | verifier-accept, encap/decap round trip, multi-port Service, flow preservation across restart, anti-flush, in-kernel NODE_ALLOW drop |
| `smoke-wg-2node.sh --family 4` | 2 + foreign client VM | foreign | WireGuard `wg0` | tunnel (ipip) | v4 | cross-node round trip, `wg0` traversal |
| `smoke-wg-2node-dualstack.sh` (#119) | 2 | co-located netns | WireGuard `wg0` | tunnel (ipip/ip6tnl) | v4+v6 inner | concurrent v4+v6 round trips, client-IP preservation, genuine cross-node |
| `smoke-eth-ingress-2node.sh` | 2 + foreign client VM | foreign | WireGuard `wg0` | Ethernet (`eth0`) | v4 | Ethernet ingress + wg transport, symmetric return |
| `smoke-wg-2node-ethclient.sh` (#121) | 2 | co-located netns | WireGuard `wg0` | Ethernet (veth) | v4 | return-leg L2 synthesis on real Ethernet egress |

Every cross-node rig above tunnels Geneve over a real `wg0` WireGuard link;
none of them exercise a WireGuard-free cross-node path. The
`smoke-wg-2node-ethclient.sh` rig proving the #121 fix runs v4 only by
design — the bug it targets is family-agnostic, so one family is sufficient
to prove the redirect path.

### Known Limitations / Not Yet Verified

- IPv6 Geneve outer/underlay is incomplete: `geneve_ingress`'s NODE_ALLOW
  peer attestation reads `bpf_tunnel_key`'s `remote_ipv4` only, so the
  dual-stack support above is inner-only, over an IPv4 transport.
- No WireGuard-free cross-node transport has been verified; every
  cross-node rig above tunnels Geneve over `wg0`.
- All verification runs on Lima VMs, not real cloud or bare-metal hardware.
- Only a single backend Pod per node has been exercised; multi-Pod load
  balancing is not yet load-tested.
- Only a single uplink interface is exercised per node in any given rig.

## [0.2.0]

### Added

- Multi-symmetric-uplink: `--uplink-iface` is now repeatable. Each
  configured uplink gets its own L2 header and ingress-ifindex admission,
  and the reverse leg replies out the same physical uplink the client's
  packet arrived on. N=1 (single-uplink deployments) is unchanged.
- `NODE_ALLOW`: outer-Geneve peer-node attestation gate for decap.
  Populated additively (upsert-only) until the controller's own Node LIST
  is known complete (`fronts_known`), so a cold-started controller never
  wipes an already-pinned peer set on a partial view. Two ADRs formalize
  the trust model this assumes: the Geneve underlay L2 is not trustworthy
  (`NODE_ALLOW` is defense-in-depth, not a substitute for a cryptographic
  underlay like WireGuard), and the startup-blackout window is a
  deliberate security-vs-availability tradeoff, not an oversight.
- The embedded eBPF object is DWARF-stripped, and CI asserts it stays
  stripped, keeping the loader binary's embedded payload lean.

### Changed

- `deploy/`'s rp_filter node-prep now runs in a privileged initContainer
  instead of requiring the main container to hold node-wide privileges for
  its whole lifetime.
- The k3s e2e rig now deploys and verifies the commit-under-test's image
  `:sha`, not the DaemonSet's `:latest`, so cross-node tests catch
  regressions in the actual candidate build.

### Known Limitations

- Asymmetric relay/egress-interface selection is deferred: replying out a
  different uplink than the one a packet ingressed on is explicitly out of
  scope for this release.
- IPv6 dual-stack is in progress, not shipped. v0.2.0 is IPv4-only, same as
  v0.1.0.
- Single backend per Service, carried over from v0.1.0: multi-endpoint
  load balancing across several ready pods is still not implemented.
- Real-fleet fidelity remains unproven beyond the k3s-on-Lima VM rig,
  carried over from v0.1.0.

## [0.1.0]

### Added

- North-south `type=LoadBalancer` Service delivery via a
  Geneve-encapsulated, eBPF (aya, tc-bpf) dataplane with full-tuple
  conntrack.
- Single-node and cross-node delivery, proven on the k3s-on-Lima VM rig.
- Real client-IP preservation: the forward leg's DNAT rewrites only the
  destination IP/port, never the client's source IP.
- Controller memory footprint CI-gated (idle/loaded RSS tracked in the
  memory-smoke job).
- Docker Hub image `docker.io/valerauko/beep-lb`, natively pullable over
  IPv6.

### Known Limitations

- Single backend per Service. Multi-endpoint load balancing across several
  pods is not implemented; a Service with more than one ready endpoint
  gets only one of them selected. Real N-endpoint selection is deferred to
  a fast-follow release.
- Real-fleet fidelity unproven. Client-IP preservation is verified against
  the k3s-on-Lima VM rig, not against a real cloud provider's
  uRPF/NAT/IPv6 edge cases. Deferred, off the v0.1.0 path.
- Lives in the u7s monorepo's `beep/` subtree; an independent repo split
  for its own release cadence is not yet done.
