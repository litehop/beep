# deploy/

Manifest skeleton for the beep servicelb controller.

Install with `kubectl apply -k deploy/base` (the controller authenticates as
its ServiceAccount). To authenticate with a client-cert kubeconfig instead,
see "Authentication" and apply `kubectl apply -k deploy/overlays/client-cert`
in place of the base. `kubectl apply -f deploy/` no longer works: the
manifests live in `deploy/base/`.

- `daemonset.yaml` points at `docker.io/valerauko/beep-lb:latest`, a
  dual-arch (linux/amd64 + linux/arm64) image built by the root
  `Dockerfile` and published by `.github/workflows/delivery.yaml`'s
  `image` job. `:latest` tracks the newest `v*` release tag (see
  `docs/decisions/versioning.md`); a push to `main` alone only publishes
  a `:<sha>` image. To run a specific version or commit, override the
  image with a local `kustomize` patch rather than editing this manifest,
  e.g. to pin `v0.1.0`:
  ```yaml
  # kustomization.yaml
  resources:
    - github.com/<org>/beep/deploy/base?ref=v0.1.0
  images:
    - name: docker.io/valerauko/beep-lb
      newTag: v0.1.0
  ```
  Pin by digest in production: the `node-prep` initContainer is privileged
  on every node, so a mutable tag lets a registry push run as root
  fleet-wide on the next pod restart. `kustomize` applies the override to
  both containers:
  ```yaml
  images:
    - name: docker.io/valerauko/beep-lb
      digest: sha256:<digest of the release image>
  ```
  The base keeps `:latest` because digests exist only once a release is
  published.
- **RBAC is scoped to exactly what the design calls for:** list/watch/get on
  `Service`, `discovery.k8s.io/EndpointSlice`, and `Node` (the last needed to
  resolve an `EndpointSlice` endpoint's hosting-node IP), plus, in
  `kube-system` only, `create` on Secrets and `get` on the single Secret
  `servicelb-flow-hash-seed` (the cluster-wide backend-selection seed: the first
  controller to start creates it, the rest read it; every node must share it
  or ingress-node changes re-steer flows). Treat that Secret as sensitive:
  anyone who can read it can precompute which source ports hit which backend.
  Running controllers re-read the Secret every 30s and converge on it: a
  changed value is adopted (logged as a WARN, never the value) and a deleted
  Secret is recreated with the controller's current seed, first creator wins.
  To rotate, edit the Secret; every node switches within one poll interval.
  Flows already steered by a conntrack pin keep their backend; only new flows
  are placed with the new seed, and may land on different backends.

## Required per-cluster configuration & gotchas

Read this before deploying to any cluster other than the k3s-on-Lima dev rig
this manifest's defaults target. One of these is silent — get them right
the first time, then confirm with "Verify your deployment" below.

1. **`--pod-cidr` MUST match your cluster's real pod CIDR — this is the
   day-one gotcha.** `daemonset.yaml` defaults to k3s's own flannel CIDR,
   `10.42.0.0/16` (`deploy/base/daemonset.yaml:96`). If your cluster's actual pod
   network differs (e.g. Calico's `10.244.0.0/16`), every backend Pod is
   rejected by the controller's admission gate: an `EndpointSlice` endpoint
   is only admitted if its `pod_ip` falls inside `--pod-cidr`, or equals its
   hosting node's own IP, the hostNetwork case
   (`controller/src/reconcile.rs:211-243`). The result: `POD_TARGETS` ends
   up empty on every node, so the dataplane has no backend to deliver to.
   The controller logs a `controller: WARN N endpoint(s) rejected from
   POD_TARGETS: ...` on every reconcile while this is wrong — watch
   `kubectl logs` for it, since a `Running` Pod status alone proves
   nothing. Fix by overriding `--pod-cidr` via a local kustomize patch
   (never edit this manifest directly) to your cluster's real pod CIDR
   (`kubectl cluster-info dump | grep -i cluster-cidr`, or your CNI's own
   config), then confirm with "Verify your deployment" below.

   On a dual-stack cluster pass `--pod-cidr` once per family, e.g.
   `--pod-cidr=10.42.0.0/16` and `--pod-cidr=fd00:42::/56`. A pod IP is
   checked against the CIDR of its own family only, so a family with no
   `--pod-cidr` gets no non-hostNetwork backends. Two CIDRs of the same
   family fail controller startup.

2. **The front-IP range MUST be disjoint from the pod CIDR — LOUD if
   wrong, but hard to hit in a real cluster.** Under beep's
   node-owned-address model every node's own address doubles as a front
   IP, and a front IP inside the pod CIDR can byte-collide a forward and
   reverse flow key. The standalone `beep` loader (driven by `--fixture`
   for manual/smoke runs — not the shipped `beep-controller` DaemonSet
   binary; it requires an explicit `--pin-dir` and must never share one with
   the controller, since it prunes every front not in its `--fixture` set)
   rejects such a front at startup: `front_outside_pod_cidr`
   (`src/main.rs:195`). The DaemonSet binary itself never feeds this path a
   user-supplied front — its front IP is always a `Node` object's own
   address — so on a normally-addressed cluster (node IPs and pod IPs are
   always disjoint ranges) this can't come up in practice. Full rationale
   and the separate Service-CIDR caveat:
   `docs/design/kube-proxy-coexistence.md`.

3. **kube-proxy mode must be iptables or nftables — IPVS is unsupported.**
   Reproduced live: under IPVS mode, kube-proxy on every node ends up
   binding every *other* node's real IP as a local address, breaking
   node-to-node connectivity. Check before deploying:
   ```bash
   kubectl -n kube-system get configmap kube-proxy -o yaml | grep mode
   ```
   Full mechanism and the k3s verification recipe:
   `docs/design/kube-proxy-coexistence.md`.

4. **Node self-prep (`geneve0`, `rp_filter=0`) is automatic — nothing to do
   here.** See "Node self-prep" under "Deployment model" below; it is part
   of controller startup, not a manual step this manifest or its operator
   needs to provide.

5. **Only one uplink, `eth0`, is configured by default — add a second
   `--uplink-iface` per additional client-facing interface a node admits
   traffic on.** `daemonset.yaml` ships `--uplink-iface=eth0`
   (`deploy/base/daemonset.yaml:119`); the flag is repeatable and required —
   the loader refuses to start with none — so a node that also takes
   client traffic over e.g. a WireGuard mesh interface needs a second
   `--uplink-iface=wg0` entry alongside it, added via a local kustomize
   patch. On a mesh, list the mesh interface (`wg0`, `tailscale0`) next to the
   NIC; node-to-node Geneve follows kernel routing, beep does not steer it. A flow's reply always egresses the same uplink it arrived on
   (symmetric return) — there's no separate egress interface to configure.
   Design rationale: `docs/decisions/servicelb-multi-symmetric-uplink.md`.

6. **beep must be the cluster's only L4 load balancer.** It serves every
   `type: LoadBalancer` Service and ignores `spec.loadBalancerClass`, so a
   second controller would write `status.loadBalancer.ingress` on the same
   Services. On k3s, install with `--disable=servicelb` (the Lima rig does
   this in `scripts/k3s-up.sh`). Do not run MetalLB, kube-vip or a cloud LB
   controller alongside. L7 ingress controllers (Traefik, nginx) are fine:
   they are exposed through their own `LoadBalancer` Service, which beep
   serves.

7. **Kubernetes version.** beep supports the latest two Kubernetes minor
   versions (currently 1.36 and 1.37), rolling forward with upstream. Older
   versions are unsupported.

## Files

All under `deploy/base/`, listed by its `kustomization.yaml`;
`deploy/overlays/client-cert/` patches them for client-cert auth.

- `daemonset.yaml` — one controller pod per node (`hostNetwork: true`),
  tolerates all taints so it runs on every node including control-plane
  nodes, and mounts the host's bpffs (`/sys/fs/bpf`) so pinned programs/maps
  survive pod restarts. The main container runs `CAP_BPF` + `CAP_NET_ADMIN`
  only (no `privileged: true`, no CRI socket mount) and requires
  `appArmorProfile: Unconfined` to pin to bpffs under containerd's default
  AppArmor profile — see
  `docs/decisions/servicelb-controller-apparmor-unconfined.md`. A separate,
  privileged `node-prep` initContainer runs first for the one step that
  needs it (disabling `rp_filter`) — see
  `docs/decisions/servicelb-rp-filter-init-container.md`.
- `configmap.yaml` — `beep-config`, the sizing caps (see "Configuration").
- `rbac.yaml` — `ServiceAccount` + `ClusterRole` + `ClusterRoleBinding` (plus
  a `Role`/`RoleBinding` for the flow-hash seed Secret and one for the
  per-node Leases) for the above.

## Configuration

`configmap.yaml` (`beep-config`, `kube-system`) holds the sizing caps. The
DaemonSet loads it with `envFrom`, so each key is an environment variable of
the controller container. The ConfigMap is required: a pod whose
`beep-config` is missing stays in `CreateContainerConfigError`. A CLI flag
(e.g. from a kustomize patch) overrides the env var.

| Option | Env var (ConfigMap key) | Default | Meaning |
| --- | --- | --- | --- |
| `--max-fronts` | `BEEP_MAX_FRONTS` | 1024 | Most fronts (front address x Service port x protocol) a node holds. Under the every-node-is-a-front model that is nodes x Service ports. Sets `FRONT_META` `max_entries`. |
| `--endpoints-per-front` | `BEEP_ENDPOINTS_PER_FRONT` | 4 | Endpoints each front is sized for. Sets `FRONT_ENDPOINTS` `max_entries` = `max-fronts` x `endpoints-per-front` x 2 (8192 by default; the 2 is swap headroom for a front's next generation). |
| `--udp-idle-sweep-secs` | `BEEP_UDP_IDLE_SWEEP_SECS` | 120 | Idle-flow sweep interval for UDP. A UDP flow row no packet matched for 1-2 intervals is deleted, so the interval is also the shortest quiet gap a UDP flow can lose its backend pin after. Closed TCP rows are swept here too. |
| `--tcp-idle-sweep-secs` | `BEEP_TCP_IDLE_SWEEP_SECS` | 43200 (12 h) | Backstop sweep interval for TCP rows. Closed connections (RST, or FIN in both directions) are marked closed, keep forwarding retransmits, and are reclaimed by the UDP-interval sweep (ingress forward row and backend reverse/memo rows alike); this only frees connections that vanished without either, plus stray rows from late packets. |
| `--flow-table-max-entries` | `BEEP_FLOW_TABLE_MAX_ENTRIES` | 16384 | Conntrack rows per node (`FLOW_TABLE`), preallocated at ~140 B each (~2.25 MiB at the default). Size for the peak concurrent connections per node across both roles (ingress and backend), including long-idle ones, plus closed connections not yet reclaimed. A small cluster can lower it (a 3-node cluster with under 100 external connections needs far less). |

The defaults follow the usual timeouts: kube-proxy's TCP established timeout
is 24 h and the kernel's UDP stream timeout 30 s / 120 s, so UDP is never swept
sooner than 2 min and TCP never later than a day. A swept flow that is still
alive is re-pinned to a backend on its next packet (same hash, so usually the
same backend), like after a NAT timeout.

The two front maps are `BPF_F_NO_PREALLOC`, so their caps are ceilings: a node pays
about 16 B per slot up front (the bucket array) and entries cost memory only
as they are used.

| Map | Up front | Per used entry | Defaults, all slots used |
| --- | --- | --- | --- |
| `FRONT_META` | ~16 B x `max-fronts` | ~96 B per front | ~16 KiB + ~96 KiB |
| `FRONT_ENDPOINTS` | ~16 B x `max-fronts` x `endpoints-per-front` x 2 | ~128 B per endpoint row | ~128 KiB + ~1 MiB |

Prefer a value at or just below a power of two: the kernel rounds the bucket
array up, so a cap just above one doubles the up-front cost. A front update
that would not fit under a map's cap is refused whole with a capacity error
naming the map, and the front keeps its previous endpoints.

The flags in `daemonset.yaml`'s `args` (`--pod-cidr`, `--node-ip`,
`--uplink-iface`, ...) are per-cluster or per-node values, not part of the
ConfigMap (gotchas above). The remaining map caps are CLI-only flags with
defaults; see `beep-controller --help`.

### Changing a cap

Edit the ConfigMap, then restart the DaemonSet. Pods do not reread env vars,
so nothing happens until you do:

```bash
kubectl -n kube-system edit configmap beep-config
kubectl -n kube-system rollout restart daemonset/servicelb-controller
```

The restarted controller sees a pinned map whose `max_entries` differs from
its new definition and recreates it (a `MapShape` mismatch), copying the
old entries into the new map before any program is attached; the
controller's first reconcile then writes back whatever did not fit. This
holds for every cap, `BEEP_FLOW_TABLE_MAX_ENTRIES` included: `FLOW_TABLE` is
an LRU hash, so its rows are copied into the resized map and established
flows keep their conntrack entries. If a cap shrinks below the entries in
use, the overflow is lost: for the front maps whole fronts are kept in key
order and the controller repopulates the rest; for `FLOW_TABLE` the
connections that did not fit reset, and nothing repopulates them.

Observed on the k3s rig (2 nodes; `BEEP_MAX_FRONTS` 1024 to 1000;
`scripts/smoke-k3s-controller.sh`, leg H): the restarted controllers
showed `BEEP_MAX_FRONTS=1000` in their process environment and the pinned maps
reported `max_entries` 1000 (`FRONT_META`) and 8000 (`FRONT_ENDPOINTS`). A
TCP connection established through a front before the change was still the
same connection (same client port, same backend pod) when its 100 s request
finished after the rollout (62 s for both nodes). Fresh connections, probed
about every 0.1 s through each node's front for the whole rollout, saw 0
failures in 653 probes per node, so no new-connection window longer than one
probe interval was observed. Expect a gap only if a cap shrinks below the
fronts in use: the dropped fronts answer nothing until the controller
repopulates them.

## Node liveness Leases

Each controller renews a `coordination.k8s.io/v1` Lease `beep-node-<node>`
in `--lease-namespace` (default `beep-leases`, created by `rbac.yaml` so the
Lease Role is not bound in `kube-system`, where write access to Leases could
let a compromised beep pod hijack control-plane leader election; `NODE_NAME`
supplies the node name) every 10 s, with a 40 s duration -- the same timing Kubernetes
uses for node leases. The Lease carries the node's addresses in the
`beep.litehop.io/node-ips` annotation. Every controller lists these Leases
every ~10-15 s (10 s plus up to 5 s of jitter) and removes any
`status.loadBalancer.ingress` entry whose address has no live Lease for two
consecutive passes (a Lease annotation can lag a newly published address by
one renew). On SIGTERM a controller first publishes an empty address set in
its Lease, so a node whose beep pod is removed is dropped from every Service
within 30 s (two prune passes of at most 15 s), provided the surviving
controllers have run for at least 40 s. A controller that started T s (T under
40) before the removal cannot prune until 40 s after its own start, so it
takes up to 70 - T s: 30 s after the Lease empties or 70 s after the survivor
started, whichever is later (up to 70 s right after a rolling restart). A node
that dies without a word (power loss, SIGKILL) is dropped within 85 s of its
last renewal: its last renewal can be one pass old, then the 40 s Lease
duration, then two passes. A survivor that started after the death needs the
same 85 s counted from its own start (its first pass, up to 15 s in, starts
the 40 s expiry clock); the warm-up adds nothing. When that node's controller returns it
renews its Lease and re-adds its own entry.

SIGTERM cannot tell pod removal from a DaemonSet rolling restart, so a
restart withdraws the node too (the pinned dataplane keeps serving
meanwhile). The replacement controller publishes no Lease addresses until its
initial Node LIST completes, then renews with the full address set and
re-publishes its ingress entries after its Service/EndpointSlice LISTs. If that
happens before peers' second prune pass (under 30 s after SIGTERM) the entry is
never pruned; otherwise the node is absent from ingress from the prune until
the replacement re-publishes, with no operator action.
The withdraw itself is bounded to 5 s so a hung apiserver cannot delay exit.

The under-30 s restart case assumes the initial Node LIST is quick. If it
takes longer than the 40 s Lease duration, or keeps failing, the node's Lease
expires and peers prune it while its pinned dataplane still serves traffic.
Its address returns once the LIST completes and the Lease renews.

Liveness is judged by observation: a Lease is live while its `renewTime`
keeps changing as seen by the pruning controller's own monotonic clock, so
wall-clock skew between nodes is irrelevant. A freshly started controller
does not prune for its first 40 s and never prunes until it sees its own
Lease renewing, so a missing Lease permission cannot empty every Service's
ingress. Timings are constants (`controller/src/lease.rs`), not flags.

## Startup readiness

The controller pod is not Ready until its first Service, EndpointSlice and Node
LISTs have all completed. Until then it knows only its own `--node-ip`: no peer
underlay addresses, no Service backends, and no other family's front address.
It therefore programs no front (the pinned maps stay as the previous process
left them, so already-programmed flows keep forwarding), publishes no
`status.loadBalancer.ingress`, and renews no Lease until its Node LIST
completes (its Lease must carry the full address set). Entries it published
before a restart are left in place. When the last LIST completes it creates
`/tmp/beep-ready` (`--ready-file`) and publishes every Service's ingress, both
families as each Service's `ipFamilies` allow.

The DaemonSet's exec `readinessProbe` (`test -f /tmp/beep-ready`) reports that
state; it opens no port. The file is created once and not removed: a later
watch loss keeps the node Ready because the pinned dataplane keeps serving,
and a restarted container starts without it. A LIST that keeps failing leaves
the pod NotReady (it is never restarted for it); `kubectl rollout status
daemonset/servicelb-controller` waits on it.

## Upgrading from 0.4

Apply the new objects before the DaemonSet rolls:

1. `deploy/base/rbac.yaml` creates the `beep-leases` Namespace and the Lease Role
   (with a CSR-minted kubeconfig, also bind it in `beep-leases`; see
   "Authentication"). The DaemonSet no longer mounts the
   `beep-controller-kubeconfig` Secret or passes `--kubeconfig`; it uses its
   ServiceAccount token.
2. `deploy/base/configmap.yaml` creates `beep-config`. The DaemonSet's `envFrom`
   is required, so pods stay in `CreateContainerConfigError` without it.
3. `deploy/base/daemonset.yaml` last. It sets `NODE_NAME`; the controller requires
   `--node-name` (env `NODE_NAME`) and exits without it.

Two different things reset or keep flows, so do not confuse them:

- **The 0.4 to 0.5 upgrade flushes conntrack once.** `FLOW_TABLE` and
  `FRONT_META` change layout, so the loader recreates both empty, and
  `FRONT_ENDPOINTS` with them (the two front maps always share a fate).
  Established flows reset at the upgrade, and the front maps stay empty until
  the controller's first reconcile, so new flows pass to the host unbalanced
  until then. Schedule the rollout accordingly.
- **A later 0.5 ConfigMap change plus `rollout restart` does not drop
  established flows.** The resized maps are recreated with their entries
  copied over, `FLOW_TABLE` included; only a shrink below the rows in use
  loses flows (see "Changing a cap").

A beep pod that crash-loops after the upgrade means a map restore failed. The
controller posts a `MapRestoreFailed` Warning Event on the node and the pod
(`kubectl describe node <n>`, `kubectl get events -A --field-selector
reason=MapRestoreFailed`) naming the map, the errno and the remediation (for
`ENOMEM`, raise the pod memory limit). The previous programs keep serving on
the old maps meanwhile. Posting needs the Event `create` Roles in
`deploy/base/rbac.yaml`; without them the same text is only in the pod log. The
Pod-event Role and RoleBinding there are written for `kube-system`; if you
run the DaemonSet in another namespace, change their `namespace` (and the
ServiceAccount subject) or the Pod event is rejected with 403 and only the
Node event appears.

Test hook, compiled out of release builds: in a build with the `fault-hooks`
cargo feature, setting `BEEP_FAULT_FAIL_RESTORE_WRITE=1` on the controller
makes the first restore write fail with `ENOMEM`, to exercise this path.

Behaviour changes to expect:

- A front with no usable endpoint (count 0: `externalTrafficPolicy: Local`
  with no usable local pod and no ready pod anywhere, or a Service with no
  ready endpoints) now silently drops new connections. 0.4 answered with a TCP
  RST or ICMP port-unreachable. Established flows keep forwarding.
- Services may now spread over every ready endpoint and honour
  `externalTrafficPolicy` and `spec.trafficDistribution`; see "Service
  policy".
- `--front-meta-max-entries` and `--front-endpoints-max-entries` are gone;
  use `--max-fronts` and `--endpoints-per-front` (see "Configuration").

Full list: `CHANGELOG.md`.

## Service policy

Each node's controller derives a front's endpoints from the Service spec
(`controller/src/reconcile.rs`):

- `externalTrafficPolicy: Local` uses the ingress node's own endpoints: ready
  ones, else serving-but-terminating ones. **This deliberately deviates from
  upstream Local semantics:** a node without a usable local pod forwards to
  every ready, non-terminating endpoint cluster-wide over Geneve (client IP
  preserved) instead of dropping, so a client still holding a node's address
  after the pod moved is served. With no ready pod anywhere it uses
  serving-but-terminating pods cluster-wide; the front is count 0 (silent
  drop) only when none is serving either. It ignores
  `spec.trafficDistribution`. Once any node has a usable pod, a node without
  one removes its own address from `status.loadBalancer.ingress`. While no
  node has a usable pod (per address family), every node stays listed
  (fail-open, like a cloud LB with no healthy target), so a Service created
  before its pods still gets an ingress.
- Otherwise `spec.trafficDistribution` of `PreferSameNode`, `PreferClose` or
  `PreferSameZone` prefers local endpoints and falls back to all ready ones.
  beep has no zone model, so the latter two behave as `PreferSameNode`.
- No `trafficDistribution`, or an unknown value (logged as a WARN), spreads
  uniformly over all ready endpoints, and every node is listed in `ingress`.
- Like kube-proxy, every policy falls back to serving-but-terminating
  endpoints when no endpoint is ready, so a single-replica rollout keeps
  accepting new connections. While any endpoint is ready, terminating ones
  get no new flows.

Switching policy does not evict pinned flows; they drain naturally. Pins are
swept only when their backend pod leaves every EndpointSlice or its IP is
reused.

### Session affinity

`spec.sessionAffinity: ClientIP` makes new connections from one client IP to a
front pick the same endpoint: the backend hash leaves out the client port.
There is no affinity table, so the semantics are weaker than kube-proxy's:

- Stickiness holds while the front's endpoint set is stable. Scaling or a
  rollout changes the endpoint list and can move clients to another pod.
  Established connections stay pinned as always.
- With node-local preference (`externalTrafficPolicy: Local`, or
  `trafficDistribution` set) each ingress node hashes over its own local
  endpoints, so a client reaching different nodes can land on different pods.
  kube-proxy's affinity is likewise per node.
- `spec.sessionAffinityConfig.clientIP.timeoutSeconds` is not honoured; a
  client is not released after an idle period. A non-default value sets the
  Service condition `beep.litehop.io/SessionAffinityTimeoutIgnored` and posts a
  Warning Event.

### Port ownership

A front is `node address : port : protocol`, shared by every `LoadBalancer`
Service, so a port and protocol can be fronted by one Service per address
family. When several Services claim the same one, the oldest wins on every
node: by `metadata.creationTimestamp`, ties by namespace then name. Each
other Service:

- gets no front for that port,
- does not publish this node's address in `status.loadBalancer.ingress` unless
  one of its other ports is fronted,
- carries the condition `beep.litehop.io/PortNotFronted`, naming the port and
  the owning Service, and a Warning Event with reason `PortNotFronted`.

A Service with several ports loses only the clashing port; its other ports stay
fronted and its address stays published, since ingress is per address, not per
port. When the owner is deleted, the next oldest Service takes the port.

`--reserved-ports` (default `22,6443,10250`, comma separated, `0` disables)
lists ports that are never fronted: a front on a node address shadows the
host's own listener on that port (sshd, kube-apiserver, kubelet). A Service
port in the list is reported like a clash. Set the flag identically on every
node.

### Source ranges

`spec.loadBalancerSourceRanges` restricts which clients may open a **new**
connection to the Service's fronts. A client outside every listed CIDR is
dropped at the front on the ingress node and creates no conntrack row. An
empty or unset list admits every client, as before. IPv4 and IPv6 CIDRs are
both honoured; a range only applies to fronts of its own address family, so a
v6-only list admits no client on the Service's v4 fronts.

- The check sees the original client address: beep never source-NATs, so
  `externalTrafficPolicy: Cluster` needs no special handling.
- Only new flows are checked. A connection admitted before a range was removed
  or tightened keeps working until its conntrack rows expire (the same as
  kube-proxy, whose rules only see a connection's first packet). The cost is
  one flag test per new flow, plus one LPM-trie lookup when the Service sets
  ranges; established packets pay nothing.
- An entry that is not a CIDR fails closed: the Service's fronts admit no
  client until the list is fixed, and the Service carries the condition
  `beep.litehop.io/SourceRangesInvalid` and a Warning Event with reason
  `InvalidSourceRanges`.
- `SOURCE_RANGES` holds one row per front x allowed range (16384 rows; a front
  exists per node address and Service port). A write that finds it full fails
  the reconcile; the affected fronts admit no new client.
- Non-first IPv4 fragments of a restricted front are not inspected and pass to
  the host untouched, like every fragment of every front.

### Not supported

beep does not forward these parts of a Service, and reports each on the
Service: the condition
`beep.litehop.io/UnsupportedSpecIgnored` names what is dropped and a Warning
Event with reason `UnsupportedSpec` is posted when it appears or changes. Both
clear once the Service no longer carries the content.

- SCTP ports. Only TCP and UDP are fronted; other ports of the same Service
  keep working.
- EndpointSlice endpoints without a `nodeName` (a Service with no selector
  backed by hand-written Endpoints or EndpointSlices pointing at external
  addresses). Only pod backends on cluster nodes are load balanced.

## Security & underlay assumptions

**The Geneve underlay MUST prevent IP spoofing.** UDP 6081 is open on every
node, and `rp_filter` is disabled (see "Node self-prep"). The only
admission check on tunnelled packets is `NODE_ALLOW`: the outer source IP
must be a known peer node, otherwise the packet is dropped. That makes the
outer source IP the trust boundary, and it holds only if hosts on the
underlay cannot forge a peer's address.

Without anti-spoofing a host on the same L2 can forge a peer's address and
inject Geneve packets carrying a forged inner client IP into backends (log
poisoning, IP-ACL and segmentation bypass). Decap also takes the target port
from the peer's Geneve option with no front-map bound, so such a sender (or
any admitted peer) can name any port on a local pod. Non-peer, off-L2 and routed
senders are blocked. Close the gap with switch-enforced anti-spoofing (IP
Source Guard, Dynamic ARP Inspection, port security) or run the underlay
over WireGuard or IPsec, which makes `NODE_ALLOW` defense in depth.
Rationale: `docs/decisions/geneve-underlay-trust-model.md`.

## MTU requirement

**Risk: if the pod MTU is too large, the Geneve outer packets are fragmented,
and large transfers can stall silently where the underlay drops fragments.**
Configure the pod MTU in your CNI as described below; do not rely on the
underlay or on path MTU discovery to compensate.

**Pod MTU MUST be at most the underlay MTU minus the Geneve overhead.** beep
does not set an MTU on `geneve0` and does not clamp TCP MSS, so the pod MTU,
which your CNI owns, is the only size limit on tunnelled packets.

Overhead = outer IP (20 for v4, 40 for v6) + UDP (8) + Geneve header (8) +
beep's address option (12 for an IPv4 pod or front, 24 for an IPv6 one;
`geneve_overhead` in `common/src/lib.rs`). `geneve0` is an L3 device
(`innerprotoinherit`), so there is no inner Ethernet header. Size the pod MTU
for the largest option the node can send: **an IPv4-only cluster needs 48 B on
a v4 underlay and 68 B on a v6 underlay; a cluster with any IPv6 pod or front
(including dual-stack) needs 60 B and 80 B.** A cluster whose underlay can
carry v6 between nodes needs the v6-underlay column.

| Underlay MTU | IPv4-only: v4 / v6 underlay | With IPv6 pods: v4 / v6 underlay |
|--------------|-----------------------------|----------------------------------|
| 1500         | 1452 / 1432                 | 1440 / 1420                      |
| 1460 (GCP)   | 1412 / 1392                 | 1400 / 1380                      |
| 1280 (Tailscale `tailscale0`) | 1232 / 1212 | 1220 / 1200                     |
| 9000 (jumbo) | 8952 / 8932                 | 8940 / 8920                      |

**What happens if the pod MTU is larger.** Full-size pod packets then exceed
the underlay MTU once encapsulated. beep sets no DF bit on the outer packet and
does not ensure a Packet Too Big reaches the pod, so don't rely on path MTU
discovery to fix an oversized pod MTU. The kernel IP-fragments the outer
packet in both directions and the receiving node reassembles it before
`geneve0`; beep's decap sees only whole packets, so it does not stall the flow.
The cost is fragmentation overhead, and the flow works only while the underlay
delivers outer IP fragments. Wherever fragments are dropped or policed (cloud
firewalls and security groups, some load balancers, NAT devices, hardware
filters), large transfers stall or fail silently while small requests keep
working, which is easy to misread as an application bug. It also affects UDP
(including QUIC), where an MSS clamp would not help. Verify your underlay
rather than relying on it. Measured on a 1280-byte `tailscale0`: pod MTU 1500
fragmented the outer packets in both directions and reassembled without
failures or stalls.

**Replies must also fit the client path.** beep cannot translate IP fragments,
so a pod reply larger than the path MTU (for example a large UDP DNS answer)
would leave with the pod's own address. The uplink egress hook drops such
fragments when the destination is outside `--pod-cidr` and is not a node
(counted in `FRONT_MISSES` slot 3); the client sees a timeout. Clamp TCP MSS
and keep UDP replies within the pod MTU. On a routed CNI that does not
masquerade, a pod's own fragmented UDP to an external host is dropped too.
Limits: nothing is dropped until the node addresses are loaded (the
controller's first complete Node list, or the loader's `--node-ip`); a
hostNetwork backend on an address other than its node's underlay InternalIP is
treated as a pod; on IPv6 only a Fragment header directly after the base
header is recognised, and only TCP/UDP fragments are dropped. See
`docs/design/ebpf-lb-dataplane.md`.

Setting the pod MTU is the CNI's job. Set your CNI's MTU option. An MTU change
usually applies only to pods created afterwards; check your CNI's
documentation and restart pods as needed.

A CNI that sizes pods as `underlay - its own overhead` (for example flannel
VXLAN, 1460 - 50 = 1410) is too large by 10 B on a v4 underlay with IPv6 pods
(it fits an IPv4-only cluster); set it explicitly to the value from the table.

## Tailscale

Supported setup: run `tailscaled --netfilter-mode=nodivert` (live:
`tailscale set --netfilter-mode=nodivert`) and install an ACCEPT rule for
decapped client packets ahead of the jump to `ts-input`, on every node.

With stock rules, `ts-input` drops `saddr 100.64.0.0/10 iifname != tailscale0`.
A client whose source is a tailnet address reaches a front on another node as a
Geneve packet; the backend node decaps it onto `geneve0` and delivers it
locally, so `ts-input` drops it and the client times out. Clients outside
`100.64.0.0/10` are unaffected. The rules below are IPv4 (`iptables`) only;
no `ip6tables` equivalent is documented or tested.

```sh
iptables -I INPUT 1 -j ts-input
iptables -I INPUT 1 -i geneve0 -s 100.64.0.0/10 -d <pod-cidr> -j ACCEPT
iptables -I FORWARD 1 -j ts-forward
```

`nodivert` makes tailscaled keep its `ts-*` chains but stop jumping to them, so
the rules above are not removed when tailscaled restarts and `ts-input` and
`ts-forward` still apply to everything else, keeping the anti-spoof DROP. The
rules themselves are plain iptables rules and do not survive a reboot unless
your firewall configuration restores them. Two alternatives lose protection and are not
supported: a bare ACCEPT inserted into `ts-input` is lost when tailscaled
restarts, and `--netfilter-mode=off` drops Tailscale's `100.64.0.0/10`
anti-spoof DROP and subnet MASQUERADE.

## QUIC / HTTP/3

QUIC (HTTP/3) is balanced as ordinary UDP: each 5-tuple is pinned to one
backend for the life of the flow. Set `sessionAffinity: ClientIP` on QUIC
Services so a client whose NAT rebinds only its source port keeps its backend.

QUIC connection migration is not supported. A client that changes IP address,
or lands on a different node, loses the connection and must reconnect. See
`docs/decisions/quic-cid-keying.md`.

## Deployment model

Per `docs/design/ebpf-lb-dataplane.md`'s "Userspace control plane" section:
the controller runs per node (eBPF maps are local kernel memory, so a
central controller can't program them), loads and pins the tc-bpf programs
once, watches `Service`/`EndpointSlice`, writes maps on change, then idles —
the kernel does the packet forwarding.

Node self-prep is part of that same startup, not a separate step this
manifest or its operator needs to provide: `geneve0` (an address-less,
external-mode Geneve device) is created if it doesn't already exist, and the
reverse-path filter is disabled on `all` and `geneve0`
(`net.ipv4.conf.{all,geneve0}.rp_filter=0`). The `rp_filter` write runs in
the privileged `node-prep` initContainer, not the main container — see
`docs/decisions/servicelb-rp-filter-init-container.md` for why. That
initContainer also writes `/etc/sysctl.d/60-beep.conf` (via a single-file
`hostPath` mount of that one file, type `FileOrCreate`; the rest of
`/etc/sysctl.d` is not exposed), because on systemd hosts udev re-applies the
distro default `rp_filter=2` to each new device after creation and would
otherwise override the `/proc` write. The file name is fixed; its content
follows `--geneve-iface`. `/etc/sysctl.d` must already exist on the node
(true on every supported distro; see "Supported platforms" in the top-level
README). Without it the pod stays in Init with a `hostPath` mount error. The
file persists on the host after uninstall; see "Uninstall".

This is a deliberate, operator-decided tradeoff, not an oversight — see
`docs/decisions/geneve-rp-filter-disable.md` for the rationale and the
revisit trigger.

## Authentication

By default the controller authenticates as its own ServiceAccount
(`servicelb-controller`, bound by `deploy/base/rbac.yaml`) using the projected
token at `/var/run/secrets/kubernetes.io/serviceaccount/token` and the
cluster CA beside it, reaching the API server at
`KUBERNETES_SERVICE_HOST:KUBERNETES_SERVICE_PORT`. The DaemonSet sets
`automountServiceAccountToken: false` and declares that projected volume
itself, mounted into the controller container only: the privileged
`node-prep` initContainer never receives a token. The token is re-read
from disk every 60 s, so kubelet rotation needs no restart. TLS
verification against that CA is always on. If the token, CA or those env vars
are missing (e.g. the volume was removed) and no
`--kubeconfig` is given, the controller exits naming what is missing.

`--kubeconfig` is the alternative, and always wins when given: an X.509
client-cert kubeconfig. `deploy/base/daemonset.yaml` does not mount one; step 5
below applies the `deploy/overlays/client-cert` kustomize overlay, which adds
the `--kubeconfig=...` arg and a Secret volume and unmounts the ServiceAccount
token. The parser only reads four fields -- `server:`,
`certificate-authority-data:`, `client-certificate-data:`,
`client-key-data:` -- so any kubeconfig containing those four works,
however it was minted. `scripts/smoke-k3s-controller.sh --client-cert-auth`
runs the flow below on a k3s rig and checks the patched controller still
works with the ServiceAccount token unmounted.

**Minting one via the Kubernetes CSR API**, scoped to exactly the RBAC
`deploy/base/rbac.yaml` grants (run as a cluster admin who can approve CSRs):

```bash
# 1. Keypair + CSR for CN=beep-controller (the identity the cert authenticates as)
openssl req -new -newkey rsa:2048 -nodes \
  -keyout beep-controller.key -out beep-controller.csr \
  -subj "/CN=beep-controller"

# 2. Submit + approve a client-auth CertificateSigningRequest
kubectl apply -f - <<EOF
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: beep-controller
spec:
  request: $(base64 < beep-controller.csr | tr -d '\n')
  signerName: kubernetes.io/kube-apiserver-client
  usages: ["client auth"]
EOF
kubectl certificate approve beep-controller
kubectl get csr beep-controller -o jsonpath='{.status.certificate}' \
  | base64 -d > beep-controller.crt

# 3. Bind that identity to the SAME ClusterRole deploy/base/rbac.yaml defines --
#    a User, not the ServiceAccount rbac.yaml's own binding targets: X.509
#    client-cert auth authenticates as a distinct Kubernetes User (the
#    cert's CN), never as the DaemonSet's own ServiceAccount.
kubectl create clusterrolebinding beep-controller-csr \
  --clusterrole=servicelb-controller --user=beep-controller
kubectl create rolebinding beep-controller-csr-flow-hash-seed -n kube-system \
  --role=servicelb-controller-flow-hash-seed --user=beep-controller
kubectl create rolebinding beep-controller-csr-node-lease -n beep-leases \
  --role=servicelb-controller-node-lease --user=beep-controller

# 4. Assemble a kubeconfig with exactly the 4 fields politeia reads
kubectl config set-cluster beep --server=https://<api-server>:6443 \
  --certificate-authority=<cluster-ca.crt> --embed-certs \
  --kubeconfig=beep-controller.kubeconfig
kubectl config set-credentials beep-controller \
  --client-certificate=beep-controller.crt --client-key=beep-controller.key \
  --embed-certs --kubeconfig=beep-controller.kubeconfig
kubectl config set-context beep-controller \
  --cluster=beep --user=beep-controller --kubeconfig=beep-controller.kubeconfig
kubectl config use-context beep-controller --kubeconfig=beep-controller.kubeconfig

# 5. Ship it as a Secret and apply the overlay (it re-applies rbac.yaml,
#    configmap.yaml and daemonset.yaml with the token swapped for the Secret;
#    it expects this exact Secret name, key "kubeconfig")
kubectl create secret generic beep-controller-kubeconfig -n kube-system \
  --from-file=kubeconfig=beep-controller.kubeconfig
kubectl apply -k deploy/overlays/client-cert
```

## Uninstall

`kubectl delete -k` removes only the cluster objects. The DaemonSet leaves
state on every node, and that state keeps working (or misbehaving) with no
controller running, so clean both.

1. Delete the cluster objects (use `deploy/overlays/client-cert` instead if
   that is what you applied; it re-applies the same base resources):

   ```bash
   kubectl delete -k deploy/base
   ```

   This removes the DaemonSet, ConfigMap, RBAC and the `beep-leases`
   Namespace (`rbac.yaml`), which takes the per-node `beep-node-<node>` Leases
   with it. It does **not** remove objects that were not applied from the
   kustomization:

   - the `servicelb-flow-hash-seed` Secret in `kube-system`, created by the
     first controller at runtime. Delete it (`kubectl -n kube-system delete
     secret servicelb-flow-hash-seed`) or a later install keeps the old seed.
   - client-cert overlay only, created by hand under "Authentication": the
     `beep-controller-kubeconfig` Secret, the `beep-controller`
     CertificateSigningRequest, and the `beep-controller-csr` and
     `beep-controller-csr-flow-hash-seed` (`kube-system`) bindings. The
     `beep-controller-csr-node-lease` binding goes with the `beep-leases`
     Namespace.

2. On each node, after its controller pod is gone (a running pod re-adopts
   the pins and recreates `geneve0`):

   ```bash
   sudo rm -rf /sys/fs/bpf/beep      # TCX links + maps; the kernel detaches the programs
   sudo ip link del geneve0          # name follows --geneve-iface
   sudo rm /etc/sysctl.d/60-beep.conf
   sudo sysctl --system              # re-read sysctl.d without the beep drop-in
   ```

   - The pin directory is `--pin-dir` (default `/sys/fs/bpf/beep`), reached
     through the DaemonSet's `/sys/fs/bpf` `hostPath`. The classifiers are
     TCX links, so there are no tc filters or qdiscs to remove.
   - `geneve0` is created by the controller (`ensure_geneve_iface`) and
     persists across pod restarts.
   - `/etc/sysctl.d/60-beep.conf` is written by `node-prep` and never
     removed by the DaemonSet.
   - `node-prep` also set `net.ipv4.conf.all.rp_filter=0` at runtime only.
     Where the distro's sysctl.d sets it explicitly (Ubuntu 24.04:
     `10-network-security.conf`, `=2`), `sysctl --system` restores it;
     otherwise it stays `0` until reboot or
     `sysctl -w net.ipv4.conf.all.rp_filter=<value>`.

## Verify your deployment

Applying `deploy/base/rbac.yaml`, `deploy/base/configmap.yaml` and `deploy/base/daemonset.yaml` (with your own
`--pod-cidr` override) leaves every controller Pod `Running` even when
gotcha #1 above is misconfigured -- a healthy Pod status proves nothing
about actual delivery, and the WARN log is easy to miss across a fleet of
`Running` pods. Confirm the real thing:

1. Apply a `type=LoadBalancer` Service plus a backend that echoes the
   client's address, e.g. `traefik/whoami`:
   ```bash
   kubectl create deployment whoami --image=docker.io/traefik/whoami:latest --port=80
   kubectl expose deployment whoami --type=LoadBalancer --port=80
   ```
2. Wait for `status.loadBalancer.ingress` to list your nodes' addresses,
   then curl one:
   ```bash
   kubectl get svc whoami -o jsonpath='{.status.loadBalancer.ingress[*].ip}'
   curl http://<node-ip>:80/
   ```
   Expect **HTTP 200**, with the response body's `RemoteAddr:` reporting
   your **real curl client IP** -- not a node or Pod address. Preserving
   that source IP across the Geneve tunnel is the entire point of this LB.
3. If it doesn't work, `bpftool map dump` (pin dir defaults to
   `/sys/fs/bpf/beep`) tells you which gotcha above you hit:
   ```bash
   bpftool map dump pinned /sys/fs/bpf/beep/POD_TARGETS --json | jq length
   bpftool map dump pinned /sys/fs/bpf/beep/FLOW_TABLE --json | jq length
   ```
   - `POD_TARGETS` empty and `FLOW_TABLE` stays `0` after a request -> the
     pod-CIDR admission gate rejected the backend (gotcha #1) -- the
     forward packet is dropped before it ever reaches `FLOW_TABLE`.
   - `FLOW_TABLE` is non-zero but the client still gets no response -> the
     packet was admitted; look at node-prep/routing instead (e.g.
     `rp_filter`, a missing Geneve route) rather than the pod-CIDR gate.
