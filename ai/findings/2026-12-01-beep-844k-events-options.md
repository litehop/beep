# Kubernetes Events for beep state: options and recommendation

Bead: beep-844k

**Recommendation:** emit edge-triggered, create-only core/v1 Events (Warning on
entering a degraded state, Normal on recovery), put node-local faults on the
Node and Service-semantic faults on the Service, and carry the persistent
ignored-`timeoutSeconds` state (beep-4j3d) as a Service `status.conditions`
entry instead of an Event.

Evidence below was read from this tree (main @ 1632302) and from upstream
tags (client-go v0.32.0, kubernetes v1.32.0, cloud-provider v0.32.0), fetched
2026-12-01.

## 1. Inventory: which conditions get Events

Existing: `MapRestoreFailed` (`controller/src/event.rs:20`, posted at
`main.rs:1160`), Node (`default`) + Pod, create-only, 10 s deadline.

| Path (file:line) | Scope | Verdict |
|---|---|---|
| Front write `E2BIG`: `FailureKind::Capacity` (`src/front_swap.rs:211-225`), pre-write refusal `capacity_shortfall` (`front_swap.rs:338`), surfaced `apply.rs:265-282` | node | **Event** (Warning). Remedy text already exists (`apply.rs:303`, `capacity_hint`). |
| Front write `ENOMEM`: `FailureKind::OutOfMemory` (`apply.rs:289`) | node | **Event** (Warning); message must not blame a cap (`apply.rs:284`). |
| Other front write error `FailureKind::Other` (`apply.rs:293`) | node | **Event** (same reason family, `Other`). |
| `POD_TARGETS` write failures (`apply.rs:344-355`, `583-594`) | node | Event; folded into the same node-level "ApplyFailed". |
| Whole reconcile pass fails, retried 1 s..30 s (`main.rs:262-315`) | node | Carrier for the three rows above; not a separate Event. |
| Count-0 front: Service has no ready endpoint, front kept, new flows dropped (`reconcile.rs:638-640`; test `reconcile.rs:1903-1924` asserts it is intended) | service | **No Event.** Scale-to-zero and rollouts are normal; an Event per rollout is noise. Belongs on the beep-thl0 metrics surface (per-front endpoint count). |
| Front has only other-family endpoints, "silently drops new connections" (`watch.rs:1097-1106`, already deduped by `newly_warned`, `watch.rs:152`) | service | **Event** (Warning). A misconfiguration, already edge-detected. |
| Ingress publish failure (`main.rs:612-616`; PATCH error `status.rs:196`) | service | **Event** (Warning), but only on HTTP 403/422-class errors; a 409/5xx is retried (`status.rs:192`, `main.rs:731+`) and self-heals. |
| Node Lease renew/list/withdraw failure (`main.rs:494`, `519`, `1291`); pruning suspended when own Lease stalls (`main.rs:502`) | node | **Event** (Warning, Node), edge-triggered after N consecutive failures. |
| List/watch failure, e.g. RBAC 403 (`watch.rs:1237`, `1274`) | node | **Event** (Warning, Node) on non-410, non-idle errors only (`watch.rs:1272` is INFO). |
| Node relist refused / `--node-ip` matches no Node (`watch.rs:801`, `808`) | node | **Event** (Warning, Node). Misconfiguration with no other visible symptom. |
| Peer shares no address family (`watch.rs:1023`) | node | Defer; log only. |
| Unknown `trafficDistribution` (`reconcile.rs:408`), missing `ipFamilies` (`watch.rs:263`) | service | Defer; fires inside `from_spec` on every parse (log spam today), needs plumbing for little gain. |
| Seed re-read/recreate/adopt failures (`seed.rs:180-204`), idle sweep (`main.rs:471`) | node | Defer; log only until a user hits one. |
| ClientIP `timeoutSeconds` ignored (`reconcile.rs:230-236`) | service | **Condition, not Event** (section 5). |
| Recovery to healthy | n/a | **Event** (Normal), only after a Warning was emitted for the same key. |

Not proposed: a per-pass `Reconciled` Event (the bead title). It would be one
write per pass per Service with no information a metric (`beep-thl0`
reconcile success/failure counters) does not carry better.

## 2. involvedObject

- **Node** for anything caused by one node's kernel, maps, Lease, RBAC or
  `--node-ip`. Precedent: kubelet records node events against the Node with
  `uid = name`, in `default` (`event.rs:22-23, 75`); the kubelet's own
  `NodeReady`/`NodeNotReady`/`NodeNotSchedulable` are Node events
  (`pkg/kubelet/kubelet_node_status.go:725`, `kubelet/events/event.go:53-54`).
  Why not Service: every node's controller hits the same front-map fault, so a
  Service Event would be K writers (K = nodes) naming one object, and the
  Service owner cannot fix a node's `--front-map-entries`.
- **Service** for anything the Service owner can fix (other-family endpoints,
  rejected publish). Precedent: cloud-provider's service controller posts
  `SyncLoadBalancerFailed`, `UnAvailableLoadBalancer`, `EnsuredLoadBalancer`
  on the Service (`cloud-provider/controllers/service/controller.go:341, 447,
  424`).
- **Pod**: keep only for `MapRestoreFailed`, where the pod is the thing
  crash-looping. Do not add Pod events for the rest: `kubectl describe pod`
  duplicates the Node event for no new reader.

## 3. Normal vs Warning

Warning when beep is dropping or failing to program traffic; Normal only for
recovery. Precedent: kubelet emits Normal for `NodeReady`
(`nodestatus/setters.go:599`), cloud-provider emits Normal for
`EnsuredLoadBalancer`/`UpdatedLoadBalancer` and Warning for every `*Failed`
(`controller.go:340-341, 424, 840-857`). `Reconciled` is not emitted.

## 4. Dedup and rate limiting

Writes today are create-only with `generateName` (`event.rs:48`), so an
unguarded retry loop makes one new object per attempt.

| Mechanism | What it does (evidence) | Cost to beep |
|---|---|---|
| client-go core/v1 recorder | Spam filter keyed on source+object+type, not reason or message (`record/events_cache.go:70-82`): burst 25, then 1 per 300 s (`:47-48`). Aggregator: after 10 similar events in 600 s collapse into one "(combined from similar events)" (`:40-41`). Repeats become PATCH `count++`. 12 tries, 10 s sleep, queue 1000, drop when full (`record/event.go:39-43, 194`). | Needs `patch`+`update` on events; a Rust reimplementation of an LRU. |
| events.k8s.io/v1 series | `Series.Count++` heartbeat updates; finish after 6 min, refresh 30 min (`tools/events/event_broadcaster.go:50-51`). | Needs `update`; a new endpoint and body shape (`regarding`, `note`) differing from `event.rs`. |
| Edge-triggered client-side | Emit on state entry/exit only. Kubelet does exactly this: the `NodeReady` Event is recorded only when `Status` changes (`setters.go:581-601`). beep already has the pattern: `newly_warned` (`watch.rs:152`) and `RetryBackoff` (`main.rs:274`). | A `BTreeSet<key>` per process; create-only RBAC suffices. |

Write volume, one node, a front fault that fails every pass. Retry cadence is
1, 2, 4, 8, 16, 30, 30 ... s (`main.rs:264-267, 292`), so steady state is 2
passes/min. F = failing fronts, K = nodes (DaemonSet).

- Naive (one Event per failed front per pass): 2F/min/node. F=100, K=50:
  10,000/min = 167/s cluster-wide, forever.
- client-go filter on Service objects (one bucket per Service per node): 25
  burst writes each = 125,000 at onset (100 x 50 x 25), then 100 x 50 / 300 s =
  16.7/s steady.
- Edge-triggered, Node-scoped, one Event per (node, reason): K = 50 writes at
  onset, 0 steady, 50 on recovery. Per-front detail goes into one message
  (first 3 fronts + count), not one Event each.
- Edge-triggered, Service-scoped: F x K = 5,000 at onset (every node writes the
  Service Event); a deterministic name per (Service, reason) with 409-is-fine
  would cut this to ~F plus K cheap 409s, if the operator wants Service scope.

Recommendation: edge-triggered, create-only. It is two orders of magnitude
cheaper than the best client-go configuration, needs no new verbs, and is
consistent with the kubelet. Because Events live 1 h (`--event-ttl` default
`1 * time.Hour`, `pkg/controlplane/apiserver/options/options.go:125`), re-emit
the Warning every 30 min while the state persists (one write per node per 30
min = K/1800 s, 0.03/s at K=50), so a long fault stays visible. Post from a
single bounded-channel task (drop when full, like client-go's
`DropIfChannelFull`), since reconcile callbacks are sync (`main.rs:599` already
uses `tokio::spawn` for the same reason).

## 5. Events vs `status.conditions` for persistent state (4j3d)

Events are the wrong carrier for a state that never ends: a 1 h TTL deletes
them, a pod restart re-emits them, and `kubectl get svc -o yaml` cannot show
them. Upstream splits the same way:

- Persistent per-object states use conditions. The core Service API has
  `status.conditions` (`api/core/v1/types.go:5369`) with
  `LoadBalancerPortsError` / `LoadBalancerMixedProtocolNotSupported`
  (`:5351, 5354`), the closest precedent: an LB implementation reporting an
  unsupported spec feature on the Service.
- `kubectl describe service` prints `Conditions:` (`kubectl
  pkg/describe/describe.go:2909-2914`) and the Events block, so the user sees
  both in one place.
- Transitions and failures use Events (the kubelet and cloud-provider rows in
  sections 2-3).

For 4j3d: a domain-prefixed type (e.g.
`beep.litehop.io/SessionAffinityTimeoutIgnored`), status True, reason `TimeoutSecondsNotSupported`. Fire only when
`timeoutSeconds != 10800` (`DefaultClientIPServiceAffinitySeconds`,
`types.go:5250`; the apiserver always fills 10800, so every ClientIP Service
carries a value and a bare `ClientIP` check would flag all of them).

Write cost: zero extra requests if folded into the existing get-modify-patch in
`update_ingress` (`status.rs:138-199`), which already GETs the Service and
PATCHes `/status`. RBAC for it already exists (`rbac.yaml:16-17`,
`services/status` patch/update). Caveat to settle at implementation: the patch
is `merge-patch+json` (`status.rs:185`), which replaces the whole `conditions`
list, so the writer must read-modify-write the list and preserve other
writers' entries (resourceVersion already guards the race, `status.rs:171`).
All K nodes compute the same value, so `compute` returns `None` (no write)
after the first.

## 6. RBAC delta (against `deploy/base/rbac.yaml`)

Today: `events: create` Roles in `default` and `kube-system` only
(`rbac.yaml:92-143`).

- Node-scoped events (recommended set): no delta (`default`).
- Service-scoped events: need `events: create` in each Service's namespace,
  so a ClusterRole `events: create` (create cannot be narrowed by
  resourceNames, as `rbac.yaml:95` notes). That lets a compromised beep pod
  forge Events cluster-wide, which is a real widening over today's two
  namespaces. Series/aggregation would add `patch`/`update`.
- Condition: no delta.

## Minimal v1 (approve in one line)

Node-scoped, edge-triggered, create-only Warning Events with a 30-min re-emit
and a Normal on recovery for: `FrontMapCapacity` (E2BIG), `FrontMapOutOfMemory`
(ENOMEM/Other), `LeaseUnavailable`, `WatchForbidden`; plus the
ignored-`timeoutSeconds` Service condition; no Service-namespace Events, no
RBAC change, no `Reconciled` Event.

Deferred (Service Events needing the ClusterRole): other-family endpoints,
publish 403.

## Open

None that data can settle. Operator choice only: accept the cluster-wide
`events: create` ClusterRole to get Service-scoped Events, or keep v1 to the
no-delta set.
