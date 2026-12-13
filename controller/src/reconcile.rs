//! Pure (Service, EndpointSlices, NodeContext) -> desired-map-entries
//! reconciliation. No I/O, no k8s client, no aya --
//! `ServiceView`/`EndpointSliceView` are plain parsed views the eventual
//! watch layer fills in from real API objects. Kept pure so a wrong
//! map-population decision (stale entry, missed update, wrong backend) is
//! caught by a fixture-driven unit test instead of only showing up as
//! silent misrouting against a live cluster.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use beep::front_swap::DesiredFront;
use beep::{tunnel_remote_v6, wire_ip_v6};
use beep_common::{
    wire_port, FrontEndpoint, LbFrontBackend, LbFrontKey, SourceRangeData, ENDPOINT_FLAG_IS_LOCAL,
    FRONT_FLAG_CLIENT_IP_AFFINITY, FRONT_FLAG_SOURCE_RANGES,
};

use crate::source_ranges::SourceRanges;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    fn as_ip_proto(self) -> u8 {
        match self {
            Protocol::Tcp => IPPROTO_TCP,
            Protocol::Udp => IPPROTO_UDP,
        }
    }
}

/// Minimal IPv4 CIDR match, independent of the loader's own (`src/main.rs`)
/// copy: this is a userspace-only parsing concept that never crosses the
/// kernel boundary, so it doesn't belong in `beep-common` (unlike `LbFrontKey`/
/// `LbFrontBackend`, whose byte layout must stay identical on both sides).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(network: Ipv4Addr, prefix_len: u8) -> Self {
        let mask = Self::mask(prefix_len);
        Ipv4Cidr {
            network: Ipv4Addr::from(u32::from(network) & mask),
            prefix_len,
        }
    }

    // prefix_len == 0 (match everything) would overflow a `<< 32` shift
    // (Rust masks the shift amount mod 32), so it's handled as its own case
    // rather than folded into the general shift -- same reasoning as the
    // loader's `Ipv4Cidr::mask`.
    fn mask(prefix_len: u8) -> u32 {
        if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = Self::mask(self.prefix_len);
        (u32::from(ip) & mask) == (u32::from(self.network) & mask)
    }
}

impl std::fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// v6 analog of `Ipv4Cidr`, same `u128`-masked-comparison shape -- kept as
/// its own type rather than a generic one so each family's bit width (`u32`
/// vs `u128`) stays a plain, unambiguous integer operation.
// `pub`, unlike its fields/methods below: `IpCidr::V6` (a `pub` enum
// variant) holds one of these, and a variant's field type can't be less
// visible than the enum itself (`private_interfaces`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Cidr {
    network: Ipv6Addr,
    prefix_len: u8,
}

impl Ipv6Cidr {
    pub fn new(network: Ipv6Addr, prefix_len: u8) -> Self {
        let mask = Self::mask(prefix_len);
        Ipv6Cidr {
            network: Ipv6Addr::from(u128::from(network) & mask),
            prefix_len,
        }
    }

    fn mask(prefix_len: u8) -> u128 {
        if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - prefix_len)
        }
    }

    fn contains(&self, ip: Ipv6Addr) -> bool {
        let mask = Self::mask(self.prefix_len);
        (u128::from(ip) & mask) == (u128::from(self.network) & mask)
    }
}

impl std::fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// One parsed `--pod-cidr` value; `main.rs`'s CLI parser (`parse_ip_cidr`)
/// picks the variant off the network address's own family, and `PodCidrs`
/// slots it into its family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpCidr {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

/// The cluster's pod CIDRs, at most one per family, so a dual-stack cluster's
/// non-hostNetwork pods are admitted in both families while a pod IP whose
/// family has no configured CIDR is still rejected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PodCidrs {
    v4: Option<Ipv4Cidr>,
    v6: Option<Ipv6Cidr>,
}

impl PodCidrs {
    /// Fails when two CIDRs share a family: which one a pod belongs to would
    /// be ambiguous, and silently keeping one would drop the other's pods.
    pub fn new(cidrs: impl IntoIterator<Item = IpCidr>) -> Result<Self, String> {
        let mut out = PodCidrs::default();
        for cidr in cidrs {
            match cidr {
                IpCidr::V4(c) => {
                    if let Some(prev) = out.v4.replace(c) {
                        return Err(format!(
                            "--pod-cidr given twice for IPv4 ({prev} and {c}); at most one per family"
                        ));
                    }
                }
                IpCidr::V6(c) => {
                    if let Some(prev) = out.v6.replace(c) {
                        return Err(format!(
                            "--pod-cidr given twice for IPv6 ({prev} and {c}); at most one per family"
                        ));
                    }
                }
            }
        }
        Ok(out)
    }

    /// `(network, prefix_len)` of each configured family, as the dataplane's
    /// `CONFIG` pod CIDRs take them.
    pub fn entries(&self) -> Vec<(IpAddr, u8)> {
        let v4 = self.v4.map(|c| (IpAddr::V4(c.network), c.prefix_len));
        let v6 = self.v6.map(|c| (IpAddr::V6(c.network), c.prefix_len));
        v4.into_iter().chain(v6).collect()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => self.v4.is_some_and(|c| c.contains(ip)),
            IpAddr::V6(ip) => self.v6.is_some_and(|c| c.contains(ip)),
        }
    }
}

impl std::fmt::Display for PodCidrs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.v4, self.v6) {
            (Some(a), Some(b)) => write!(f, "{a}, {b}"),
            (Some(a), None) => write!(f, "{a}"),
            (None, Some(b)) => write!(f, "{b}"),
            (None, None) => f.write_str("(none)"),
        }
    }
}

/// This node's own identity for reconciling a `Service`. `node_ip` is the
/// value the loader's `--node-ip` already gates `POD_TARGETS` scoping on
/// (`src/main.rs`'s `local_pod_ips`: `backend_node_ip == node_ip`); `pod_cidr`
/// is this node's own pod subnet, checked as a second, independent signal
/// before trusting an `EndpointSliceView` entry's `node_ip` as one of this
/// node's own backends -- an `EndpointSlice` object is a value another
/// component wrote, and `node_ip` alone can't be cross-checked without a
/// second field to disagree with it. A pod is admitted if it's in
/// `pod_cidr` OR it carries the hostNetwork signature (`pod_ip == node_ip`):
/// bare metal has no cloud LB / BGP virtual IP, beep fronts the node's
/// physical IP directly, so a hostNetwork pod's IP IS the node IP and must
/// be servable as a backend. An arbitrary `pod_ip` that is neither in
/// `pod_cidr` nor equal to `node_ip` is still rejected -- anti-spoof for a
/// value another (untrusted) component wrote. Locking down which
/// control-plane ports may be fronted this way is deliberately out of
/// beep's scope: that's the firewall's job (ufw/NetworkPolicy), not the
/// load balancer's. The loader's own `local_pod_ips` (node_ip-only, driven
/// by trusted fixture args, not EndpointSlice input) intentionally stays
/// laxer than this -- no loader change accompanies this relaxation.
#[derive(Clone, Copy, Debug)]
pub struct NodeContext {
    pub node_ip: IpAddr,
    pub pod_cidr: PodCidrs,
}

/// One `Service.spec.ports[]` entry: `port` is the front-facing front port,
/// `target_port` the numeric container port every endpoint serves it on,
/// stored on the front's endpoint (`FrontEndpoint::target_port`). It is `None`
/// when the number differs per EndpointSlice (a named `targetPort` whose
/// number changes across a rollout): each endpoint then carries its own
/// slice's number in `Endpoint::target_overrides`.
#[derive(Clone, Copy, Debug)]
pub struct ServicePort {
    pub port: u16,
    pub protocol: Protocol,
    pub target_port: Option<u16>,
}

/// A `type=LoadBalancer` Service's parsed view: front address plus its ports.
#[derive(Clone, Debug)]
pub struct ServiceView {
    pub front_ip: IpAddr,
    pub policy: EndpointPolicy,
    /// `spec.sessionAffinity == ClientIP` (see `client_ip_affinity`).
    pub client_ip_affinity: bool,
    pub ports: Vec<ServicePort>,
}

/// Whether `spec.sessionAffinity` asks for client-IP stickiness. The
/// dataplane pins a client IP to one endpoint while the endpoint set is
/// stable; `spec.sessionAffinityConfig.clientIP.timeoutSeconds` is
/// deliberately not read.
pub fn client_ip_affinity(session_affinity: Option<&str>) -> bool {
    session_affinity == Some("ClientIP")
}

/// One `EndpointSlice` endpoint. `node_ip` is the IP of the node hosting
/// this pod (Phase B's watch resolves the real `EndpointSlice.endpoints[].
/// nodeName` hostname to this IP via a `Node` object lookup before building
/// this view) -- needed verbatim as `LbFrontBackend.backend_node_ip`, the Geneve
/// tunnel remote for this pod's forward leg. `ports` are this endpoint's
/// resolved numeric ports; an endpoint missing a `ServicePort`'s
/// `target_port` here is excluded as a backend candidate for that specific
/// front (e.g. a Pod mid-rollout that hasn't started listening on a newly
/// added container port yet).
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub pod_ip: IpAddr,
    pub node_ip: IpAddr,
    /// Every address (underlay and front, any family) the hosting node's
    /// `Node` object reports. `node_ip` is only the one Geneve remote
    /// picked from these, so node identity must be decided against this set.
    pub node_addrs: Vec<IpAddr>,
    pub ready: bool,
    /// `conditions.terminating`: a shutting-down pod never takes new flows,
    /// even if its `ready` condition has not yet flipped.
    pub terminating: bool,
    /// `conditions.serving`: still answering although terminating, which
    /// `externalTrafficPolicy: Local` uses when no local pod is ready.
    pub serving: bool,
    pub ports: Vec<u16>,
    /// `((Service port, protocol), target port)` pairs resolved against this
    /// endpoint's own EndpointSlice, taking precedence over
    /// `ServicePort::target_port`.
    pub target_overrides: Vec<((u16, Protocol), u16)>,
    /// `endpoints[].targetRef.uid`: the owning pod's identity, absent when the
    /// slice carries no `targetRef`. Lets the controller notice a pod IP
    /// handed to a different pod (`cluster_backends`).
    pub pod_uid: Option<String>,
}

impl Endpoint {
    /// The container port this endpoint serves `port` on, or `None` when it
    /// does not serve it.
    fn target_for(&self, port: &ServicePort) -> Option<u16> {
        let target = self
            .target_overrides
            .iter()
            .find(|(service_port, _)| *service_port == (port.port, port.protocol))
            .map(|(_, target)| *target)
            .or(port.target_port)?;
        self.ports.contains(&target).then_some(target)
    }
}

/// One `EndpointSlice` object. A Service can be backed by more than one of
/// these (sharding once a Service exceeds ~100 endpoints, or per-zone
/// slicing), so `reconcile_service` takes a slice of these, not a single one.
#[derive(Clone, Debug)]
pub struct EndpointSliceView {
    pub endpoints: Vec<Endpoint>,
}

/// An endpoint hosted on THIS node (`ep.node_addrs` contains `node.node_ip`) that
/// `pod_targets_for_node`'s admission check excluded from `POD_TARGETS`
/// because its `pod_ip` matched neither `pod_cidr` nor the hostNetwork
/// signature. The rejection itself is correct anti-spoof behavior (see
/// `pod_targets_for_node`'s doc comment) -- this type exists purely so a
/// caller can log what got rejected instead of the dataplane going quietly
/// backend-less. A misconfigured `--pod-cidr` (e.g. left at a different
/// CNI's default) rejects every endpoint on every node this way, which
/// previously surfaced as no traffic delivered and nothing in any log
/// naming why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedEndpoint {
    pub pod_ip: IpAddr,
    pub reason: &'static str,
}

/// Desired `FRONT_META`/`FRONT_ENDPOINTS`/`POD_TARGETS`/`NODE_ALLOW` contents
/// for one Service, keyed exactly like the maps themselves.
#[derive(Default, PartialEq)]
pub struct DesiredEntries {
    /// Per front: the endpoint set (`FRONT_ENDPOINTS` slots) and `FRONT_META`
    /// flags. `PinnedMaps::apply` turns this into generation-swap writes
    /// (`beep::front_swap`).
    pub fronts: HashMap<LbFrontKey, DesiredFront>,
    pub pod_targets: HashSet<[u8; 16]>,
    /// Desired `SOURCE_RANGES` rows: `(key data, trie prefix_len)` of every
    /// restricted front's allowed client prefixes.
    pub source_ranges: HashSet<(SourceRangeData, u32)>,
    /// Every backend pod IP still in a slice, with its owning pod uid, if
    /// known (`cluster_backends`). Drives the departed/reused sweep in
    /// `PinnedMaps::apply`; `pod_targets` stays this node's local subset.
    pub cluster_backends: HashMap<[u8; 16], Option<String>>,
    /// Desired `NODE_ALLOW` contents: every known node's address, wrapped in
    /// `tunnel_remote_v6` (`NODE_ALLOW`'s key is `[u8; 16]`) over the
    /// host-native value -- the same convention `LbFrontBackend::
    /// backend_node_ip` uses, since `beep-ebpf`'s `geneve_ingress` checks
    /// this set against `tkey.remote_ipv4`, a kernel-tunnel-key field the
    /// kernel itself converts host<->network internally, never a raw wire
    /// byte load (`beep-ebpf`'s module doc). Same source as `fronts`'s
    /// per-Service front-IP loop (`WatchState::desired`'s
    /// `front_ips`), NOT the narrower `pod_targets_known` the
    /// pre-existing `try_geneve_decap_forward` admission check (POD_TARGETS)
    /// alone used to bound: `node_allow`'s content is the WHOLE known-node
    /// set (like `fronts`), not this node's own entry alone
    /// (like `pod_targets`), so a restart's partially-caught-up `node_ips`
    /// must never DELETE already-pinned peer entries before the full Node
    /// LIST (`fronts_known` below) is known-complete. `PinnedMaps::
    /// apply_node_allow` still upserts this set every tick
    /// regardless of `fronts_known` -- only the delete half of its sync is
    /// latched on `fronts_known` having been seen true once this process --
    /// so already-discovered peers get admitted without waiting for the
    /// full list, without reopening the restart-wipe window `fronts_known`
    /// exists to prevent.
    pub node_allow: HashSet<[u8; 16]>,
    /// Endpoints excluded from `pod_targets` by the pod-CIDR admission
    /// check -- see `RejectedEndpoint`'s doc comment. Purely observational:
    /// nothing here changes `pod_targets` itself.
    pub rejected: Vec<RejectedEndpoint>,
    /// Whether `fronts`/`node_allow` were computed from fully-listed
    /// Services, EndpointSlices and Nodes. `WatchState::desired` (the only
    /// real producer of an aggregate `DesiredEntries`) sets this to `false`
    /// until each initial LIST has completed, so `PinnedMaps::apply` knows
    /// an empty or count-0 `fronts` here means "not known
    /// yet", not "no fronts should exist" -- diffing against the latter
    /// would delete every already-programmed front that survived a
    /// controller restart. `node_allow` is upserted every tick regardless
    /// (`node_allow` field's doc comment); this flag only latches ON the
    /// destructive half of ITS sync once true, never back off.
    pub fronts_known: bool,
    /// Whether everything is listed (`fronts_known`) and `pod_targets` was
    /// computed with THIS node's own address already resolvable in `WatchState::desired`'s endpoint->node_ip
    /// lookup (`pod_targets_for_node` can only admit an endpoint whose
    /// node reports `NodeContext::node_ip` among its addresses). `false` means
    /// "this node's own Node LIST/watch entry hasn't landed yet", not
    /// "this node hosts no backends" -- in a multi-node cluster, whichever
    /// position THIS node's own entry lands at in the startup Node LIST is
    /// unrelated to every OTHER node's position, so gating this on the
    /// full list alone would still let an already-pinned local
    /// backend get wiped while unrelated nodes are still being listed.
    /// `PinnedMaps::apply` skips the destructive POD_TARGETS full-sync
    /// while this is `false`.
    pub pod_targets_known: bool,
}

impl DesiredEntries {
    /// Adds one Service's `fronts`, flagging them restricted and recording
    /// their allowed prefixes when the Service lists source ranges.
    pub fn add_source_ranges(
        &mut self,
        ranges: &SourceRanges,
        fronts: HashMap<LbFrontKey, DesiredFront>,
    ) {
        for (key, mut front) in fronts {
            if ranges.restricted() {
                front.flags |= FRONT_FLAG_SOURCE_RANGES;
                self.source_ranges.extend(ranges.rows(key));
            }
            self.fronts.insert(key, front);
        }
    }
}

#[cfg(test)]
impl DesiredEntries {
    /// Slot-0 backend per front. Panics on a drained front.
    pub(crate) fn backends(&self) -> HashMap<LbFrontKey, LbFrontBackend> {
        self.fronts
            .iter()
            .map(|(k, f)| (*k, f.endpoints[0].backend))
            .collect()
    }

    /// Slot-0 wire-order target port per front.
    pub(crate) fn target_ports(&self) -> HashMap<LbFrontKey, u16> {
        self.fronts
            .iter()
            .map(|(k, f)| (*k, f.endpoints[0].target_port))
            .collect()
    }
}

/// Which of a Service's endpoints a front uses, and how the dataplane picks
/// among them. Derived from `spec.externalTrafficPolicy` and
/// `spec.trafficDistribution` (never from EndpointSlice hints).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EndpointPolicy {
    /// Every ready endpoint, hashed uniformly (`local_count = 0`).
    #[default]
    Uniform,
    /// Every ready endpoint, local ones preferred while any exist.
    PreferLocal,
    /// Endpoints on this node (`externalTrafficPolicy: Local`); every ready
    /// endpoint cluster-wide when this node has no usable one.
    OnlyLocal,
}

impl EndpointPolicy {
    /// `externalTrafficPolicy: Local` wins and ignores `trafficDistribution`.
    /// beep has no zone model, so `PreferClose`/`PreferSameZone` are
    /// approximated by node-local preference. An unknown distribution falls
    /// back to uniform.
    pub fn from_spec(
        external_traffic_policy: Option<&str>,
        traffic_distribution: Option<&str>,
    ) -> Self {
        if external_traffic_policy == Some("Local") {
            return Self::OnlyLocal;
        }
        match traffic_distribution {
            None => Self::Uniform,
            Some("PreferSameNode" | "PreferClose" | "PreferSameZone") => Self::PreferLocal,
            Some(other) => {
                eprintln!(
                    "controller: WARN unknown spec.trafficDistribution {other:?}; \
                     spreading uniformly over all ready endpoints"
                );
                Self::Uniform
            }
        }
    }
}

/// The endpoints `policy` lets a front use, in slot order. `candidates` must
/// already match the front's port and address family.
///
/// Every policy follows kube-proxy's `CategorizeEndpoints` order: ready
/// endpoints, else serving-but-terminating ones (so a rolling update of a
/// single pod does not black-hole new connections). While any ready endpoint
/// exists, terminating ones get no new flows. `OnlyLocal` applies that order
/// to this node's own endpoints first; unlike kube-proxy, with none usable it
/// falls back to the same order cluster-wide, since beep has no
/// health-checking front to steer clients away from a node that lacks a local
/// pod.
/// Slot order is local-first only when the policy prefers local; otherwise by
/// pod IP alone, so every node derives the same slots and one flow hashes to
/// the same pod on any ingress node.
fn eligible_endpoints<'a>(
    policy: EndpointPolicy,
    candidates: &[&'a Endpoint],
    node_ip: IpAddr,
) -> Vec<&'a Endpoint> {
    let mut chosen: Vec<&Endpoint> = match policy {
        EndpointPolicy::OnlyLocal => {
            let local = local_usable_endpoints(candidates, node_ip);
            if local.is_empty() {
                ready_else_draining(candidates)
            } else {
                local
            }
        }
        _ => ready_else_draining(candidates),
    };
    if policy == EndpointPolicy::PreferLocal {
        chosen.sort_by_key(|e| (!is_local(e, node_ip), e.pod_ip));
    } else {
        chosen.sort_by_key(|e| e.pod_ip);
    }
    chosen
}

/// `candidates` that are ready and not terminating, else the serving ones that
/// are terminating.
fn ready_else_draining<'a>(candidates: &[&'a Endpoint]) -> Vec<&'a Endpoint> {
    let ready: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|e| e.ready && !e.terminating)
        .collect();
    if !ready.is_empty() {
        return ready;
    }
    candidates
        .iter()
        .copied()
        .filter(|e| e.serving && e.terminating)
        .collect()
}

/// This node's own usable endpoints for `OnlyLocal`: ready ones, else
/// serving-but-terminating ones.
fn local_usable_endpoints<'a>(candidates: &[&'a Endpoint], node_ip: IpAddr) -> Vec<&'a Endpoint> {
    let local: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|e| is_local(e, node_ip))
        .collect();
    ready_else_draining(&local)
}

/// Whether this node should list its own address in a Service's
/// `status.loadBalancer.ingress`. Only `OnlyLocal` narrows it: a node with no
/// usable local pod would silently drop every connection -- except while no
/// node anywhere has a usable pod, when every node is listed (fail-open, as a
/// cloud LB does with no healthy target). Every other policy forwards
/// cross-node, so any node running beep qualifies.
pub fn publishes_ingress(
    policy: EndpointPolicy,
    endpoints: &[&Endpoint],
    node_ip: IpAddr,
    family_is_v4: bool,
) -> bool {
    if policy != EndpointPolicy::OnlyLocal {
        return true;
    }
    let same_family: Vec<&Endpoint> = endpoints
        .iter()
        .copied()
        .filter(|e| e.pod_ip.is_ipv4() == family_is_v4)
        .collect();
    let usable_anywhere = same_family
        .iter()
        .any(|e| (e.ready && !e.terminating) || (e.serving && e.terminating));
    !usable_anywhere || !local_usable_endpoints(&same_family, node_ip).is_empty()
}

fn front_key(front_ip: IpAddr, port: &ServicePort) -> LbFrontKey {
    LbFrontKey {
        front_ip: wire_ip_v6(front_ip),
        front_port: wire_port(port.port),
        proto: port.protocol.as_ip_proto(),
        _pad: 0,
    }
}

/// The CIDR/hostNetwork admission disjunct shared by `pod_targets_for_node`
/// and `rejected_endpoints_for_node`: an endpoint is admitted if its pod_ip
/// is in this node's pod_cidr OR it carries the hostNetwork signature
/// (pod_ip is one of the endpoint's own node's addresses, in any family --
/// not `ep.node_ip`, which is coerced to the reconciling node's family). In
/// bare metal (no cloud LB, no BGP -- beep fronts the node's physical IP) a
/// hostNetwork pod's IP IS the node IP, so
/// without the second disjunct a Service backed by a hostNetwork pod would
/// be silently excluded and every forward packet dropped at decap
/// admission. Guarding which control-plane ports (6443/10250/2379/...) may
/// be fronted this way is deliberately out of scope -- that's
/// perimeter/firewall policy (ufw/NetworkPolicy), not the load balancer's
/// job. Extracted to one predicate both callers share, so a future change
/// to this condition can't silently drift between the admit path and its
/// negated, observational complement below.
fn is_admitted(ep: &Endpoint, node: &NodeContext) -> bool {
    pod_ip_admitted(ep.pod_ip, &ep.node_addrs, node)
}

/// Whether `ep` runs on this node: its hosting node's address set contains
/// this node's own address, the same identity test `pod_targets_for_node` uses.
fn is_local(ep: &Endpoint, node_ip: IpAddr) -> bool {
    ep.node_addrs.contains(&node_ip)
}

/// POD_TARGETS is this node's own local serving-set, port-agnostic by
/// design (`beep_common::egress_return_admission`'s doc comment) --
/// membership must never depend on which front port an endpoint answers,
/// only on whether THIS node hosts it and it is still present in a slice --
/// readiness is not consulted, since a terminating pod's already-pinned flows
/// need decap and return admission until the endpoint is removed. New flows
/// only ever reach ready endpoints via `FRONT_ENDPOINTS`. Deliberately
/// independent of `ServiceView` (no `front_ip`/`ports` input): unlike
/// `FRONT_META`/`FRONT_ENDPOINTS`, POD_TARGETS is EndpointSlice/local-node-derived,
/// not front-derived, so `WatchState::desired` can (and must) call this even
/// while the front set is still unknown (`nodes_listed == false`) -- see its
/// call site's comment for the restart-blackhole this independence avoids.
/// See `is_admitted` for the CIDR/hostNetwork admission check itself.
/// Arbitrary out-of-cidr pod_ips that are also != node_ip are still
/// rejected below.
pub fn pod_targets_for_node(slices: &[EndpointSliceView], node: &NodeContext) -> HashSet<[u8; 16]> {
    let mut pod_targets = HashSet::new();
    for slice in slices {
        for ep in &slice.endpoints {
            if ep.node_addrs.contains(&node.node_ip) && is_admitted(ep, node) {
                // POD_TARGETS' key is `[u8; 16]` (like NODE_ALLOW's), but wire-token
                // (`wire_ip_v6`) like `LbFrontBackend::pod_ip` -- unlike NODE_ALLOW's
                // host-native peer address, POD_TARGETS membership is checked against a
                // wire-order source IP the dataplane never asks the kernel to convert for it.
                pod_targets.insert(wire_ip_v6(ep.pod_ip));
            }
        }
    }
    pod_targets
}

/// Every endpoint still present in a slice, wherever it is hosted, keyed by
/// wire pod IP with its owning pod uid when the slice carries a `targetRef`.
/// Readiness is deliberately not consulted: a terminating-but-serving pod or
/// one flapping its readiness probe still owns its pinned flows, which end only
/// when the endpoint leaves every slice. Unlike `pod_targets_for_node` this is
/// cluster-wide: the conntrack pins a node holds for a flow name the backend
/// pod, which is usually on another node.
///
/// An IP reported with two different uids is ambiguous: it keeps no uid (so it
/// can never read as a reuse) and is returned in the second element, whatever
/// order the reports arrive in. A report without a uid makes no claim.
pub fn cluster_backends(
    endpoints: impl IntoIterator<Item = (IpAddr, Option<String>)>,
) -> (HashMap<[u8; 16], Option<String>>, BTreeSet<IpAddr>) {
    let mut claims: HashMap<IpAddr, BTreeSet<String>> = HashMap::new();
    for (pod_ip, pod_uid) in endpoints {
        claims.entry(pod_ip).or_default().extend(pod_uid);
    }
    let mut ambiguous = BTreeSet::new();
    let backends = claims
        .into_iter()
        .map(|(ip, mut uids)| {
            let uid = if uids.len() > 1 {
                ambiguous.insert(ip);
                None
            } else {
                uids.pop_first()
            };
            (wire_ip_v6(ip), uid)
        })
        .collect();
    (backends, ambiguous)
}

/// Whether a pod at `pod_ip` hosted on a node holding `node_addrs` could be a
/// real pod of this cluster: the admission test, usable without an `Endpoint`.
pub fn pod_ip_admitted(pod_ip: IpAddr, node_addrs: &[IpAddr], node: &NodeContext) -> bool {
    node.pod_cidr.contains(pod_ip) || node_addrs.contains(&pod_ip)
}

/// The observational complement of `pod_targets_for_node`: every
/// this-node-hosted endpoint that `is_admitted` excluded, paired with why.
pub fn rejected_endpoints_for_node(
    slices: &[EndpointSliceView],
    node: &NodeContext,
) -> Vec<RejectedEndpoint> {
    let mut rejected = Vec::new();
    for slice in slices {
        for ep in &slice.endpoints {
            if ep.node_addrs.contains(&node.node_ip) && !is_admitted(ep, node) {
                rejected.push(RejectedEndpoint {
                    pod_ip: ep.pod_ip,
                    reason: "pod_ip is outside the configured --pod-cidr and is not this \
                             node's own address (hostNetwork)",
                });
            }
        }
    }
    rejected
}

/// `reconcile_fronts` for the one `svc.front_ip`, plus this node's
/// POD_TARGETS and rejected endpoints, as one Service's whole desired state.
#[cfg(test)]
pub fn reconcile_service(
    svc: &ServiceView,
    slices: &[EndpointSliceView],
    node: &NodeContext,
) -> DesiredEntries {
    DesiredEntries {
        fronts: reconcile_fronts(svc, &[svc.front_ip], slices, node),
        pod_targets: pod_targets_for_node(slices, node),
        rejected: rejected_endpoints_for_node(slices, node),
        ..DesiredEntries::default()
    }
}

/// The front entries of one Service against its EndpointSlices, one set per
/// address in `front_ips`. Pure: same inputs always produce the same entries,
/// so a caller can call this on every observed change and hand the result to
/// `diff` against the maps' current contents.
///
/// Endpoint selection depends on the address family and not the address, so
/// it runs once per port and is shared by every front. Every address of
/// `front_ips` must be of `svc.front_ip`'s family; `svc.front_ip` itself is
/// not keyed unless it is listed.
pub fn reconcile_fronts(
    svc: &ServiceView,
    front_ips: &[IpAddr],
    slices: &[EndpointSliceView],
    node: &NodeContext,
) -> HashMap<LbFrontKey, DesiredFront> {
    let mut fronts = HashMap::new();
    let endpoints: Vec<&Endpoint> = slices.iter().flat_map(|s| s.endpoints.iter()).collect();

    // Fronts are NOT node-scoped (any node can be ingress for any front,
    // mirroring the loader's fixture population), so backend candidates are
    // drawn from every endpoint across every slice -- regardless of which
    // node hosts them -- not just this node's own. Only endpoints of the
    // front's own address family qualify: the Geneve inner packet keeps the
    // client's family, so a cross-family pod can never answer.
    for port in &svc.ports {
        let matching: Vec<&Endpoint> = endpoints
            .iter()
            .copied()
            .filter(|e| {
                e.target_for(port).is_some() && e.pod_ip.is_ipv4() == svc.front_ip.is_ipv4()
            })
            .collect();
        // Slots depend only on the endpoint set, so two reconciles over the
        // same input agree.
        let candidates = eligible_endpoints(svc.policy, &matching, node.node_ip);
        // No candidate still yields the front, with zero endpoints: the front
        // stays owned (FRONT_META count 0), so new flows are silently dropped and
        // pinned flows to draining backends keep their conntrack path.
        let endpoints = candidates
            .iter()
            .map(|backend| FrontEndpoint {
                backend: LbFrontBackend {
                    // Host-native, not wire_ip: the kernel's own
                    // bpf_tunnel_key.remote_ipv4 set/get converts this
                    // field itself (`src/main.rs`'s `fixture_fronts`
                    // comment) -- `tunnel_remote_v6` is that
                    // convention's dual-stack widening (`src/lib.rs`).
                    backend_node_ip: tunnel_remote_v6(backend.node_ip),
                    pod_ip: wire_ip_v6(backend.pod_ip),
                },
                target_port: wire_port(
                    backend
                        .target_for(port)
                        .expect("candidates were filtered on serving this port"),
                ),
                flags: if is_local(backend, node.node_ip) {
                    ENDPOINT_FLAG_IS_LOCAL
                } else {
                    0
                },
                _pad: [0; 4],
            })
            .collect();

        let front = DesiredFront {
            flags: if svc.client_ip_affinity {
                FRONT_FLAG_CLIENT_IP_AFFINITY
            } else {
                0
            },
            prefer_local: svc.policy != EndpointPolicy::Uniform,
            endpoints,
        };
        for front_ip in front_ips {
            fronts.insert(front_key(*front_ip, port), front.clone());
        }
    }

    fronts
}

/// The service ports `reconcile_service` left without a front because no
/// ready endpoint of the front's own address family serves them, while ready
/// endpoints of the OTHER family do: a v6 front with only v4 pods (or the
/// reverse) is a misconfiguration worth naming, unlike a Service that simply
/// has no ready endpoints yet.
pub fn ports_without_same_family_endpoint(
    svc: &ServiceView,
    slices: &[EndpointSliceView],
) -> Vec<ServicePort> {
    let serving = |port: &ServicePort, same_family: bool| {
        slices.iter().flat_map(|s| s.endpoints.iter()).any(|e| {
            e.ready
                && !e.terminating
                && e.target_for(port).is_some()
                && (e.pod_ip.is_ipv4() == svc.front_ip.is_ipv4()) == same_family
        })
    };
    svc.ports
        .iter()
        .filter(|p| !serving(p, true) && serving(p, false))
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use beep_common::unmap_ipv4;

    fn cluster_pod_cidr() -> PodCidrs {
        PodCidrs::new([IpCidr::V4(Ipv4Cidr::new(Ipv4Addr::new(10, 244, 0, 0), 16))]).unwrap()
    }

    fn node(ip: Ipv4Addr) -> NodeContext {
        NodeContext {
            node_ip: IpAddr::V4(ip),
            pod_cidr: cluster_pod_cidr(),
        }
    }

    fn node_v6(ip: Ipv6Addr, pod_cidr: PodCidrs) -> NodeContext {
        NodeContext {
            node_ip: IpAddr::V6(ip),
            pod_cidr,
        }
    }

    fn single_port_service(front_ip: Ipv4Addr, port: u16, target_port: u16) -> ServiceView {
        ServiceView {
            front_ip: IpAddr::V4(front_ip),
            policy: EndpointPolicy::PreferLocal,
            client_ip_affinity: false,
            ports: vec![ServicePort {
                port,
                protocol: Protocol::Tcp,
                target_port: Some(target_port),
            }],
        }
    }

    fn single_port_service_v6(front_ip: Ipv6Addr, port: u16, target_port: u16) -> ServiceView {
        ServiceView {
            front_ip: IpAddr::V6(front_ip),
            policy: EndpointPolicy::PreferLocal,
            client_ip_affinity: false,
            ports: vec![ServicePort {
                port,
                protocol: Protocol::Tcp,
                target_port: Some(target_port),
            }],
        }
    }

    fn ready_endpoint(pod_ip: Ipv4Addr, node_ip: Ipv4Addr, ports: Vec<u16>) -> Endpoint {
        Endpoint {
            pod_ip: IpAddr::V4(pod_ip),
            node_ip: IpAddr::V4(node_ip),
            node_addrs: vec![IpAddr::V4(node_ip)],
            ready: true,
            terminating: false,
            serving: true,
            ports,
            target_overrides: Vec::new(),
            pod_uid: None,
        }
    }

    fn ready_endpoint_v6(pod_ip: Ipv6Addr, node_ip: Ipv6Addr, ports: Vec<u16>) -> Endpoint {
        Endpoint {
            pod_ip: IpAddr::V6(pod_ip),
            node_ip: IpAddr::V6(node_ip),
            node_addrs: vec![IpAddr::V6(node_ip)],
            ready: true,
            terminating: false,
            serving: true,
            ports,
            target_overrides: Vec::new(),
            pod_uid: None,
        }
    }

    // A conntrack keying bug corrupts routing silently instead of failing
    // loudly (beep-common's own module doc), so the exact wire bytes this
    // reconcile fn hands to FRONT_META/FRONT_ENDPOINTS are pinned here the same
    // way beep-common pins `wire_ip`/`wire_port` themselves.
    #[test]
    fn reconcile_wire_encodes_addresses_exactly_like_the_loader() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![ready_endpoint(
                Ipv4Addr::new(10, 244, 0, 9),
                node_ip,
                vec![8080],
            )],
        }];

        let desired = reconcile_service(&svc, &slices, &node(node_ip));

        assert_eq!(
            desired.fronts.len(),
            1,
            "exactly one front port was configured, so exactly one front is expected"
        );
        let (key, backend) = desired.backends().into_iter().next().unwrap();
        let front_wire = unmap_ipv4(&key.front_ip)
            .expect("a v4 front stored via ipv4_mapped_v6 must unmap back to a wire value");
        assert_eq!(
            front_wire.to_le_bytes(),
            [10, 0, 0, 1],
            "front wire encoding regressed vs beep_common::wire_ip's dotted-octet pin -- a \
             regression here corrupts every packet matched against this front"
        );
        assert_eq!(
            key.front_port.to_le_bytes(),
            [0, 80],
            "front port wire encoding regressed vs beep_common::wire_port's network-byte-order pin"
        );
        let pod_wire = unmap_ipv4(&backend.pod_ip)
            .expect("a v4 pod IP stored via ipv4_mapped_v6 must unmap back to a wire value");
        assert_eq!(
            pod_wire.to_le_bytes(),
            [10, 244, 0, 9],
            "backend pod_ip wire encoding regressed -- the dataplane would stamp the wrong \
             Geneve pod-identifier option"
        );
        let backend_node_native = unmap_ipv4(&backend.backend_node_ip).expect(
            "a v4 backend node IP stored via ipv4_mapped_v6 must unmap back to a native value",
        );
        assert_eq!(
            backend_node_native,
            u32::from(node_ip),
            "backend_node_ip must stay host-native (unconverted): the kernel's own \
             bpf_tunnel_key.remote_ipv4 set/get converts it, so pre-converting here would \
             double-flip the byte order and misdirect the Geneve tunnel"
        );
        let target_port = desired
            .target_ports()
            .get(&key)
            .copied()
            .expect("target port must be recorded");
        assert_eq!(
            target_port.to_le_bytes(),
            [0x1F, 0x90],
            "target port wire encoding regressed vs beep_common::wire_port's pin (8080)"
        );
    }

    fn plan_for(
        current: &DesiredEntries,
        next: &DesiredEntries,
    ) -> Vec<beep::front_swap::FrontPlan> {
        // Replays `current` through the planner into an in-memory pair of
        // maps, then plans `next` against them -- the same read-back-and-plan
        // loop `PinnedMaps::apply` runs against the pinned maps.
        let mut meta = HashMap::new();
        let mut endpoints = HashMap::new();
        for plan in beep::front_swap::plan_front_writes(
            &meta,
            &endpoints,
            &current.fronts,
            true,
            &HashSet::new(),
        ) {
            for step in plan.steps {
                match step {
                    beep::front_swap::FrontWrite::PutEndpoint(k, v) => {
                        endpoints.insert(k, v);
                    }
                    beep::front_swap::FrontWrite::PutMeta(k, v) => {
                        meta.insert(k, v);
                    }
                    beep::front_swap::FrontWrite::DeleteEndpoint(k) => {
                        endpoints.remove(&k);
                    }
                    beep::front_swap::FrontWrite::DeleteMeta(k) => {
                        meta.remove(&k);
                    }
                }
            }
        }
        beep::front_swap::plan_front_writes(&meta, &endpoints, &next.fronts, true, &HashSet::new())
    }

    // A Service's first-ever reconcile against empty maps: this is what a
    // freshly created type=LoadBalancer Service must produce, or new
    // Services silently never get routed to.
    #[test]
    fn new_service_programs_one_endpoint_and_publishes_meta_with_count_one() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![ready_endpoint(
                Ipv4Addr::new(10, 244, 0, 9),
                node_ip,
                vec![8080],
            )],
        }];
        let desired = reconcile_service(&svc, &slices, &node(node_ip));

        let plans = plan_for(&DesiredEntries::default(), &desired);

        assert_eq!(plans.len(), 1, "one new front is one plan");
        let steps = &plans[0].steps;
        assert!(
            matches!(&steps[0], beep::front_swap::FrontWrite::PutEndpoint(k, ep)
                if k.slot == 0 && ep.target_port == wire_port(8080)),
            "a new Service must write its slot-0 endpoint with the wire-order target port"
        );
        assert!(
            matches!(&steps[1], beep::front_swap::FrontWrite::PutMeta(_, m) if m.count == 1),
            "FRONT_META is published last, with exactly one endpoint"
        );
    }

    // The resolved backend changes (e.g. a rolling deploy replaces the
    // previously-picked pod) -- the SAME front must move to the new backend
    // through a new generation, not keep pointing at the old (now-gone) pod.
    #[test]
    fn backend_change_swaps_the_front_to_a_new_generation_with_the_new_backend() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let before = reconcile_service(
            &svc,
            &[EndpointSliceView {
                endpoints: vec![ready_endpoint(
                    Ipv4Addr::new(10, 244, 0, 9),
                    node_ip,
                    vec![8080],
                )],
            }],
            &node(node_ip),
        );
        // The old pod is gone; a new one (different, higher IP so the
        // deterministic pick has no other candidate to prefer) has replaced
        // it on a different node.
        let other_node_ip = Ipv4Addr::new(10, 0, 0, 6);
        let after = reconcile_service(
            &svc,
            &[EndpointSliceView {
                endpoints: vec![ready_endpoint(
                    Ipv4Addr::new(10, 244, 0, 40),
                    other_node_ip,
                    vec![8080],
                )],
            }],
            &node(node_ip),
        );

        let plans = plan_for(&before, &after);

        assert_eq!(plans.len(), 1);
        let steps = &plans[0].steps;
        let new_endpoint = steps
            .iter()
            .find_map(|s| match s {
                beep::front_swap::FrontWrite::PutEndpoint(k, ep) if k.generation == 2 => Some(ep),
                _ => None,
            })
            .expect("the replacement must be written under the next generation");
        assert_eq!(
            unmap_ipv4(&new_endpoint.backend.backend_node_ip),
            Some(u32::from(other_node_ip)),
            "the swap must point at the NEW backend's node, or traffic keeps going to the pod \
             that no longer exists"
        );
        let Some(beep::front_swap::FrontWrite::PutMeta(_, meta)) = steps.last() else {
            panic!("the meta flip must be the commit point and come last; got {steps:?}");
        };
        assert_eq!((meta.generation, meta.count), (2, 1));
    }

    // Once a Service is removed, its last-known desired set is replaced by
    // an empty one. A stale front surviving Service deletion would keep
    // routing client traffic at a backend that's since been reassigned to
    // something else entirely.
    #[test]
    fn removed_service_deletes_its_meta_before_its_endpoints() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let desired = reconcile_service(
            &svc,
            &[EndpointSliceView {
                endpoints: vec![ready_endpoint(
                    Ipv4Addr::new(10, 244, 0, 9),
                    node_ip,
                    vec![8080],
                )],
            }],
            &node(node_ip),
        );

        let plans = plan_for(&desired, &DesiredEntries::default());

        assert_eq!(plans.len(), 1);
        assert!(
            matches!(
                plans[0].steps.as_slice(),
                [
                    beep::front_swap::FrontWrite::DeleteMeta(_),
                    beep::front_swap::FrontWrite::DeleteEndpoint(_)
                ]
            ),
            "a removed Service's front must stop resolving (meta first) before its endpoint \
             disappears; got {:?}",
            plans[0].steps
        );
    }

    // A multi-port Service (e.g. HTTP + metrics on one Pod) must resolve
    // each exposed port independently -- collapsing to one front
    // would silently drop routing for every port after the first.
    #[test]
    fn multi_port_service_gets_one_front_per_port_from_the_same_pod() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let pod_ip = Ipv4Addr::new(10, 244, 0, 9);
        let svc = ServiceView {
            front_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            policy: EndpointPolicy::PreferLocal,
            client_ip_affinity: false,
            ports: vec![
                ServicePort {
                    port: 80,
                    protocol: Protocol::Tcp,
                    target_port: Some(8080),
                },
                ServicePort {
                    port: 443,
                    protocol: Protocol::Tcp,
                    target_port: Some(8443),
                },
            ],
        };
        let slices = vec![EndpointSliceView {
            endpoints: vec![ready_endpoint(pod_ip, node_ip, vec![8080, 8443])],
        }];

        let desired = reconcile_service(&svc, &slices, &node(node_ip));

        assert_eq!(
            desired.fronts.len(),
            2,
            "each Service port must resolve to its own front, not one that shadows \
             the other"
        );
        assert_eq!(desired.fronts.len(), 2);
        for backend in desired.backends().into_values() {
            assert_eq!(
                unmap_ipv4(&backend.pod_ip).unwrap().to_le_bytes(),
                [10, 244, 0, 9],
                "both fronts back onto the same Pod in this fixture"
            );
        }
    }

    fn pod_wire(octet: u8) -> [u8; 16] {
        wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 0, octet)))
    }

    fn only_front(desired: &DesiredEntries) -> &DesiredFront {
        assert_eq!(desired.fronts.len(), 1);
        desired.fronts.values().next().unwrap()
    }

    fn slot_pods(front: &DesiredFront) -> Vec<[u8; 16]> {
        front.endpoints.iter().map(|e| e.backend.pod_ip).collect()
    }

    // Real EndpointSlices shard endpoints across multiple objects once a
    // Service exceeds ~100 endpoints (or across zones). Dropping later slices
    // would leave their pods permanently unreachable through the front.
    #[test]
    fn endpoints_split_across_multiple_slices_are_pooled_into_one_front() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![
            EndpointSliceView {
                endpoints: vec![ready_endpoint(
                    Ipv4Addr::new(10, 244, 0, 20),
                    node_ip,
                    vec![8080],
                )],
            },
            EndpointSliceView {
                endpoints: vec![ready_endpoint(
                    Ipv4Addr::new(10, 244, 0, 2),
                    node_ip,
                    vec![8080],
                )],
            },
        ];

        let desired = reconcile_service(&svc, &slices, &node(node_ip));

        assert_eq!(
            slot_pods(only_front(&desired)),
            vec![pod_wire(2), pod_wire(20)],
            "pods from BOTH slices must be slotted; a reconcile that only looked at one slice \
             would leave the other slice's pods unreachable"
        );
    }

    // The dataplane picks slot = hash % count, so every ready pod must own a
    // slot: with pick-one, every new flow lands on the lowest pod and the
    // others sit idle.
    #[test]
    fn every_ready_endpoint_gets_its_own_slot_with_the_wire_target_port() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: [30u8, 10, 20]
                .iter()
                .map(|o| ready_endpoint(Ipv4Addr::new(10, 244, 0, *o), node_ip, vec![8080]))
                .collect(),
        }];

        let desired = reconcile_service(&svc, &slices, &node(node_ip));

        let front = only_front(&desired);
        assert_eq!(
            slot_pods(front),
            vec![pod_wire(10), pod_wire(20), pod_wire(30)],
            "N ready endpoints must produce N slots, ordered by pod IP"
        );
        assert!(
            front
                .endpoints
                .iter()
                .all(|e| e.target_port == wire_port(8080)),
            "every row carries the target port; decap reads it from the row's option"
        );
    }

    // A slot move re-hashes flows that were not touched by the change. Slots
    // depend only on the endpoint SET, never on the order the apiserver
    // happened to list it.
    #[test]
    fn slots_are_stable_across_endpoint_and_slice_order() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let ep = |o: u8| ready_endpoint(Ipv4Addr::new(10, 244, 0, o), node_ip, vec![8080]);
        let one_slice = vec![EndpointSliceView {
            endpoints: vec![ep(10), ep(20), ep(30)],
        }];
        let reordered = vec![
            EndpointSliceView {
                endpoints: vec![ep(30)],
            },
            EndpointSliceView {
                endpoints: vec![ep(20), ep(10)],
            },
        ];

        let a = reconcile_service(&svc, &one_slice, &node(node_ip));
        let b = reconcile_service(&svc, &reordered, &node(node_ip));

        assert_eq!(
            only_front(&a),
            only_front(&b),
            "same endpoint set must give identical slots, or every listing-order flip re-homes \
             live flows"
        );
        assert!(
            plan_for(&a, &b).is_empty(),
            "an unchanged set must not mint a new generation"
        );
    }

    // New flows must only reach pods that serve the client's address family:
    // the Geneve inner packet keeps the client's family, so a cross-family
    // pod can never answer.
    #[test]
    fn only_endpoints_of_the_fronts_address_family_are_slotted() {
        let node_v4 = Ipv4Addr::new(10, 0, 0, 5);
        let node_v6_ip: Ipv6Addr = "fd00::5".parse().unwrap();
        let v6_pod: Ipv6Addr = "fd00:244::9".parse().unwrap();
        let slices = vec![EndpointSliceView {
            endpoints: vec![
                ready_endpoint(Ipv4Addr::new(10, 244, 0, 9), node_v4, vec![8080]),
                ready_endpoint(Ipv4Addr::new(10, 244, 0, 8), node_v4, vec![8080]),
                ready_endpoint_v6(v6_pod, node_v6_ip, vec![8080]),
            ],
        }];
        let v4 = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let v6 = single_port_service_v6("fd00:beef::1".parse().unwrap(), 80, 8080);

        let d4 = reconcile_service(&v4, &slices, &node(node_v4));
        let d6 = reconcile_service(&v6, &slices, &node(node_v4));

        assert_eq!(
            slot_pods(only_front(&d4)),
            vec![pod_wire(8), pod_wire(9)],
            "the v4 front must carry both v4 pods and no v6 pod"
        );
        assert_eq!(
            slot_pods(only_front(&d6)),
            vec![wire_ip_v6(IpAddr::V6(v6_pod))],
            "the v6 front must carry only the v6 pod"
        );
    }

    // A terminating pod is shutting down; sending it new flows resets them
    // mid-handshake. `ready` can lag `terminating`, so both are checked.
    #[test]
    fn terminating_and_unready_endpoints_never_take_new_flows() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let ep = |o: u8| ready_endpoint(Ipv4Addr::new(10, 244, 0, o), node_ip, vec![8080]);
        let mut terminating = ep(10);
        terminating.terminating = true;
        let mut unready = ep(11);
        unready.ready = false;
        let slices = vec![EndpointSliceView {
            endpoints: vec![terminating, unready, ep(12)],
        }];

        let desired = reconcile_service(&svc, &slices, &node(node_ip));

        assert_eq!(
            slot_pods(only_front(&desired)),
            vec![pod_wire(12)],
            "only the ready, non-terminating pod may be slotted"
        );
        assert!(
            desired.pod_targets.contains(&pod_wire(10)),
            "a terminating pod keeps its POD_TARGETS entry so its pinned flows still drain"
        );
    }

    // Slots `0..local_count` are the node's own pods and the dataplane hashes
    // over exactly that prefix, so local pods must come first AND carry the
    // flag, even when a remote pod has the lower IP.
    #[test]
    fn local_endpoints_sort_first_and_are_flagged() {
        let this_node = Ipv4Addr::new(10, 0, 0, 5);
        let other_node = Ipv4Addr::new(10, 0, 0, 6);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![
                ready_endpoint(Ipv4Addr::new(10, 244, 0, 1), other_node, vec![8080]),
                ready_endpoint(Ipv4Addr::new(10, 244, 0, 30), this_node, vec![8080]),
                ready_endpoint(Ipv4Addr::new(10, 244, 0, 20), this_node, vec![8080]),
                ready_endpoint(Ipv4Addr::new(10, 244, 0, 2), other_node, vec![8080]),
            ],
        }];

        let desired = reconcile_service(&svc, &slices, &node(this_node));

        let front = only_front(&desired);
        assert_eq!(
            slot_pods(front),
            vec![pod_wire(20), pod_wire(30), pod_wire(1), pod_wire(2)],
            "local pods first (by IP), then remote pods (by IP)"
        );
        let flags: Vec<u16> = front.endpoints.iter().map(|e| e.flags).collect();
        assert_eq!(
            flags,
            vec![ENDPOINT_FLAG_IS_LOCAL, ENDPOINT_FLAG_IS_LOCAL, 0, 0],
            "IS_LOCAL marks exactly the local prefix"
        );
        assert_eq!(front.local_count(), 2);
        let plans = plan_for(&DesiredEntries::default(), &desired);
        assert!(
            matches!(plans[0].steps.last(), Some(beep::front_swap::FrontWrite::PutMeta(_, m))
                if m.count == 4 && m.local_count == 2),
            "FRONT_META must publish count 4 / local_count 2; got {:?}",
            plans[0].steps
        );
    }

    #[test]
    fn a_node_with_no_local_endpoint_has_local_count_zero_so_it_spreads_over_all() {
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let remote = Ipv4Addr::new(10, 0, 0, 6);
        let slices = vec![EndpointSliceView {
            endpoints: vec![
                ready_endpoint(Ipv4Addr::new(10, 244, 0, 1), remote, vec![8080]),
                ready_endpoint(Ipv4Addr::new(10, 244, 0, 2), remote, vec![8080]),
            ],
        }];

        let desired = reconcile_service(&svc, &slices, &node(Ipv4Addr::new(10, 0, 0, 5)));

        let front = only_front(&desired);
        assert_eq!(front.endpoints.len(), 2);
        assert_eq!(
            front.local_count(),
            0,
            "local_count > 0 would pin every flow to one local prefix; with none local the \
             dataplane must hash over all ready slots"
        );
    }

    // A pod that is local on a dual-stack node answers to either of its
    // node's addresses, so locality must be decided on the whole address set,
    // not the one address picked as the Geneve remote.
    #[test]
    fn locality_matches_any_of_the_hosting_nodes_addresses() {
        let node_v4 = Ipv4Addr::new(10, 0, 0, 5);
        let node_v6_ip: Ipv6Addr = "fd00::5".parse().unwrap();
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![
                ready_endpoint(
                    Ipv4Addr::new(10, 244, 0, 1),
                    Ipv4Addr::new(10, 0, 0, 6),
                    vec![8080],
                ),
                dual_stack_endpoint(
                    IpAddr::V4(Ipv4Addr::new(10, 244, 0, 9)),
                    vec![IpAddr::V6(node_v6_ip), IpAddr::V4(node_v4)],
                ),
            ],
        }];

        let desired = reconcile_service(&svc, &slices, &node(node_v4));

        let front = only_front(&desired);
        assert_eq!(slot_pods(front), vec![pod_wire(9), pod_wire(1)]);
        assert_eq!(front.local_count(), 1);
    }

    // Draining to zero must keep FRONT_META (count 0) so the dataplane
    // silently drops new flows and pinned flows continue; deleting it would
    // make the front pass through to the host.
    #[test]
    fn losing_every_ready_endpoint_commits_count_zero_instead_of_deleting_the_front() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let ep = |o: u8| ready_endpoint(Ipv4Addr::new(10, 244, 0, o), node_ip, vec![8080]);
        let ready = reconcile_service(
            &svc,
            &[EndpointSliceView {
                endpoints: vec![ep(1), ep(2)],
            }],
            &node(node_ip),
        );
        let mut gone = ep(1);
        gone.ready = false;
        gone.serving = false;
        let mut gone2 = ep(2);
        gone2.terminating = true;
        gone2.serving = false;
        let drained = reconcile_service(
            &svc,
            &[EndpointSliceView {
                endpoints: vec![gone, gone2],
            }],
            &node(node_ip),
        );

        let plans = plan_for(&ready, &drained);

        assert_eq!(plans.len(), 1);
        let steps = &plans[0].steps;
        assert!(
            !steps
                .iter()
                .any(|s| matches!(s, beep::front_swap::FrontWrite::DeleteMeta(_))),
            "an owned front with no ready endpoint must keep its FRONT_META row; got {steps:?}"
        );
        assert!(
            matches!(steps.last(), Some(beep::front_swap::FrontWrite::PutMeta(_, m))
                if m.count == 0 && m.local_count == 0),
            "the drained front must commit count 0; got {steps:?}"
        );
    }

    // Scaling 1 -> 3 and 3 -> 1: new rows are written under the next
    // generation BEFORE the meta flip raises the count, and the live
    // generation's rows are never touched by the plan that lowers the count,
    // so a reader never sees a count past the rows that exist.
    #[test]
    fn scaling_writes_rows_before_the_count_and_never_touches_the_live_generation() {
        use beep::front_swap::FrontWrite;
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let ep = |o: u8| ready_endpoint(Ipv4Addr::new(10, 244, 0, o), node_ip, vec![8080]);
        let at = |eps: Vec<Endpoint>| {
            reconcile_service(
                &svc,
                &[EndpointSliceView { endpoints: eps }],
                &node(node_ip),
            )
        };
        let one = at(vec![ep(1)]);
        let three = at(vec![ep(1), ep(2), ep(3)]);

        let up = plan_for(&one, &three);
        let steps = &up[0].steps;
        let puts = steps
            .iter()
            .filter(|s| matches!(s, FrontWrite::PutEndpoint(k, _) if k.generation == 2))
            .count();
        assert_eq!(
            puts, 3,
            "all three rows are written under the next generation"
        );
        assert!(
            matches!(steps.last(), Some(FrontWrite::PutMeta(_, m)) if m.count == 3 && m.generation == 2),
            "the count is raised last, after every row exists; got {steps:?}"
        );

        let down = plan_for(&three, &one);
        let steps = &down[0].steps;
        assert!(
            !steps
                .iter()
                .any(|s| matches!(s, FrontWrite::DeleteEndpoint(k) if k.generation == 1)),
            "lowering the count must not delete the live generation's rows in the same plan; \
             got {steps:?}"
        );
        assert!(
            matches!(steps.last(), Some(FrontWrite::PutMeta(_, m)) if m.count == 1 && m.generation == 2),
            "the lowered count commits after the 1-row generation is written; got {steps:?}"
        );
    }

    // A pod moving off this node keeps its IP, target port and node IP view;
    // only IS_LOCAL and local_count change, yet the dataplane's hash domain
    // changes with them, so the planner must republish.
    #[test]
    fn a_locality_change_alone_republishes_the_front() {
        let this_node = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let remote = Ipv4Addr::new(10, 0, 0, 6);
        let slices = |first_is_local: bool| {
            let mut first = ready_endpoint(Ipv4Addr::new(10, 244, 0, 1), remote, vec![8080]);
            if first_is_local {
                first.node_addrs = vec![IpAddr::V4(this_node)];
            }
            vec![EndpointSliceView {
                endpoints: vec![
                    first,
                    ready_endpoint(Ipv4Addr::new(10, 244, 0, 2), remote, vec![8080]),
                ],
            }]
        };
        let before = reconcile_service(&svc, &slices(true), &node(this_node));
        let after = reconcile_service(&svc, &slices(false), &node(this_node));

        let plans = plan_for(&before, &after);

        assert_eq!(plans.len(), 1, "lost locality must be republished");
        assert!(
            matches!(plans[0].steps.last(), Some(beep::front_swap::FrontWrite::PutMeta(_, m))
                if m.local_count == 0 && m.count == 2),
            "the new generation must carry local_count 0; got {:?}",
            plans[0].steps
        );
    }

    // POD_TARGETS gates whether this node's dataplane treats a source IP as
    // one of its own backend pods (`beep_common::egress_return_admission`/
    // `decap_forward_pod_admission`). Including a pod that actually lives on
    // a different node would let this node wrongly claim ownership of
    // traffic it doesn't host, defeating the gate those functions exist for.
    #[test]
    fn endpoint_hosted_on_a_different_node_is_excluded_from_pod_targets() {
        let this_node = Ipv4Addr::new(10, 0, 0, 5);
        let other_node = Ipv4Addr::new(10, 0, 0, 6);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let local_pod = Ipv4Addr::new(10, 244, 0, 9);
        let remote_pod = Ipv4Addr::new(10, 244, 0, 40);
        let slices = vec![EndpointSliceView {
            endpoints: vec![
                ready_endpoint(local_pod, this_node, vec![8080]),
                ready_endpoint(remote_pod, other_node, vec![8080]),
            ],
        }];

        let desired = reconcile_service(&svc, &slices, &node(this_node));

        assert_eq!(
            desired.pod_targets,
            HashSet::from([wire_ip_v6(IpAddr::V4(local_pod))]),
            "POD_TARGETS must contain only pods THIS node hosts -- a remote node's pod leaking \
             in here would misclassify that node's traffic as this node's own backend"
        );
    }

    // A tenant's slice naming another tenant's pod IP under a made-up uid must
    // not turn the victim's uid into a "reuse" that sweeps its flows, and the
    // outcome must not depend on which Service is iterated first.
    #[test]
    fn conflicting_uids_for_one_ip_leave_it_without_a_uid_in_either_order() {
        let ip: IpAddr = Ipv4Addr::new(10, 244, 0, 9).into();
        let report = |uid: Option<&str>| (ip, uid.map(str::to_owned));
        for reports in [
            [report(Some("victim")), report(Some("fake")), report(None)],
            [report(Some("fake")), report(None), report(Some("victim"))],
        ] {
            let (backends, ambiguous) = cluster_backends(reports);
            assert_eq!(
                backends[&wire_ip_v6(ip)],
                None,
                "ambiguous uid must be dropped"
            );
            assert_eq!(ambiguous, BTreeSet::from([ip]));
        }
        let (agreeing, ambiguous) =
            cluster_backends([report(Some("same")), report(None), report(Some("same"))]);
        assert_eq!(agreeing[&wire_ip_v6(ip)].as_deref(), Some("same"));
        assert!(ambiguous.is_empty(), "two Services on one real pod agree");
    }

    // The ingress node pins flows to backends hosted anywhere, so its departed/
    // reused sweep must see every backend, not just the local ones, and a pod
    // that is merely unready (terminating, or flapping its probe) must stay
    // tracked or its pinned flows are cut mid-drain.
    #[test]
    fn cluster_backends_spans_nodes_keeps_unready_endpoints_and_known_uids() {
        let this_node = Ipv4Addr::new(10, 0, 0, 5);
        let other_node = Ipv4Addr::new(10, 0, 0, 6);
        let mut local = ready_endpoint(Ipv4Addr::new(10, 244, 0, 9), this_node, vec![8080]);
        local.pod_uid = Some("local".to_owned());
        let mut remote = ready_endpoint(Ipv4Addr::new(10, 244, 1, 9), other_node, vec![8080]);
        remote.pod_uid = Some("remote".to_owned());
        let mut unready = ready_endpoint(Ipv4Addr::new(10, 244, 1, 10), other_node, vec![8080]);
        unready.ready = false;
        let anonymous = ready_endpoint(Ipv4Addr::new(10, 244, 1, 11), other_node, vec![8080]);

        let (backends, ambiguous) = cluster_backends(
            [local, remote, unready, anonymous]
                .into_iter()
                .map(|ep| (ep.pod_ip, ep.pod_uid)),
        );
        assert!(ambiguous.is_empty());

        let wire =
            |third: u8, last: u8| wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, third, last)));
        assert_eq!(
            backends,
            HashMap::from([
                (wire(0, 9), Some("local".to_owned())),
                (wire(1, 9), Some("remote".to_owned())),
                (wire(1, 10), None),
                (wire(1, 11), None),
            ]),
            "a remote pod must be tracked or its pins on this node outlive it; an unready pod \
             must be too, or draining flows are swept the moment readiness drops"
        );
    }

    // A terminating pod on this node still receives its pinned flows' packets
    // and sends their replies; dropping it from POD_TARGETS would cut them at
    // decap/return admission and make the controller sweep them as departed.
    #[test]
    fn unready_local_endpoint_stays_in_pod_targets_so_pinned_flows_drain() {
        let this_node = Ipv4Addr::new(10, 0, 0, 5);
        let mut draining = ready_endpoint(Ipv4Addr::new(10, 244, 0, 9), this_node, vec![8080]);
        draining.ready = false;

        let targets = pod_targets_for_node(
            &[EndpointSliceView {
                endpoints: vec![draining],
            }],
            &node(this_node),
        );

        assert!(targets.contains(&wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 9)))));
    }

    // node_ip matching alone must not be sufficient to admit a pod into
    // POD_TARGETS -- pod_cidr containment (or the hostNetwork pod_ip ==
    // node_ip signature) is the cross-check that catches a claim node_ip
    // can't. An arbitrary pod_ip that is neither in pod_cidr nor equal to
    // node_ip must still be rejected as a local backend.
    #[test]
    fn endpoint_reporting_a_pod_ip_outside_the_node_cidr_is_excluded_from_pod_targets() {
        let this_node = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let implausible_pod = Ipv4Addr::new(192, 168, 1, 9); // outside 10.244.0.0/16, != node_ip
        let slices = vec![EndpointSliceView {
            endpoints: vec![ready_endpoint(implausible_pod, this_node, vec![8080])],
        }];

        let desired = reconcile_service(&svc, &slices, &node(this_node));

        assert!(
            desired.pod_targets.is_empty(),
            "an out-of-cidr pod_ip that also isn't the hostNetwork signature (pod_ip == \
             node_ip) must not be admitted into POD_TARGETS -- node_ip alone is a claim an \
             untrusted EndpointSlice entry can't be trusted on without this cross-check"
        );
        assert_eq!(
            desired.rejected,
            vec![RejectedEndpoint {
                pod_ip: IpAddr::V4(implausible_pod),
                reason: "pod_ip is outside the configured --pod-cidr and is not this node's \
                         own address (hostNetwork)",
            }],
            "the exclusion above is correct anti-spoof, but it must not go back to being \
             SILENT: a misconfigured --pod-cidr rejecting every endpoint on every node with \
             nothing naming why cost a prior operator multiple sessions to diagnose \
             (a day-one baffling outage, not an edge case) -- reconcile_service's return must \
             name the offending pod_ip so the caller can log it"
        );
    }

    // A hostNetwork pod's IP IS the node IP in bare metal (no cloud LB, no
    // BGP -- beep fronts the node's physical IP), so it's outside pod_cidr
    // by construction. Before this fix that meant a hostNetwork Service
    // backend was silently excluded from POD_TARGETS on every node, and its
    // forward packets were dropped at decap admission -- reverting the
    // `|| ep.node_addrs.contains(&ep.pod_ip)` relaxation reintroduces that black hole.
    #[test]
    fn hostnetwork_endpoint_with_pod_ip_equal_to_node_ip_is_admitted_into_pod_targets() {
        let this_node = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![ready_endpoint(this_node, this_node, vec![8080])],
        }];

        let desired = reconcile_service(&svc, &slices, &node(this_node));

        assert_eq!(
            desired.pod_targets,
            HashSet::from([wire_ip_v6(IpAddr::V4(this_node))]),
            "a hostNetwork backend (pod_ip == node_ip, outside pod_cidr) must be admitted into \
             POD_TARGETS or its forward traffic is dropped at decap on every node"
        );
    }

    fn dual_stack_endpoint(pod_ip: IpAddr, node_addrs: Vec<IpAddr>) -> Endpoint {
        Endpoint {
            pod_ip,
            // The Geneve remote is coerced to the reconciling node's (v4)
            // family regardless of which address the pod uses.
            node_ip: node_addrs[0],
            node_addrs,
            ready: true,
            terminating: false,
            serving: true,
            ports: vec![8080],
            target_overrides: Vec::new(),
            pod_uid: None,
        }
    }

    #[test]
    fn dual_stack_hostnetwork_v6_pod_ip_is_admitted_on_a_v4_primary_node() {
        let node_v4 = Ipv4Addr::new(10, 0, 0, 5);
        let node_v6_ip = Ipv6Addr::new(0xfd00, 0xbeef, 0x98, 0, 0, 0, 0, 4);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![dual_stack_endpoint(
                IpAddr::V6(node_v6_ip),
                vec![IpAddr::V4(node_v4), IpAddr::V6(node_v6_ip)],
            )],
        }];

        let desired = reconcile_service(&svc, &slices, &node(node_v4));

        assert_eq!(
            desired.pod_targets,
            HashSet::from([wire_ip_v6(IpAddr::V6(node_v6_ip))]),
            "a dual-stack hostNetwork backend's v6 pod_ip is its own node's address and must be \
             admitted into POD_TARGETS, or the v6 return leg is never recognised as node-local"
        );
        assert!(desired.rejected.is_empty(), "nothing should be rejected");
    }

    #[test]
    fn external_ip_node_ip_selects_its_own_endpoints_and_never_a_peers() {
        let internal = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let external = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));
        let local_pod = IpAddr::V4(Ipv4Addr::new(10, 244, 0, 9));
        let peer_pod = IpAddr::V4(Ipv4Addr::new(10, 244, 1, 9));
        let svc = single_port_service(Ipv4Addr::new(203, 0, 113, 5), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![
                dual_stack_endpoint(local_pod, vec![internal, external]),
                dual_stack_endpoint(peer_pod, vec![peer]),
            ],
        }];

        let desired = reconcile_service(&svc, &slices, &node(Ipv4Addr::new(203, 0, 113, 5)));

        assert_eq!(
            desired.pod_targets,
            HashSet::from([wire_ip_v6(local_pod)]),
            "with --node-ip set to the ExternalIP, endpoints resolve to the InternalIP underlay \
             address; local backends must still land in POD_TARGETS (else their traffic is \
             never recognised as node-local) and a peer's backend must never"
        );
    }

    #[test]
    fn dual_stack_node_still_rejects_an_out_of_cidr_non_hostnetwork_pod() {
        let node_v4 = Ipv4Addr::new(10, 0, 0, 5);
        let node_v6_ip = Ipv6Addr::new(0xfd00, 0xbeef, 0x98, 0, 0, 0, 0, 4);
        let stranger = IpAddr::V6(Ipv6Addr::new(0xfd00, 0xbeef, 0x98, 0, 0, 0, 0, 99));
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![dual_stack_endpoint(
                stranger,
                vec![IpAddr::V4(node_v4), IpAddr::V6(node_v6_ip)],
            )],
        }];

        let desired = reconcile_service(&svc, &slices, &node(node_v4));

        assert!(
            desired.pod_targets.is_empty(),
            "widening hostNetwork identity to every node family must not admit an arbitrary \
             out-of-cidr pod_ip (anti-spoof)"
        );
    }

    // A v6 Service's front/backend must be stored as raw v6 octets, not passed
    // through the v4-mapped-v6 embedding a v4 address needs -- reusing that
    // embedding for a genuine v6 address would silently corrupt every field
    // into a bogus `::ffff:`-prefixed value the dataplane can't route. Also
    // exercises `Ipv6Cidr::contains` directly (the pod is admitted via the
    // CIDR disjunct, not the hostNetwork one).
    #[test]
    fn reconcile_wire_encodes_v6_addresses_as_raw_octets_not_v4_mapped() {
        let node_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
        let pod_cidr = Ipv6Cidr::new(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 64);
        let node = node_v6(node_ip, PodCidrs::new([IpCidr::V6(pod_cidr)]).unwrap());
        let front_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let pod_ip = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9);
        let svc = single_port_service_v6(front_ip, 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![ready_endpoint_v6(pod_ip, node_ip, vec![8080])],
        }];

        let desired = reconcile_service(&svc, &slices, &node);

        assert_eq!(
            desired.fronts.len(),
            1,
            "exactly one front port was configured, so exactly one front is expected"
        );
        let (key, backend) = desired.backends().into_iter().next().unwrap();
        assert_eq!(
            key.front_ip,
            front_ip.octets(),
            "a v6 front must be stored as its own raw octets, not re-embedded via \
             ipv4_mapped_v6 -- a v6-only front would otherwise resolve to a bogus address"
        );
        assert!(
            unmap_ipv4(&key.front_ip).is_none(),
            "a genuine v6 front must never unmap as if it were a v4-mapped one, or it would \
             collide with a v4 front that maps to the same 32 low bits"
        );
        assert_eq!(
            backend.pod_ip,
            pod_ip.octets(),
            "a v6 backend pod_ip must stay raw octets -- the dataplane would stamp the wrong \
             Geneve pod-identifier option otherwise"
        );
        assert_eq!(
            backend.backend_node_ip,
            node_ip.octets(),
            "a v6 backend_node_ip must stay raw octets: like the v4 case this field is never \
             passed through wire_ip, but a v6 address also has no separate host/wire form to \
             convert in the first place"
        );
        assert_eq!(
            desired.pod_targets,
            HashSet::from([pod_ip.octets()]),
            "POD_TARGETS must admit a v6 pod inside a v6 pod_cidr the same way a v4 one inside \
             a v4 pod_cidr is admitted"
        );
    }

    // bare metal has no cloud LB/BGP virtual IP, so a hostNetwork pod's IP IS
    // the node IP regardless of family -- an operator running today's
    // v4-only --pod-cidr must not lose v6 hostNetwork admission because of
    // it: `PodCidrs::contains` returns false for a family with no CIDR
    // instead of wrongly matching, and `is_admitted`'s hostNetwork disjunct still
    // admits the pod.
    #[test]
    fn hostnetwork_v6_endpoint_is_admitted_despite_an_ipv4_only_pod_cidr() {
        let node_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
        let node = node_v6(node_ip, cluster_pod_cidr());
        let svc = single_port_service_v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![ready_endpoint_v6(node_ip, node_ip, vec![8080])],
        }];

        let desired = reconcile_service(&svc, &slices, &node);

        assert_eq!(
            desired.pod_targets,
            HashSet::from([node_ip.octets()]),
            "a v6 hostNetwork backend must be admitted into POD_TARGETS even though the \
             configured pod_cidr is v4-only -- rejecting every v6 hostNetwork pod on every \
             node would repeat the pre-dual-stack POD_TARGETS black hole, just for v6 instead \
             of v4"
        );
    }

    // The anti-spoof rejection (`is_admitted`'s doc comment) must hold for v6
    // too: a v6 pod_ip that is neither inside any configured pod_cidr nor
    // the hostNetwork signature must still be excluded, the same as an
    // implausible v4 one is.
    #[test]
    fn v6_pod_ip_outside_pod_cidr_and_not_hostnetwork_is_rejected() {
        let node_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
        let node = node_v6(node_ip, cluster_pod_cidr());
        let svc = single_port_service_v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 80, 8080);
        let implausible_pod = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 99);
        let slices = vec![EndpointSliceView {
            endpoints: vec![ready_endpoint_v6(implausible_pod, node_ip, vec![8080])],
        }];

        let desired = reconcile_service(&svc, &slices, &node);

        assert!(
            desired.pod_targets.is_empty(),
            "a v6 pod_ip outside every configured pod_cidr and not equal to node_ip must not \
             be admitted -- an untrusted EndpointSlice entry's node_ip claim must stay \
             cross-checked for v6 the same way it is for v4"
        );
        assert_eq!(
            desired.rejected,
            vec![RejectedEndpoint {
                pod_ip: IpAddr::V6(implausible_pod),
                reason: "pod_ip is outside the configured --pod-cidr and is not this node's \
                         own address (hostNetwork)",
            }],
            "the exclusion must name the offending v6 pod_ip too, or the pod-cidr \
             misconfiguration diagnostic (`endpoint_reporting_a_pod_ip_outside_the_node_cidr_\
             is_excluded_from_pod_targets`'s doc comment) silently stops working once a \
             cluster goes dual-stack"
        );
    }

    fn v4_and_v6_pod_cidrs() -> PodCidrs {
        PodCidrs::new([
            IpCidr::V4(Ipv4Cidr::new(Ipv4Addr::new(10, 42, 0, 0), 16)),
            IpCidr::V6(Ipv6Cidr::new(
                Ipv6Addr::new(0xfd00, 0x42, 0, 0, 0, 0, 0, 0),
                56,
            )),
        ])
        .unwrap()
    }

    // On a dual-stack cluster a PreferDualStack Service's v6 (and v4)
    // non-hostNetwork pods must both be admitted; with a single CIDR the
    // second family's pods were rejected and that family got no backends.
    #[test]
    fn dual_stack_pod_cidrs_admit_non_hostnetwork_pods_of_both_families() {
        let node_v4 = Ipv4Addr::new(10, 0, 0, 5);
        let node_v6_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
        let node = NodeContext {
            node_ip: IpAddr::V4(node_v4),
            pod_cidr: v4_and_v6_pod_cidrs(),
        };
        let pod4 = Ipv4Addr::new(10, 42, 1, 7);
        let pod6 = Ipv6Addr::new(0xfd00, 0x42, 0, 0, 0, 0, 0, 7);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let node_addrs = vec![IpAddr::V4(node_v4), IpAddr::V6(node_v6_ip)];
        let slices = vec![EndpointSliceView {
            endpoints: vec![
                dual_stack_endpoint(IpAddr::V4(pod4), node_addrs.clone()),
                dual_stack_endpoint(IpAddr::V6(pod6), node_addrs),
            ],
        }];

        let desired = reconcile_service(&svc, &slices, &node);

        assert_eq!(
            desired.pod_targets,
            HashSet::from([wire_ip_v6(IpAddr::V4(pod4)), wire_ip_v6(IpAddr::V6(pod6))]),
            "both the v4 and the v6 pod must be admitted when each family has its CIDR"
        );
        assert!(desired.rejected.is_empty());
    }

    // Anti-spoof must not weaken: configuring a v4 CIDR alone must not admit
    // an arbitrary v6 pod_ip, and a family's CIDR must not admit the other
    // family's addresses.
    #[test]
    fn v6_non_hostnetwork_pod_is_rejected_when_only_a_v4_pod_cidr_is_configured() {
        let node_v4 = Ipv4Addr::new(10, 0, 0, 5);
        let node_v6_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
        let pod6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0x42, 0, 0, 0, 0, 0, 7));
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView {
            endpoints: vec![dual_stack_endpoint(
                pod6,
                vec![IpAddr::V4(node_v4), IpAddr::V6(node_v6_ip)],
            )],
        }];

        let desired = reconcile_service(&svc, &slices, &node(node_v4));

        assert!(
            desired.pod_targets.is_empty(),
            "a v6 pod with no v6 pod CIDR configured must stay rejected, or an unconfigured \
             family becomes an open admission path"
        );
    }

    #[test]
    fn each_family_pod_cidr_only_admits_its_own_families_addresses() {
        let cidrs = v4_and_v6_pod_cidrs();
        assert!(cidrs.contains(IpAddr::V4(Ipv4Addr::new(10, 42, 9, 9))));
        assert!(cidrs.contains(IpAddr::V6(Ipv6Addr::new(0xfd00, 0x42, 0, 0xff, 0, 0, 0, 1))));
        assert!(
            !cidrs.contains(IpAddr::V4(Ipv4Addr::new(10, 43, 0, 1))),
            "v4 outside the v4 CIDR must be rejected even though a v6 CIDR exists"
        );
        assert!(
            !cidrs.contains(IpAddr::V6(Ipv6Addr::new(0xfd00, 0x43, 0, 0, 0, 0, 0, 1))),
            "v6 outside the v6 CIDR must be rejected even though a v4 CIDR exists"
        );
    }

    #[test]
    fn two_pod_cidrs_of_the_same_family_are_rejected() {
        let a = IpCidr::V4(Ipv4Cidr::new(Ipv4Addr::new(10, 42, 0, 0), 16));
        let b = IpCidr::V4(Ipv4Cidr::new(Ipv4Addr::new(10, 43, 0, 0), 16));
        let err = PodCidrs::new([a, b]).expect_err(
            "two v4 CIDRs are ambiguous; silently keeping one would drop the other's pods",
        );
        assert!(err.contains("IPv4"), "error must name the family: {err}");
        let c = IpCidr::V6(Ipv6Cidr::new(
            Ipv6Addr::new(0xfd00, 1, 0, 0, 0, 0, 0, 0),
            56,
        ));
        let d = IpCidr::V6(Ipv6Cidr::new(
            Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 0),
            56,
        ));
        assert!(PodCidrs::new([c, d]).unwrap_err().contains("IPv6"));
    }

    // A Service scaled to zero, or mid-rollout with no ready pods yet, must
    // not resolve to a stale backend -- FRONT_META keeping a PREVIOUS entry
    // here would misroute client traffic to a pod that's no longer healthy.
    #[test]
    fn service_with_no_ready_endpoints_keeps_its_front_with_zero_endpoints() {
        let node_ip = Ipv4Addr::new(10, 0, 0, 5);
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let mut not_ready = ready_endpoint(Ipv4Addr::new(10, 244, 0, 9), node_ip, vec![8080]);
        not_ready.ready = false;
        let slices = vec![EndpointSliceView {
            endpoints: vec![not_ready],
        }];

        let desired = reconcile_service(&svc, &slices, &node(node_ip));

        let front = desired
            .fronts
            .get(&front_key(svc.front_ip, &svc.ports[0]))
            .expect("an owned front with no ready endpoint must stay in FRONT_META");
        assert!(
            front.endpoints.is_empty(),
            "no ready endpoint exists, so the front must carry none -- new flows are dropped \
             silently instead of being routed to an unready pod"
        );
    }

    // A dual-stack Service gets one front per family; a v6 front pointing at
    // a v4 pod makes every v6 client silently time out (the reply can't be
    // sent back in the client's family).
    #[test]
    fn dual_stack_pod_gets_each_front_programmed_with_its_own_family_address() {
        let v4_pod = Ipv4Addr::new(192, 168, 104, 14);
        let v6_pod: Ipv6Addr = "fd00:beef:98::4".parse().unwrap();
        let node_v4 = Ipv4Addr::new(10, 0, 0, 5);
        let node_v6_ip: Ipv6Addr = "fd00:beef:98::5".parse().unwrap();
        let slices = vec![
            EndpointSliceView {
                endpoints: vec![ready_endpoint(v4_pod, node_v4, vec![80])],
            },
            EndpointSliceView {
                endpoints: vec![ready_endpoint_v6(v6_pod, node_v6_ip, vec![80])],
            },
        ];
        let node_ctx = node(node_v4);

        let v4_front = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 8080, 80);
        let v6_front = single_port_service_v6("fd00:beef:98::3".parse().unwrap(), 8080, 80);

        let d4 = reconcile_service(&v4_front, &slices, &node_ctx);
        let d6 = reconcile_service(&v6_front, &slices, &node_ctx);

        let b4 = d4
            .backends()
            .into_values()
            .next()
            .expect("v4 front backend");
        let b6 = d6
            .backends()
            .into_values()
            .next()
            .expect("v6 front backend");
        assert_eq!(
            b4.pod_ip,
            wire_ip_v6(IpAddr::V4(v4_pod)),
            "v4 front must get the v4 pod"
        );
        assert_eq!(
            b6.pod_ip,
            wire_ip_v6(IpAddr::V6(v6_pod)),
            "v6 front must get the v6 pod; a v4 pod here makes v6 clients time out"
        );
    }

    #[test]
    fn dual_stack_service_with_only_v4_endpoints_gets_an_empty_v6_front() {
        let node_v4 = Ipv4Addr::new(10, 0, 0, 5);
        let slices = vec![EndpointSliceView {
            endpoints: vec![ready_endpoint(
                Ipv4Addr::new(10, 244, 0, 9),
                node_v4,
                vec![80],
            )],
        }];
        let v6_front = single_port_service_v6("fd00:beef:98::3".parse().unwrap(), 8080, 80);

        let desired = reconcile_service(&v6_front, &slices, &node(node_v4));

        assert!(
            desired.fronts.values().all(|f| f.endpoints.is_empty()),
            "a v6 front with no v6 endpoint must fail closed; a cross-family backend would \
             silently time out every v6 client"
        );
        assert_eq!(
            ports_without_same_family_endpoint(&v6_front, &slices).len(),
            1,
            "this front sits at count 0 because of a family mismatch, so the caller must be \
             told to WARN -- otherwise a v6 front silently never routes"
        );
    }

    #[test]
    fn a_front_with_no_ready_endpoints_at_all_is_not_reported_as_a_family_mismatch() {
        // A Service still rolling out has no endpoints in either family; a
        // WARN there would fire on every normal deploy and bury the real one.
        let svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let slices = vec![EndpointSliceView { endpoints: vec![] }];

        assert!(ports_without_same_family_endpoint(&svc, &slices).is_empty());
    }

    #[test]
    fn dual_stack_fronts_each_get_one_endpoint_with_their_own_target_port() {
        // Both families of one Service programmed from one slice set: each
        // front must carry exactly one endpoint of its own family and the
        // resolved wire-order target port.
        let node_v4 = Ipv4Addr::new(10, 0, 0, 5);
        let node_v6: Ipv6Addr = "fd00::5".parse().unwrap();
        let v4_pod = Ipv4Addr::new(10, 244, 0, 9);
        let v6_pod: Ipv6Addr = "fd00:244::9".parse().unwrap();
        let slices = vec![EndpointSliceView {
            endpoints: vec![
                ready_endpoint(v4_pod, node_v4, vec![8080]),
                ready_endpoint_v6(v6_pod, node_v6, vec![8080]),
            ],
        }];
        let v4_front = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        let v6_front = single_port_service_v6("fd00:beef::1".parse().unwrap(), 80, 8080);

        for (front, expected_pod) in [
            (&v4_front, IpAddr::V4(v4_pod)),
            (&v6_front, IpAddr::V6(v6_pod)),
        ] {
            let desired = reconcile_service(front, &slices, &node(node_v4));
            let f = desired.fronts.values().next().expect("one front");
            assert_eq!(
                f.endpoints.len(),
                1,
                "each front carries only the pod of its own family"
            );
            assert_eq!(f.endpoints[0].target_port, wire_port(8080));
            assert_eq!(f.endpoints[0].backend.pod_ip, wire_ip_v6(expected_pod));
        }
    }

    const THIS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
    const OTHER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);

    fn with_policy(policy: EndpointPolicy) -> ServiceView {
        let mut svc = single_port_service(Ipv4Addr::new(10, 0, 0, 1), 80, 8080);
        svc.policy = policy;
        svc
    }

    #[test]
    fn client_ip_session_affinity_sets_the_front_flag_so_sticky_sessions_survive() {
        assert!(client_ip_affinity(Some("ClientIP")));
        assert!(!client_ip_affinity(Some("None")));
        assert!(!client_ip_affinity(None));

        let slices = [EndpointSliceView {
            endpoints: vec![ep_on(THIS, 9)],
        }];
        let node = node(THIS);
        let mut svc = with_policy(EndpointPolicy::Uniform);
        let flags_of = |svc: &ServiceView| {
            reconcile_service(svc, &slices, &node)
                .fronts
                .values()
                .next()
                .unwrap()
                .flags
        };
        assert_eq!(flags_of(&svc), 0);
        svc.client_ip_affinity = true;
        assert_eq!(flags_of(&svc), FRONT_FLAG_CLIENT_IP_AFFINITY);
    }

    fn ep_on(node_ip: Ipv4Addr, octet: u8) -> Endpoint {
        ready_endpoint(Ipv4Addr::new(10, 244, 0, octet), node_ip, vec![8080])
    }

    fn terminating_ep_on(node_ip: Ipv4Addr, octet: u8, serving: bool) -> Endpoint {
        let mut e = ep_on(node_ip, octet);
        e.ready = false;
        e.terminating = true;
        e.serving = serving;
        e
    }

    fn reconcile_on(policy: EndpointPolicy, endpoints: Vec<Endpoint>) -> DesiredEntries {
        reconcile_service(
            &with_policy(policy),
            &[EndpointSliceView { endpoints }],
            &node(THIS),
        )
    }

    #[test]
    fn spec_fields_map_to_policy_with_local_traffic_policy_winning() {
        use EndpointPolicy::*;
        let cases = [
            (None, None, Uniform),
            (Some("Cluster"), None, Uniform),
            (None, Some("PreferSameNode"), PreferLocal),
            (None, Some("PreferClose"), PreferLocal),
            (None, Some("PreferSameZone"), PreferLocal),
            (None, Some("NoSuchDistribution"), Uniform),
            (Some("Local"), None, OnlyLocal),
            (Some("Local"), Some("PreferSameNode"), OnlyLocal),
        ];
        for (etp, td, want) in cases {
            assert_eq!(EndpointPolicy::from_spec(etp, td), want, "{etp:?}/{td:?}");
        }
    }

    // Cluster with no trafficDistribution must spread over every pod, which
    // needs local_count 0 even though local rows exist and stay flagged.
    #[test]
    fn uniform_policy_publishes_local_count_zero_while_flags_stay_accurate() {
        let desired = reconcile_on(
            EndpointPolicy::Uniform,
            vec![ep_on(THIS, 1), ep_on(OTHER, 2), ep_on(OTHER, 3)],
        );

        let front = only_front(&desired);
        assert_eq!(front.endpoints.len(), 3, "uniform uses every ready pod");
        assert_eq!(
            front.local_count(),
            0,
            "a nonzero local_count would pin flows to the local pod instead of spreading them"
        );
        let local: Vec<bool> = front
            .endpoints
            .iter()
            .map(|e| e.flags & ENDPOINT_FLAG_IS_LOCAL != 0)
            .collect();
        assert_eq!(
            local,
            vec![true, false, false],
            "IS_LOCAL still marks the local pod"
        );
        let plans = plan_for(&DesiredEntries::default(), &desired);
        assert!(
            matches!(plans[0].steps.last(), Some(beep::front_swap::FrontWrite::PutMeta(_, m))
                if m.count == 3 && m.local_count == 0),
            "FRONT_META must publish local_count 0; got {:?}",
            plans[0].steps
        );
    }

    #[test]
    fn uniform_slots_ignore_which_node_computes_them() {
        let eps = || vec![ep_on(OTHER, 1), ep_on(THIS, 2), ep_on(OTHER, 3)];
        let on_this = slot_pods(only_front(&reconcile_on(EndpointPolicy::Uniform, eps())));
        let on_other = reconcile_service(
            &with_policy(EndpointPolicy::Uniform),
            &[EndpointSliceView { endpoints: eps() }],
            &node(OTHER),
        );
        assert_eq!(
            on_this,
            slot_pods(only_front(&on_other)),
            "every ingress node must map one flow to the same pod"
        );
    }

    #[test]
    fn prefer_local_policy_orders_local_first_and_publishes_the_local_count() {
        let desired = reconcile_on(
            EndpointPolicy::PreferLocal,
            vec![ep_on(OTHER, 1), ep_on(THIS, 2), ep_on(OTHER, 3)],
        );

        let front = only_front(&desired);
        assert_eq!(
            slot_pods(front),
            vec![pod_wire(2), pod_wire(1), pod_wire(3)]
        );
        assert_eq!(front.local_count(), 1, "prefer local, fall back to all");
    }

    #[test]
    fn prefer_local_with_no_local_pod_falls_back_to_all() {
        let desired = reconcile_on(
            EndpointPolicy::PreferLocal,
            vec![ep_on(OTHER, 1), ep_on(OTHER, 3)],
        );

        let front = only_front(&desired);
        assert_eq!(front.endpoints.len(), 2);
        assert_eq!(front.local_count(), 0);
    }

    #[test]
    fn only_local_policy_emits_only_local_endpoints() {
        let desired = reconcile_on(
            EndpointPolicy::OnlyLocal,
            vec![
                ep_on(OTHER, 1),
                ep_on(THIS, 2),
                ep_on(THIS, 4),
                ep_on(OTHER, 3),
            ],
        );

        let front = only_front(&desired);
        assert_eq!(
            slot_pods(front),
            vec![pod_wire(2), pod_wire(4)],
            "a remote pod would carry the client across nodes, which eTP=Local forbids"
        );
        assert_eq!(front.local_count(), 2);
    }

    #[test]
    fn only_local_with_a_ready_local_pod_ignores_terminating_local_pods() {
        let desired = reconcile_on(
            EndpointPolicy::OnlyLocal,
            vec![ep_on(THIS, 2), terminating_ep_on(THIS, 4, true)],
        );

        assert_eq!(slot_pods(only_front(&desired)), vec![pod_wire(2)]);
    }

    // kube-proxy topology.go: with no ready local endpoint, serving+terminating
    // local ones keep a single-replica rollout from black-holing.
    #[test]
    fn only_local_falls_back_to_serving_terminating_local_pods() {
        let desired = reconcile_on(
            EndpointPolicy::OnlyLocal,
            vec![
                ep_on(OTHER, 1),
                terminating_ep_on(THIS, 4, true),
                terminating_ep_on(THIS, 5, false),
                terminating_ep_on(OTHER, 6, true),
            ],
        );

        let front = only_front(&desired);
        assert_eq!(
            slot_pods(front),
            vec![pod_wire(4)],
            "only the local pod that is still serving may take traffic"
        );
        assert_eq!(front.local_count(), 1);
    }

    #[test]
    fn only_local_with_nothing_usable_anywhere_is_a_count_zero_front() {
        let desired = reconcile_on(
            EndpointPolicy::OnlyLocal,
            vec![
                terminating_ep_on(OTHER, 1, false),
                terminating_ep_on(THIS, 5, false),
            ],
        );

        let front = only_front(&desired);
        assert!(
            front.endpoints.is_empty(),
            "the front stays owned at count 0 so it drops instead of passing to the host"
        );
    }

    #[test]
    fn only_local_with_only_remote_ready_pods_forwards_to_them() {
        let desired = reconcile_on(
            EndpointPolicy::OnlyLocal,
            vec![
                ep_on(OTHER, 3),
                ep_on(OTHER, 1),
                terminating_ep_on(OTHER, 6, true),
                terminating_ep_on(THIS, 5, false),
            ],
        );

        let front = only_front(&desired);
        assert_eq!(
            slot_pods(front),
            vec![pod_wire(1), pod_wire(3)],
            "a stale ingress node must still serve the client, forwarded to ready pods by pod IP"
        );
        assert_eq!(front.local_count(), 0);
    }

    // Guard, not a regression test: passes without the remote fallback; fails
    // if the fallback is widened to apply alongside local pods.
    #[test]
    fn only_local_with_a_ready_local_pod_never_adds_remote_pods() {
        let desired = reconcile_on(
            EndpointPolicy::OnlyLocal,
            vec![ep_on(OTHER, 1), ep_on(THIS, 2), ep_on(OTHER, 3)],
        );

        assert_eq!(
            slot_pods(only_front(&desired)),
            vec![pod_wire(2)],
            "remote pods are a fallback only; a local pod keeps traffic on-node"
        );
    }

    // Guard, not a regression test: passes without the remote fallback; fails
    // if remote ready pods outrank a serving-terminating local pod.
    #[test]
    fn only_local_prefers_a_serving_terminating_local_pod_over_remote_ready_pods() {
        let desired = reconcile_on(
            EndpointPolicy::OnlyLocal,
            vec![ep_on(OTHER, 1), terminating_ep_on(THIS, 4, true)],
        );

        let front = only_front(&desired);
        assert_eq!(
            slot_pods(front),
            vec![pod_wire(4)],
            "a draining local pod keeps serving on-node before any cross-node fallback"
        );
        assert_eq!(front.local_count(), 1);
    }

    // kube-proxy keeps serving from serving+terminating pods when no pod is
    // ready; without that, a single-replica rollout drops every new connection
    // for the Service under the default policy.
    #[test]
    fn single_draining_pod_keeps_a_cluster_front_serving() {
        for policy in [EndpointPolicy::Uniform, EndpointPolicy::PreferLocal] {
            let desired = reconcile_on(
                policy,
                vec![
                    terminating_ep_on(OTHER, 1, true),
                    terminating_ep_on(THIS, 2, false),
                ],
            );
            assert_eq!(
                slot_pods(only_front(&desired)),
                vec![pod_wire(1)],
                "{policy:?}: the serving draining pod takes new flows, the non-serving one never"
            );
        }
    }

    // The fallback must end the moment any pod is ready, or draining pods keep
    // receiving new flows they are about to reset.
    #[test]
    fn draining_pods_get_no_new_flows_while_any_pod_is_ready() {
        for policy in [EndpointPolicy::Uniform, EndpointPolicy::PreferLocal] {
            let desired = reconcile_on(
                policy,
                vec![ep_on(OTHER, 1), terminating_ep_on(THIS, 2, true)],
            );
            assert_eq!(
                slot_pods(only_front(&desired)),
                vec![pod_wire(1)],
                "{policy:?}: terminating pods are a last resort only"
            );
        }
    }

    // OnlyLocal's cluster-wide tier follows the same ready-else-draining order.
    #[test]
    fn only_local_cluster_wide_tier_falls_back_to_remote_draining_pods() {
        let desired = reconcile_on(
            EndpointPolicy::OnlyLocal,
            vec![
                terminating_ep_on(OTHER, 1, true),
                terminating_ep_on(OTHER, 2, false),
            ],
        );
        assert_eq!(slot_pods(only_front(&desired)), vec![pod_wire(1)]);
    }

    // Eviction and pinned-flow admission read POD_TARGETS, never the policy, so
    // flipping Cluster<->Local must leave established flows to drain.
    #[test]
    fn switching_policy_does_not_change_the_pod_targets_that_pinned_flows_use() {
        let eps = || {
            vec![
                ep_on(OTHER, 1),
                ep_on(THIS, 2),
                terminating_ep_on(THIS, 4, true),
            ]
        };
        let uniform = reconcile_on(EndpointPolicy::Uniform, eps());
        let local = reconcile_on(EndpointPolicy::OnlyLocal, eps());

        assert_eq!(uniform.pod_targets, local.pod_targets);
        assert!(
            local.pod_targets.contains(&pod_wire(4)),
            "a terminating local pod keeps decap admission for its pinned flows"
        );
    }

    #[test]
    fn a_local_pod_turning_ready_narrows_the_fallback_front_to_local_only() {
        let remote = || vec![ep_on(OTHER, 1), ep_on(OTHER, 3)];
        let fallback = reconcile_on(EndpointPolicy::OnlyLocal, remote());
        let mut with_local = remote();
        with_local.push(ep_on(THIS, 2));
        let local = reconcile_on(EndpointPolicy::OnlyLocal, with_local);

        assert_eq!(
            slot_pods(only_front(&fallback)),
            vec![pod_wire(1), pod_wire(3)]
        );
        assert_eq!(only_front(&fallback).local_count(), 0);
        assert_eq!(
            slot_pods(only_front(&local)),
            vec![pod_wire(2)],
            "new flows go to the local pod once one is ready"
        );
        assert_eq!(only_front(&local).local_count(), 1);
    }

    #[test]
    fn ingress_is_published_for_every_policy_but_only_local_needs_a_local_pod() {
        let remote_only = [ep_on(OTHER, 1)];
        let refs: Vec<&Endpoint> = remote_only.iter().collect();
        let this = IpAddr::V4(THIS);
        for policy in [EndpointPolicy::Uniform, EndpointPolicy::PreferLocal] {
            assert!(
                publishes_ingress(policy, &refs, this, true),
                "{policy:?} forwards cross-node, so any beep node is a valid ingress"
            );
        }
        assert!(
            !publishes_ingress(EndpointPolicy::OnlyLocal, &refs, this, true),
            "listing a node with no local pod would send clients to a silent drop"
        );

        let local = [ep_on(THIS, 2)];
        let refs: Vec<&Endpoint> = local.iter().collect();
        assert!(publishes_ingress(
            EndpointPolicy::OnlyLocal,
            &refs,
            this,
            true
        ));
    }

    #[test]
    fn ingress_counts_a_serving_terminating_local_pod_as_usable() {
        let this = IpAddr::V4(THIS);
        let draining = [terminating_ep_on(THIS, 4, true)];
        let refs: Vec<&Endpoint> = draining.iter().collect();
        assert!(publishes_ingress(
            EndpointPolicy::OnlyLocal,
            &refs,
            this,
            true
        ));
        let remote_ready_local_dead = [ep_on(OTHER, 1), terminating_ep_on(THIS, 4, false)];
        let refs: Vec<&Endpoint> = remote_ready_local_dead.iter().collect();
        assert!(
            !publishes_ingress(EndpointPolicy::OnlyLocal, &refs, this, true),
            "a dead local pod beside a usable remote one must not list this node"
        );
    }

    #[test]
    fn remote_draining_pod_keeps_only_its_own_node_published_under_only_local() {
        let draining = [terminating_ep_on(OTHER, 5, true)];
        let refs: Vec<&Endpoint> = draining.iter().collect();
        assert!(
            !publishes_ingress(EndpointPolicy::OnlyLocal, &refs, IpAddr::V4(THIS), true),
            "a draining pod is not a fallback target, so a node without it would drop clients"
        );
        assert!(
            publishes_ingress(EndpointPolicy::OnlyLocal, &refs, IpAddr::V4(OTHER), true),
            "the node still serving the draining pod stays listed, so the Service keeps an ingress"
        );
    }

    #[test]
    fn only_local_fails_open_while_no_node_has_a_usable_pod() {
        let this = IpAddr::V4(THIS);
        let none: [&Endpoint; 0] = [];
        assert!(
            publishes_ingress(EndpointPolicy::OnlyLocal, &none, this, true),
            "a Service created before its pods must still get an ingress"
        );

        let dead = [
            terminating_ep_on(THIS, 4, false),
            terminating_ep_on(OTHER, 5, false),
        ];
        let refs: Vec<&Endpoint> = dead.iter().collect();
        assert!(
            publishes_ingress(EndpointPolicy::OnlyLocal, &refs, this, true),
            "terminating non-serving pods are not usable, so nothing is usable anywhere"
        );

        let not_ready = [Endpoint {
            ready: false,
            ..ep_on(OTHER, 1)
        }];
        let refs: Vec<&Endpoint> = not_ready.iter().collect();
        assert!(publishes_ingress(
            EndpointPolicy::OnlyLocal,
            &refs,
            this,
            true
        ));
    }

    #[test]
    fn only_local_fail_open_ends_once_any_node_has_a_usable_pod() {
        let this = IpAddr::V4(THIS);
        let remote = [ep_on(OTHER, 1)];
        let refs: Vec<&Endpoint> = remote.iter().collect();
        assert!(
            !publishes_ingress(EndpointPolicy::OnlyLocal, &refs, this, true),
            "a remote usable pod makes this node a blackhole again"
        );
        let remote_draining = [terminating_ep_on(OTHER, 1, true)];
        let refs: Vec<&Endpoint> = remote_draining.iter().collect();
        assert!(!publishes_ingress(
            EndpointPolicy::OnlyLocal,
            &refs,
            this,
            true
        ));

        let v4_remote = [ep_on(OTHER, 1)];
        let refs: Vec<&Endpoint> = v4_remote.iter().collect();
        assert!(
            publishes_ingress(EndpointPolicy::OnlyLocal, &refs, this, false),
            "a v4 pod does not count as usable for the v6 family, which stays fail-open"
        );
        let v4_local = [ep_on(THIS, 1)];
        let refs: Vec<&Endpoint> = v4_local.iter().collect();
        assert!(
            publishes_ingress(EndpointPolicy::OnlyLocal, &refs, this, false),
            "a local v4 pod serves no v6 front, but no v6 pod is usable anywhere, so the v6 front fails open"
        );
    }
}
