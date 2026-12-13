//! Watches `Service` (type=LoadBalancer) + `EndpointSlice` (+ `Node`, to
//! resolve a backend's hosting-node IP) via `politeia::HyperApiClient`
//! and folds the parsed events into `reconcile::reconcile_service`'s inputs.
//!
//! Split into two layers on purpose (Rule 14): the JSON-parsing and
//! state-folding below (`WatchState` and friends) is pure and unit-tested
//! without a network; `run_list_watch`, the list-then-watch loop around
//! `HyperApiClient::watch_stream`, is not meaningfully testable without a
//! live apiserver, so its actual decisions (backoff, relist-on-410) are
//! pulled out into standalone pure functions (`next_backoff`,
//! `is_resource_expired`, `list_resource_version`) and tested directly --
//! the loop itself is a thin, deliberately un-tested wrapper around them.

use std::{collections::HashMap, net::IpAddr, time::Duration};

use anyhow::Context;
use beep::front_swap::DesiredFront;
use beep::tunnel_remote_v6;
use beep_common::LbFrontKey;
use hyper::Method;
use politeia::HyperApiClient;
use serde_json::Value;

use crate::event::{NodeCondition, NodeEvents};
use crate::reconcile::{
    self, DesiredEntries, Endpoint, EndpointPolicy, EndpointSliceView, NodeContext, Protocol,
    ServicePort, ServiceView,
};
use crate::source_ranges::SourceRanges;
use crate::status::Notice;

/// Namespace+name identity for a Service and the EndpointSlices that back
/// it. An `EndpointSlice` references its owning Service by name only (the
/// `kubernetes.io/service-name` label), always in the Service's own
/// namespace, so this key doubles as both objects' lookup key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ServiceKey {
    pub namespace: String,
    pub name: String,
}

/// One `spec.ipFamilies[]` entry. Determines which node address families a
/// Service may be fronted/published on -- a `SingleStack` Service lists
/// exactly one; `RequireDualStack`/`PreferDualStack` both list both
/// (`spec.ipFamilyPolicy` itself is never parsed separately: the apiserver
/// already normalizes a policy's outcome into `ipFamilies`, so there is
/// nothing left for a policy value to decide here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn of(ip: IpAddr) -> Self {
        if ip.is_ipv6() {
            Family::V6
        } else {
            Family::V4
        }
    }
}

#[derive(Clone, Debug)]
struct RawServicePort {
    name: Option<String>,
    port: u16,
    protocol: Protocol,
}

#[derive(Clone, Debug, Default)]
struct RawService {
    ports: Vec<RawServicePort>,
    // Always non-empty: `parse_service` skips (returns `None` for) a
    // Service whose `spec.ipFamilies` is missing/empty, so this struct is
    // never constructed with no families to front.
    ip_families: Vec<Family>,
    policy: EndpointPolicy,
    client_ip_affinity: bool,
    source_ranges: SourceRanges,
    /// `port/PROTOCOL` of every port beep cannot front (SCTP).
    unsupported_ports: Vec<String>,
    /// `metadata.creationTimestamp` (RFC 3339 UTC, so it sorts as text).
    created: Option<String>,
    /// `ip` of every `status.loadBalancer.ingress` entry, as last observed.
    ingress_ips: Vec<String>,
}

/// A front's identity apart from the node address: two Services claiming the
/// same one would program the same front key on every node.
type PortClaim = (u16, Protocol, Family);

/// A Service port as `(port, protocol)` with the target port it resolves to.
type ResolvedPort = ((u16, Protocol), u16);

/// The Service that owns each claim; reserved ports have no owner.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PortOwners(HashMap<PortClaim, ServiceKey>);

impl PortOwners {
    fn get(&self, claim: &PortClaim) -> Option<&ServiceKey> {
        self.0.get(claim)
    }
}

/// Why a Service port is not fronted.
#[derive(Debug, PartialEq, Eq)]
enum PortVerdict {
    Fronted,
    Reserved,
    /// Owned by this older Service.
    Lost(ServiceKey),
}

impl RawService {
    fn claims(&self) -> impl Iterator<Item = PortClaim> + '_ {
        let families = &self.ip_families;
        self.ports
            .iter()
            .flat_map(move |p| families.iter().map(move |f| (p.port, p.protocol, *f)))
    }

    /// Oldest first, ties by namespace/name; a Service with no timestamp
    /// ranks last. Every node derives the same order from the same objects.
    fn rank<'a>(&'a self, key: &'a ServiceKey) -> (bool, &'a str, &'a str, &'a str) {
        (
            self.created.is_none(),
            self.created.as_deref().unwrap_or(""),
            &key.namespace,
            &key.name,
        )
    }
}

impl RawService {
    /// Whether this Service should be fronted/published on `family` --
    /// `spec.ipFamilies`-scoped fronting (the operator decision this type
    /// exists for).
    fn fronts_family(&self, family: Family) -> bool {
        self.ip_families.contains(&family)
    }
}

#[derive(Clone, Debug)]
struct RawSlicePort {
    name: Option<String>,
    port: u16,
}

#[derive(Clone, Debug)]
struct RawEndpoint {
    pod_ip: IpAddr,
    node_name: Option<String>,
    ready: bool,
    terminating: bool,
    serving: bool,
    pod_uid: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct RawEndpointSlice {
    ports: Vec<RawSlicePort>,
    endpoints: Vec<RawEndpoint>,
    /// Addresses dropped as v4-mapped v6 literals, kept so the drop is logged
    /// once per change rather than on every resync.
    dropped_v4_mapped: Vec<IpAddr>,
}

/// The WARN for v4-mapped endpoint addresses `new` drops that `old` (the same
/// slice's previous parse) did not, so an unchanged slice stays quiet.
fn v4_mapped_drop_warning(
    owner: &ServiceKey,
    slice_name: &str,
    old: Option<&RawEndpointSlice>,
    new: &RawEndpointSlice,
) -> Option<String> {
    if new.dropped_v4_mapped.is_empty()
        || old.is_some_and(|o| o.dropped_v4_mapped == new.dropped_v4_mapped)
    {
        return None;
    }
    Some(format!(
        "controller: WARN EndpointSlice {}/{slice_name} of Service {}/{} lists v4-mapped v6 \
         address(es) {:?}; dropping them (they alias the v4 dataplane key)",
        owner.namespace, owner.namespace, owner.name, new.dropped_v4_mapped
    ))
}

/// One Service's ceiling on the node-wide front maps: a quarter of the
/// steady-state rows (the endpoint map's other half is swap headroom), so no
/// single Service can fill the maps other Services' updates need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrontQuota {
    /// `FRONT_META` entries: one per port and node front address.
    pub fronts: usize,
    /// `FRONT_ENDPOINTS` entries: endpoints x fronts.
    pub rows: usize,
}

impl FrontQuota {
    pub fn for_capacity(front_meta: u32, front_endpoints: u32) -> Self {
        Self {
            fronts: (front_meta / 4) as usize,
            rows: (front_endpoints / 8) as usize,
        }
    }
}

impl Default for FrontQuota {
    fn default() -> Self {
        Self::for_capacity(
            beep::DEFAULT_MAX_FRONTS,
            beep::DEFAULT_MAX_FRONTS * beep::DEFAULT_ENDPOINTS_PER_FRONT * 2,
        )
    }
}

/// What `truncate_to_quota` saw before cutting, and what it kept.
#[derive(Clone, Copy, Default)]
struct Cut {
    fronts_total: usize,
    rows_total: usize,
    fronts_kept: usize,
    rows_kept: usize,
}

impl Cut {
    fn add(&mut self, other: Cut) {
        self.fronts_total += other.fronts_total;
        self.rows_total += other.rows_total;
        self.fronts_kept += other.fronts_kept;
        self.rows_kept += other.rows_kept;
    }

    fn exceeded(&self) -> bool {
        self.fronts_kept < self.fronts_total || self.rows_kept < self.rows_total
    }
}

/// Cuts `fronts` to at most `max_fronts` fronts and `max_rows` endpoint rows.
/// Over-many fronts are dropped from the highest port down; over-many rows
/// shorten every front's endpoint list to the longest common prefix that fits.
/// Endpoint lists are already ordered (by pod IP, local endpoints first under
/// a local-preferring policy), so the kept set depends only on the input set
/// and this node, not on list or event order. Nodes under such a policy keep
/// different sets, each serving its own view; the Condition is the
/// cluster-wide signal.
fn truncate_to_quota(
    fronts: &mut HashMap<LbFrontKey, DesiredFront>,
    max_fronts: usize,
    max_rows: usize,
) -> Cut {
    let mut cut = Cut {
        fronts_total: fronts.len(),
        rows_total: fronts.values().map(|f| f.endpoints.len()).sum(),
        ..Cut::default()
    };
    if fronts.len() > max_fronts {
        let mut keys: Vec<LbFrontKey> = fronts.keys().copied().collect();
        keys.sort_by_key(|k| (u16::from_be(k.front_port), k.proto, k.front_ip));
        for key in &keys[max_fronts..] {
            fronts.remove(key);
        }
    }
    let rows_at = |len: usize, fronts: &HashMap<LbFrontKey, DesiredFront>| -> usize {
        fronts.values().map(|f| f.endpoints.len().min(len)).sum()
    };
    let longest = fronts
        .values()
        .map(|f| f.endpoints.len())
        .max()
        .unwrap_or(0);
    let len = (0..=longest)
        .rev()
        .find(|&len| rows_at(len, fronts) <= max_rows)
        .unwrap_or(0);
    for front in fronts.values_mut() {
        front.endpoints.truncate(len);
    }
    cut.fronts_kept = fronts.len();
    cut.rows_kept = fronts.values().map(|f| f.endpoints.len()).sum();
    cut
}

/// `truncate_to_quota` over one Service's per-family front sets sharing one
/// budget. The smaller family is cut first against an even split of what is
/// left, so what it does not use flows to the larger one: a dual-stack Service
/// never loses a whole family because the other filled the budget.
fn truncate_families(
    families: &mut [HashMap<LbFrontKey, DesiredFront>],
    max_fronts: usize,
    max_rows: usize,
) -> Cut {
    let demand = |f: &HashMap<LbFrontKey, DesiredFront>| {
        (
            f.values().map(|f| f.endpoints.len()).sum::<usize>(),
            f.len(),
        )
    };
    let mut order: Vec<usize> = (0..families.len()).collect();
    order.sort_by_key(|&i| demand(&families[i]));
    let (mut fronts_left, mut rows_left) = (max_fronts, max_rows);
    let mut total = Cut::default();
    for (done, &i) in order.iter().enumerate() {
        let share = order.len() - done;
        let cut = truncate_to_quota(&mut families[i], fronts_left / share, rows_left / share);
        fronts_left -= cut.fronts_kept;
        rows_left -= cut.rows_kept;
        total.add(cut);
    }
    total
}

/// Accumulated view of every known LoadBalancer Service, its EndpointSlices,
/// and the Node-name -> IP-list map needed to resolve `EndpointSlice.
/// endpoints[].nodeName` into `reconcile::Endpoint.node_ip`. Fed exclusively
/// by `apply_*_event`, then turned into dataplane map entries by `desired`.
#[derive(Default)]
pub struct WatchState {
    /// This node's name, the reporter of Service Events.
    pub node_name: String,
    /// What one Service may take of the shared front maps.
    pub front_quota: FrontQuota,
    services: HashMap<ServiceKey, RawService>,
    // Keyed on (owning Service, this EndpointSlice's own object name): a
    // Service can be sharded across more than one EndpointSlice, and each
    // must be tracked (added/updated/removed) independently, or updating one
    // slice would silently drop every other slice's endpoints.
    slices: HashMap<ServiceKey, HashMap<String, RawEndpointSlice>>,
    // Every underlay and front address a Node object reports (`NodeAddrs`),
    // not just one per node -- a dual-stack node lists both a v4 and a v6
    // entry, and dropping either would make that whole family invisible to
    // `front_ips`/`NODE_ALLOW` below (`desired`'s doc comments) even though
    // the node genuinely serves it.
    node_ips: HashMap<String, NodeAddrs>,
    // Every Node known to exist, including one whose addresses have never
    // parsed (absent from `node_ips`): such a Node is present, so its
    // backends have not departed.
    node_names: std::collections::HashSet<String>,
    // Whether the initial Node LIST has completed at least once. `false`
    // means `node_ips` is empty (or partial) purely because the LIST hasn't
    // delivered its results yet, NOT because the cluster genuinely has no
    // nodes -- `desired`'s doc comment on `front_ips` explains why that
    // distinction matters. A one-way latch: `replace_nodes` also runs
    // on every 410-Gone relist, not just the very first LIST, but setting an
    // already-`true` bool to `true` again is a no-op, so that's harmless.
    nodes_listed: bool,
    // The same one-way latch for the Service and EndpointSlice sets. A
    // restart that programmed fronts from Services alone, before the slices
    // arrived, would write every live front at count 0 and refuse new flows;
    // see `fully_listed`.
    services_listed: bool,
    slices_listed: bool,
    // The warnings `desired` last reported (other-family-only, not fully listed), so a condition
    // that persists across reconcile ticks is logged once, not every tick.
    other_family_warned: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// Ports no Service may front (`--reserved-ports`).
    reserved_ports: Vec<u16>,
    // The over-quota condition `desired` last computed per Service, and the
    // Services whose condition appeared, changed or cleared since the caller
    // last drained them (`take_quota_changed`).
    quota_notices: std::sync::Mutex<HashMap<ServiceKey, Notice>>,
    quota_changed: std::sync::Mutex<std::collections::HashSet<ServiceKey>>,
}

/// Replaces `warned` with `current` and returns the messages in `current`
/// that were not already in `warned`. A condition that clears and later
/// returns is reported again.
fn newly_warned(
    warned: &mut std::collections::BTreeSet<String>,
    current: std::collections::BTreeSet<String>,
) -> Vec<String> {
    let fresh = current.difference(warned).cloned().collect();
    *warned = current;
    fresh
}

enum EventKind {
    Upsert,
    Delete,
}

fn added(object: &Value) -> Value {
    serde_json::json!({"type": "ADDED", "object": object})
}

fn event_kind(event: &Value) -> Option<EventKind> {
    match event["type"].as_str()? {
        "ADDED" | "MODIFIED" => Some(EventKind::Upsert),
        "DELETED" => Some(EventKind::Delete),
        // BOOKMARK carries no object of interest; anything else is unknown.
        _ => None,
    }
}

fn metadata_name(obj: &Value) -> Option<String> {
    obj["metadata"]["name"].as_str().map(str::to_owned)
}

fn service_key(obj: &Value) -> Option<ServiceKey> {
    Some(ServiceKey {
        namespace: obj["metadata"]["namespace"].as_str()?.to_owned(),
        name: metadata_name(obj)?,
    })
}

/// An `EndpointSlice`'s owning Service, read off the
/// `kubernetes.io/service-name` label the apiserver's EndpointSlice
/// controller always sets -- there is no other reference to the Service on
/// this object.
fn owning_service_key(obj: &Value) -> Option<ServiceKey> {
    Some(ServiceKey {
        namespace: obj["metadata"]["namespace"].as_str()?.to_owned(),
        name: obj["metadata"]["labels"]["kubernetes.io/service-name"]
            .as_str()?
            .to_owned(),
    })
}

fn proto_label(p: Protocol) -> &'static str {
    match p {
        Protocol::Tcp => "TCP",
        Protocol::Udp => "UDP",
    }
}

fn parse_protocol(s: Option<&str>) -> Option<Protocol> {
    match s.unwrap_or("TCP") {
        "TCP" => Some(Protocol::Tcp),
        "UDP" => Some(Protocol::Udp),
        _ => None,
    }
}

/// Parses `spec.ipFamilies` (e.g. `["IPv4"]`, `["IPv4", "IPv6"]`) into the
/// families `RawService::fronts_family` should admit. `None` for a missing
/// or empty list -- `parse_service`'s caller skips the Service entirely in
/// that case, since the apiserver always populates this field on a live
/// Service (only an old cached object or a malformed test fixture omits
/// it).
fn parse_ip_families(obj: &Value) -> Option<Vec<Family>> {
    let families: Vec<Family> = obj["spec"]["ipFamilies"]
        .as_array()?
        .iter()
        .filter_map(|f| match f.as_str()? {
            "IPv4" => Some(Family::V4),
            "IPv6" => Some(Family::V6),
            _ => None,
        })
        .collect();
    if families.is_empty() {
        None
    } else {
        Some(families)
    }
}

/// Parses a `Service` object into its LoadBalancer front ports. Returns
/// `None` for a non-`LoadBalancer` Service (or one missing `spec` entirely)
/// -- this dataplane only ever fronts `type=LoadBalancer` traffic
/// (`ebpf-lb-dataplane.md`'s node-owned-address model), so anything else
/// must never reach `reconcile_service`. Also returns `None` for a Service
/// with a missing/empty `spec.ipFamilies` -- see the `parse_ip_families`
/// call below.
fn parse_service(obj: &Value) -> Option<RawService> {
    if obj["spec"]["type"].as_str()? != "LoadBalancer" {
        return None;
    }
    let unsupported_ports = obj["spec"]["ports"]
        .as_array()?
        .iter()
        .filter(|p| parse_protocol(p["protocol"].as_str()).is_none())
        .map(|p| {
            format!(
                "{}/{}",
                p["port"],
                p["protocol"].as_str().unwrap_or("unknown")
            )
        })
        .collect();
    let ports = obj["spec"]["ports"]
        .as_array()?
        .iter()
        .filter_map(|p| {
            Some(RawServicePort {
                name: p["name"].as_str().map(str::to_owned),
                port: u16::try_from(p["port"].as_u64()?).ok()?,
                protocol: parse_protocol(p["protocol"].as_str())?,
            })
        })
        .collect();
    // Fail closed: a missing/empty spec.ipFamilies (an old cached object or
    // malformed input -- a live apiserver always sets this) skips the
    // Service entirely, the same as any other unparseable Service, rather
    // than fronting/publishing it on every known family.
    let Some(ip_families) = parse_ip_families(obj) else {
        let namespace = obj["metadata"]["namespace"].as_str().unwrap_or("?");
        let name = metadata_name(obj).unwrap_or_else(|| "?".to_owned());
        eprintln!(
            "controller: WARN Service {namespace}/{name} has no spec.ipFamilies (missing/empty) \
             -- skipping it rather than fronting/publishing on every known family"
        );
        return None;
    };
    let policy = EndpointPolicy::from_spec(
        obj["spec"]["externalTrafficPolicy"].as_str(),
        obj["spec"]["trafficDistribution"].as_str(),
    );
    Some(RawService {
        ports,
        ip_families,
        policy,
        client_ip_affinity: reconcile::client_ip_affinity(obj["spec"]["sessionAffinity"].as_str()),
        source_ranges: SourceRanges::parse(
            obj["spec"]["loadBalancerSourceRanges"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .map(|e| e.as_str().unwrap_or("<non-string entry>")),
        ),
        unsupported_ports,
        created: obj["metadata"]["creationTimestamp"]
            .as_str()
            .map(str::to_owned),
        ingress_ips: obj["status"]["loadBalancer"]["ingress"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter_map(|e| e["ip"].as_str().map(str::to_owned))
            .collect(),
    })
}

/// Parses an `EndpointSlice` object. `conditions.ready` defaults to `true`
/// when absent (the Kubernetes API's own documented default for that
/// field) -- treating a missing value as "not ready" would silently exclude
/// every endpoint an apiserver doesn't bother setting the field on.
fn parse_endpoint_slice(obj: &Value) -> RawEndpointSlice {
    let ports = obj["ports"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    Some(RawSlicePort {
                        name: p["name"].as_str().map(str::to_owned),
                        port: u16::try_from(p["port"].as_u64()?).ok()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let slice_namespace = obj["metadata"]["namespace"].as_str();
    let mut dropped_v4_mapped = Vec::new();
    // The apiserver omits `endpoints` once the last pod is gone; reading that as
    // unparseable would keep the departed endpoint, and its pins, forever.
    let endpoints = obj["endpoints"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|e| {
            let pod_ip: IpAddr = e["addresses"].as_array()?.first()?.as_str()?.parse().ok()?;
            if is_v4_mapped(pod_ip) {
                dropped_v4_mapped.push(pod_ip);
                return None;
            }
            let ready = e["conditions"]["ready"].as_bool().unwrap_or(true);
            Some(RawEndpoint {
                pod_ip,
                node_name: e["nodeName"].as_str().map(str::to_owned),
                ready,
                serving: e["conditions"]["serving"].as_bool().unwrap_or(ready),
                terminating: e["conditions"]["terminating"].as_bool().unwrap_or(false),
                pod_uid: trusted_pod_uid(&e["targetRef"], slice_namespace),
            })
        })
        .collect();
    RawEndpointSlice {
        ports,
        endpoints,
        dropped_v4_mapped,
    }
}

/// The pod uid an endpoint's `targetRef` vouches for. A slice's author can
/// write any `targetRef`, so only a Pod reference into the slice's own
/// namespace counts; anything else could name another tenant's pod.
fn trusted_pod_uid(target_ref: &Value, slice_namespace: Option<&str>) -> Option<String> {
    if target_ref["kind"].as_str() != Some("Pod") {
        return None;
    }
    if let Some(ns) = target_ref["namespace"].as_str() {
        if Some(ns) != slice_namespace {
            return None;
        }
    }
    target_ref["uid"].as_str().map(str::to_owned)
}

/// The two address roles one `Node` object plays, kept strictly separate:
/// `underlay` is where peers reach this node (Geneve remote, `NODE_ALLOW`),
/// `fronts` is where clients reach it (front map entries,
/// `status.loadBalancer.ingress`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct NodeAddrs {
    underlay: Vec<IpAddr>,
    fronts: Vec<IpAddr>,
}

impl NodeAddrs {
    fn contains(&self, ip: IpAddr) -> bool {
        self.underlay.contains(&ip) || self.fronts.contains(&ip)
    }
}

/// Most addresses of one type kept per Node; a dual-stack node needs two, and
/// the rest of a longer list is dropped so one Node object cannot flood
/// `NODE_ALLOW` or the front set.
const MAX_ADDRS_PER_TYPE: usize = 4;

/// A v6 literal in `::ffff:0:0/96` encodes to the same dataplane key as the
/// v4 address it embeds, so it can never be a front, pod or peer address.
fn is_v4_mapped(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

/// Whether `ip` can be a peer or front address: a routable unicast address
/// that is not a v4-mapped v6 literal.
fn is_usable_node_addr(ip: IpAddr) -> bool {
    let reserved = is_v4_mapped(ip)
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
            IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
        };
    !reserved
}

/// Parses every `type` address of a `Node` object; an address that fails to
/// parse or is not a usable unicast address is logged and skipped, not
/// silently dropped, so a malformed apiserver response stays diagnosable.
fn parse_addresses_of_type(addresses: &[Value], ty: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for s in addresses
        .iter()
        .filter(|a| a["type"] == ty)
        .filter_map(|a| a["address"].as_str())
    {
        let ip = match s.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(e) => {
                eprintln!("controller: Node {ty} {s:?} failed to parse, dropping: {e}");
                continue;
            }
        };
        if out.contains(&ip) {
            continue;
        }
        if !is_usable_node_addr(ip) {
            eprintln!("controller: Node {ty} {s:?} is not a routable unicast address, dropping");
        } else if out.len() >= MAX_ADDRS_PER_TYPE {
            eprintln!(
                "controller: Node {ty} {s:?} exceeds {MAX_ADDRS_PER_TYPE} addresses per type, \
                 dropping"
            );
        } else {
            out.push(ip);
        }
    }
    out
}

/// Per address family, `preferred`'s addresses when it has any of that
/// family, else `fallback`'s.
fn prefer_per_family(preferred: &[IpAddr], fallback: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = preferred.to_vec();
    for fb in fallback {
        if !preferred.iter().any(|p| p.is_ipv6() == fb.is_ipv6()) {
            out.push(*fb);
        }
    }
    out
}

/// Derives a Node's underlay and front addresses from `status.addresses`,
/// each rule applied independently within each address family so a v4 node
/// with both and a v6 side with only InternalIP resolve correctly:
/// - underlay: InternalIP when configured, else ExternalIP (a CCM-managed
///   node may carry only ExternalIP and must still join the mesh);
/// - fronts: ExternalIP when configured, else InternalIP (the
///   internet-facing address is the one clients dial and the one to
///   publish).
///
/// Every address of the chosen type is kept, not one -- a dual-stack node
/// lists a v4 and a v6 entry (`pick_underlay_ip` narrows a peer's underlay
/// list back down to the one Geneve remote a given endpoint resolution
/// needs).
fn parse_node_addrs(obj: &Value) -> NodeAddrs {
    let Some(addresses) = obj["status"]["addresses"].as_array() else {
        return NodeAddrs::default();
    };
    let internal = parse_addresses_of_type(addresses, "InternalIP");
    let external = parse_addresses_of_type(addresses, "ExternalIP");
    NodeAddrs {
        underlay: prefer_per_family(&internal, &external),
        fronts: prefer_per_family(&external, &internal),
    }
}

/// "IPv4"/"IPv6", for naming a family in a log line.
fn family_label(ip: IpAddr) -> &'static str {
    if ip.is_ipv6() {
        "IPv6"
    } else {
        "IPv4"
    }
}

/// The outcome of `pick_underlay_ip` narrowing a peer node's underlay
/// address list down to one Geneve tunnel remote. `shared_family` is `false` only
/// on the no-common-family fallback (`pick_underlay_ip`'s doc comment) --
/// callers use this to WARN about a tunnel remote this node may not be able
/// to route, without needing to capture stderr in a test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnderlayPick {
    ip: IpAddr,
    shared_family: bool,
}

/// Picks the ONE Geneve tunnel remote (`Endpoint.node_ip`, `LbFrontBackend.
/// backend_node_ip`) to use for a peer node that reports more than one
/// underlay family. Prefers the peer address matching `local_node_ip`'s
/// own family (this node's `--node-ip`) -- the common case, where a
/// same-family front stays same-family end to end -- and falls back to the
/// peer's other family when there's no match, e.g. a v6-only local node
/// reaching a dual-stack peer, or a dual-stack local node reaching a
/// v6-only one; `UnderlayPick::shared_family` is `false` exactly on that
/// fallback, so a caller can WARN that the resulting tunnel remote may not
/// be routable from this node. Returns `None` only when `peer_ips` is
/// empty, which `WatchState::node_ips` never stores (`apply_node_event`
/// only inserts a non-empty list).
fn pick_underlay_ip(peer_ips: &[IpAddr], local_node_ip: IpAddr) -> Option<UnderlayPick> {
    let local_is_v6 = local_node_ip.is_ipv6();
    if let Some(ip) = peer_ips.iter().find(|ip| ip.is_ipv6() == local_is_v6) {
        return Some(UnderlayPick {
            ip: *ip,
            shared_family: true,
        });
    }
    peer_ips.first().map(|ip| UnderlayPick {
        ip: *ip,
        shared_family: false,
    })
}

/// Whether any address in `local` is in the same family as any in `peer`.
/// `pick_underlay_ip` only prefers `--node-ip`'s family, so a dual-stack
/// local node reaching a v6-only peer is a healthy fallback; only a pair with
/// no family in common at all is unroutable.
fn shares_family(local: &[IpAddr], peer: &[IpAddr]) -> bool {
    local
        .iter()
        .any(|l| peer.iter().any(|p| l.is_ipv6() == p.is_ipv6()))
}

/// The Service's key when an ADDED/MODIFIED event shows a non-`LoadBalancer`
/// Service still carrying `status.loadBalancer.ingress` or beep's
/// `status.conditions` entry: beep no longer forwards for it, so what this
/// node published must be withdrawn. Reading both off the event itself avoids
/// a GET per non-LB Service.
pub fn stale_ingress_key(event: &Value) -> Option<ServiceKey> {
    if !matches!(event_kind(event)?, EventKind::Upsert) {
        return None;
    }
    let obj = &event["object"];
    let service_type = obj["spec"]["type"].as_str()?;
    let has_ingress = obj["status"]["loadBalancer"]["ingress"]
        .as_array()
        .is_some_and(|ingress| !ingress.is_empty());
    let has_condition = obj["status"]["conditions"]
        .as_array()
        .is_some_and(|cs| cs.iter().any(crate::status::is_ours));
    (service_type != "LoadBalancer" && (has_ingress || has_condition))
        .then(|| service_key(obj))
        .flatten()
}

/// The Service's key when `event` deletes it: nothing is left to clear.
pub fn deleted_service_key(event: &Value) -> Option<ServiceKey> {
    matches!(event_kind(event)?, EventKind::Delete)
        .then(|| service_key(&event["object"]))
        .flatten()
}

/// `stale_ingress_key` over a complete Service LIST, catching Services that
/// changed type while the watch was disconnected.
pub fn stale_ingress_keys(items: &[Value]) -> Vec<ServiceKey> {
    items
        .iter()
        .filter_map(|item| stale_ingress_key(&added(item)))
        .collect()
}

impl WatchState {
    pub fn for_node(node_name: String, reserved_ports: Vec<u16>) -> Self {
        Self {
            node_name,
            reserved_ports,
            ..Self::default()
        }
    }

    /// The Service owning each port claim: the oldest by creation time, ties by
    /// namespace/name, so every node picks the same one. A reserved port has
    /// no owner.
    pub fn port_owners(&self) -> PortOwners {
        let mut best: HashMap<PortClaim, (&ServiceKey, &RawService)> = HashMap::new();
        for (key, svc) in &self.services {
            for claim in svc.claims() {
                if self.reserved_ports.contains(&claim.0) {
                    continue;
                }
                let beaten = best
                    .get(&claim)
                    .is_some_and(|(owner, owner_svc)| owner_svc.rank(owner) <= svc.rank(key));
                if !beaten {
                    best.insert(claim, (key, svc));
                }
            }
        }
        PortOwners(
            best.into_iter()
                .map(|(claim, (key, _))| (claim, key.clone()))
                .collect(),
        )
    }

    /// Keys of the Services whose port ownership differs from `before`, e.g.
    /// a loser promoted because the older Service was deleted.
    pub fn services_with_changed_ports(&self, before: &PortOwners) -> Vec<ServiceKey> {
        let after = self.port_owners();
        self.services
            .iter()
            .filter(|(_, svc)| svc.claims().any(|c| before.get(&c) != after.get(&c)))
            .map(|(key, _)| key.clone())
            .collect()
    }

    fn port_verdict(
        &self,
        owners: &PortOwners,
        key: &ServiceKey,
        svc: &RawService,
        port: &RawServicePort,
    ) -> PortVerdict {
        if self.reserved_ports.contains(&port.port) {
            return PortVerdict::Reserved;
        }
        svc.ip_families
            .iter()
            .find_map(|f| match owners.get(&(port.port, port.protocol, *f)) {
                Some(owner) if owner != key => Some(PortVerdict::Lost(owner.clone())),
                _ => None,
            })
            .unwrap_or(PortVerdict::Fronted)
    }

    /// Returns the event's `ServiceKey` when it left the Service tracked as
    /// `type=LoadBalancer` (a fresh ADDED/MODIFIED), or `None` for a delete,
    /// a type change away from LoadBalancer, or an event this state doesn't
    /// track at all. Callers use this to scope a status-publish (or any
    /// other per-event follow-up) to just the Service that actually
    /// changed, instead of re-verifying every tracked Service on every
    /// event.
    pub fn apply_service_event(&mut self, event: &Value) -> Option<ServiceKey> {
        let kind = event_kind(event)?;
        let obj = &event["object"];
        let key = service_key(obj)?;
        match kind {
            EventKind::Delete => {
                self.services.remove(&key);
                None
            }
            // A Service that changed type away from LoadBalancer must stop
            // fronting traffic just like a delete -- `parse_service`
            // returning `None` here and `services.remove` covers both.
            EventKind::Upsert => match parse_service(obj) {
                Some(raw) => {
                    self.services.insert(key.clone(), raw);
                    Some(key)
                }
                None => {
                    self.services.remove(&key);
                    None
                }
            },
        }
    }

    /// THIS node's own Node entry, found by matching `local_node_ip`
    /// against the union of its underlay and front addresses: `--node-ip`
    /// may be either (e.g. an ExternalIP on a node that also has an
    /// InternalIP).
    fn own_node_addrs(&self, local_node_ip: IpAddr) -> Option<&NodeAddrs> {
        self.node_ips
            .values()
            .find(|addrs| addrs.contains(local_node_ip))
    }

    /// Every address (underlay and front) THIS node's own Node object
    /// reports -- the anchor set `status::merged_ingress` uses to tell this
    /// node's own `status.loadBalancer.ingress` entries apart from another
    /// node's, including a previously published address (e.g. an
    /// InternalIP) that is no longer a front and must be removed.
    /// Falls back to `[local_node_ip]` alone when this node's own Node
    /// entry hasn't resolved yet (the startup race `desired`'s
    /// `pod_targets_known` doc comment covers for POD_TARGETS): the
    /// CLI-configured `--node-ip` is always a valid entry for itself
    /// regardless of watch timing, so status-publishing for that one
    /// family never regresses versus before this node gained multi-family
    /// awareness.
    pub fn own_node_ips(&self, local_node_ip: IpAddr) -> Vec<IpAddr> {
        self.own_node_addrs(local_node_ip)
            .map(|addrs| {
                let mut all = addrs.underlay.clone();
                for ip in &addrs.fronts {
                    if !all.contains(ip) {
                        all.push(*ip);
                    }
                }
                all
            })
            .unwrap_or_else(|| vec![local_node_ip])
    }

    /// `own_node_ips`, or `None` until the initial Node LIST has completed.
    /// The Lease address set must not be published from the pre-LIST
    /// fallback: it lacks the front addresses, so peers would prune them from
    /// ingress after a restart.
    pub fn lease_ips(&self, local_node_ip: IpAddr) -> Option<Vec<IpAddr>> {
        self.nodes_listed.then(|| self.own_node_ips(local_node_ip))
    }

    /// This node's FRONT addresses that should be published to `key`'s
    /// `status.loadBalancer.ingress` right now -- narrowed to `key`'s own
    /// `spec.ipFamilies`, the same way `desired`'s front_ip loop narrows
    /// FRONT_META/FRONT_ENDPOINTS. A dual-stack Service on a dual-stack node
    /// returns both addresses, so its caller publishes a two-entry
    /// ingress; a family this node lacks, or a family the Service doesn't
    /// list, is never returned. Empty when `key` isn't tracked.
    pub fn ips_to_publish(&self, key: &ServiceKey, local_node_ip: IpAddr) -> Vec<IpAddr> {
        let Some(svc) = self.services.get(key) else {
            return Vec::new();
        };
        let fronts = match self.own_node_addrs(local_node_ip) {
            Some(addrs) => addrs.fronts.clone(),
            None => vec![local_node_ip],
        };
        // A Service whose every port lost its claim in a family is not fronted
        // there, so its address must not be advertised.
        let owners = self.port_owners();
        // Only `externalTrafficPolicy: Local` narrows the set further: this
        // node is listed only while it hosts a usable local pod or no node
        // does (fail-open). Until this
        // node's own Node entry resolves, locality is unknowable, so it is not
        // pruned.
        let own_known = self.own_node_addrs(local_node_ip).is_some();
        let endpoints: Vec<Endpoint> = self
            .slices
            .get(key)
            .into_iter()
            .flat_map(|slices| slices.values())
            .flat_map(|slice| slice.endpoints.iter())
            .map(|e| {
                let node_addrs = e
                    .node_name
                    .as_deref()
                    .and_then(|n| self.node_ips.get(n))
                    .map(|a| a.underlay.iter().chain(&a.fronts).copied().collect())
                    .unwrap_or_default();
                Endpoint {
                    pod_ip: e.pod_ip,
                    node_ip: local_node_ip,
                    node_addrs,
                    ready: e.ready,
                    terminating: e.terminating,
                    serving: e.serving,
                    ports: Vec::new(),
                    target_overrides: Vec::new(),
                    pod_uid: None,
                }
            })
            .collect();
        let endpoints: Vec<&Endpoint> = endpoints.iter().collect();
        fronts
            .into_iter()
            .filter(|ip| svc.fronts_family(Family::of(*ip)))
            .filter(|ip| {
                svc.ports.is_empty()
                    || svc
                        .ports
                        .iter()
                        .any(|p| owners.get(&(p.port, p.protocol, Family::of(*ip))) == Some(key))
            })
            .filter(|ip| {
                !own_known
                    || reconcile::publishes_ingress(
                        svc.policy,
                        &endpoints,
                        local_node_ip,
                        ip.is_ipv4(),
                    )
            })
            .collect()
    }

    /// The Service-spec content beep drops for `key`: SCTP ports and
    /// endpoints without a `nodeName` (selector-less external backends). One
    /// condition, `None` when nothing is dropped. Identical on every node.
    fn unsupported_notice(&self, key: &ServiceKey) -> Option<Notice> {
        let svc = self.services.get(key)?;
        let mut parts = Vec::new();
        if !svc.unsupported_ports.is_empty() {
            parts.push(format!(
                "port(s) {} use a protocol beep does not support (only TCP and UDP) and are not fronted",
                svc.unsupported_ports.join(", ")
            ));
        }
        let nodeless = self
            .slices
            .get(key)
            .into_iter()
            .flat_map(|slices| slices.values())
            .flat_map(|slice| slice.endpoints.iter())
            .filter(|e| e.node_name.is_none())
            .count();
        if nodeless > 0 {
            parts.push(format!(
                "{nodeless} endpoint(s) have no nodeName (selector-less or external backends) \
                 and are not load balanced"
            ));
        }
        (!parts.is_empty()).then(|| Notice {
            type_: crate::status::UNSUPPORTED_CONDITION_TYPE,
            reason: "UnsupportedSpec",
            message: parts.join("; "),
        })
    }

    /// The ports of `key` this node does not front because an older Service
    /// owns them or they are reserved, as one condition.
    fn port_notice(&self, key: &ServiceKey) -> Option<Notice> {
        let svc = self.services.get(key)?;
        let owners = self.port_owners();
        let unfronted: Vec<String> = svc
            .ports
            .iter()
            .filter_map(|port| {
                let label = format!("{}/{}", port.port, proto_label(port.protocol));
                match self.port_verdict(&owners, key, svc, port) {
                    PortVerdict::Fronted => None,
                    PortVerdict::Reserved => Some(format!(
                        "{label} is a reserved port (--reserved-ports) and is never fronted"
                    )),
                    PortVerdict::Lost(_) => {
                        Some(format!("{label} is already claimed by an older Service"))
                    }
                }
            })
            .collect();
        (!unfronted.is_empty()).then(|| Notice {
            type_: crate::status::PORT_CONDITION_TYPE,
            reason: "PortNotFronted",
            message: format!("not fronted: {}", unfronted.join("; ")),
        })
    }

    /// `spec.loadBalancerSourceRanges` entries that are not CIDRs. The Service
    /// stays restricted and admits no client until they are fixed.
    fn source_ranges_notice(&self, key: &ServiceKey) -> Option<Notice> {
        let invalid = self.services.get(key)?.source_ranges.invalid();
        (!invalid.is_empty()).then(|| Notice {
            type_: crate::status::SOURCE_RANGES_CONDITION_TYPE,
            reason: "InvalidSourceRanges",
            message: format!(
                "loadBalancerSourceRanges has invalid CIDR(s) {invalid:?}; the Service admits \
                 no client until they are fixed"
            ),
        })
    }

    /// Every condition `key` should carry on this node.
    pub fn notices(&self, key: &ServiceKey) -> Vec<Notice> {
        self.unsupported_notice(key)
            .into_iter()
            .chain(self.port_notice(key))
            .chain(self.source_ranges_notice(key))
            .chain(self.quota_notices.lock().unwrap().get(key).cloned())
            .collect()
    }

    fn record_quota_notices(&self, current: HashMap<ServiceKey, Notice>) {
        let mut stored = self.quota_notices.lock().unwrap();
        let mut changed = self.quota_changed.lock().unwrap();
        for key in stored.keys().chain(current.keys()) {
            if stored.get(key) != current.get(key) {
                changed.insert(key.clone());
            }
        }
        *stored = current;
    }

    /// The Services whose over-quota condition changed since the last call;
    /// their status needs re-publishing.
    pub fn take_quota_changed(&self) -> Vec<ServiceKey> {
        self.quota_changed.lock().unwrap().drain().collect()
    }

    /// Whether this node may publish `status.loadBalancer.ingress` yet: only
    /// once the Service, EndpointSlice and Node LISTs have all completed.
    /// Before that `desired` programs no front (`fronts_known` is false), so an
    /// address published now would be one this node does not forward for, and
    /// the Node-less fallback holds only `--node-ip`'s family. An
    /// `externalTrafficPolicy: Local` Service additionally fails open on "no
    /// usable pod anywhere", which before the EndpointSlice LIST only means
    /// "not listed yet". The caller re-publishes every Service when this
    /// flips to true.
    pub fn ingress_decidable(&self) -> bool {
        self.fully_listed()
    }

    /// Keys of the Services whose published ingress depends on which pods
    /// this node hosts (`externalTrafficPolicy: Local`), so an endpoint or
    /// Node change must re-evaluate them.
    pub fn local_policy_service_keys(&self) -> Vec<ServiceKey> {
        self.services
            .iter()
            .filter(|(_, svc)| svc.policy == EndpointPolicy::OnlyLocal)
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Whether the Service `key` is tracked with `externalTrafficPolicy: Local`.
    pub fn is_local_policy(&self, key: &ServiceKey) -> bool {
        self.services
            .get(key)
            .is_some_and(|svc| svc.policy == EndpointPolicy::OnlyLocal)
    }

    /// Every currently-tracked Service's key -- used to republish
    /// `status.loadBalancer.ingress` for ALL of them when this node's own
    /// address set changes (`main.rs`'s `on_node`), since a Node event
    /// carries no signal about which Service specifically is affected.
    pub fn service_keys(&self) -> Vec<ServiceKey> {
        self.services.keys().cloned().collect()
    }

    /// Each tracked Service with the ingress addresses its last watch event
    /// carried.
    pub fn published_ingress_ips(&self) -> Vec<(ServiceKey, Vec<String>)> {
        self.services
            .iter()
            .map(|(key, svc)| (key.clone(), svc.ingress_ips.clone()))
            .collect()
    }

    /// Returns the owning Service's key when its ingress depends on local
    /// pods (`externalTrafficPolicy: Local`), so the caller can re-publish it.
    pub fn apply_endpoint_slice_event(&mut self, event: &Value) -> Option<ServiceKey> {
        let kind = event_kind(event)?;
        let obj = &event["object"];
        let (owner, slice_name) = (owning_service_key(obj)?, metadata_name(obj)?);
        let local_policy = self.is_local_policy(&owner);
        let notices_before = self.unsupported_notice(&owner);
        match kind {
            EventKind::Delete => {
                if let Some(slices) = self.slices.get_mut(&owner) {
                    slices.remove(&slice_name);
                }
            }
            EventKind::Upsert => {
                let parsed = parse_endpoint_slice(obj);
                let slices = self.slices.entry(owner.clone()).or_default();
                if let Some(warning) =
                    v4_mapped_drop_warning(&owner, &slice_name, slices.get(&slice_name), &parsed)
                {
                    eprintln!("{warning}");
                }
                slices.insert(slice_name, parsed);
            }
        }
        (local_policy || self.unsupported_notice(&owner) != notices_before).then_some(owner)
    }

    pub fn apply_node_event(&mut self, event: &Value) {
        let Some(kind) = event_kind(event) else {
            return;
        };
        let obj = &event["object"];
        let Some(name) = metadata_name(obj) else {
            return;
        };
        match kind {
            EventKind::Delete => {
                self.node_ips.remove(&name);
                self.node_names.remove(&name);
            }
            EventKind::Upsert => {
                self.node_names.insert(name.clone());
                let mut addrs = parse_node_addrs(obj);
                // An address another Node already claims stays with that
                // Node: two Nodes sharing one would make own-node identity,
                // NODE_ALLOW and the fronts depend on event order.
                let claimed_elsewhere = |ip: &IpAddr| {
                    self.node_ips
                        .iter()
                        .any(|(other, a)| *other != name && a.contains(*ip))
                };
                for list in [&mut addrs.underlay, &mut addrs.fronts] {
                    list.retain(|ip| {
                        let taken = claimed_elsewhere(ip);
                        if taken {
                            eprintln!(
                                "controller: Node {name} address {ip} is already claimed by \
                                 another Node, dropping"
                            );
                        }
                        !taken
                    });
                }
                // Only overwrite on a successful parse -- a Node update
                // that reports zero parseable Internal/ExternalIP entries
                // leaves this node's previously-known address(es) in place
                // rather than wiping them. `fronts` is non-empty exactly
                // when `underlay` is.
                if !addrs.underlay.is_empty() {
                    self.node_ips.insert(name, addrs);
                }
            }
        }
    }

    /// Replaces every tracked Service with a complete LIST's items in one
    /// step: a Service deleted while the watch was disconnected is absent
    /// from the list and must stop fronting traffic, which per-item ADDED
    /// replays can never express. Returns the keys left tracked, for the
    /// caller's status publish.
    ///
    /// Refuses (keeping the held set) an empty list while Services are held:
    /// the list is cluster-wide, so it always contains at least the default
    /// `kubernetes` Service, and an empty one would withdraw every front and
    /// pass all traffic through to the host.
    pub fn replace_services(&mut self, items: &[Value]) -> anyhow::Result<Vec<ServiceKey>> {
        if items.is_empty() && !self.services.is_empty() {
            anyhow::bail!(
                "relist refused: empty Service relist: keeping the previous {} tracked Service(s)",
                self.services.len()
            );
        }
        let mut fresh = WatchState::default();
        let keys = items
            .iter()
            .filter_map(|item| fresh.apply_service_event(&added(item)))
            .collect();
        self.services = fresh.services;
        self.services_listed = true;
        Ok(keys)
    }

    /// Replaces every tracked EndpointSlice with a complete LIST's items in
    /// one step (see `replace_services`). Never clear-then-refill: reconciling
    /// between the two would read every backend as departed.
    ///
    /// Refuses (keeping the held set) a list that carries no slice for any
    /// tracked Service when slices for tracked Services are held: every live
    /// LoadBalancer Service keeps an EndpointSlice object even with zero
    /// endpoints, so that shape is a truncated or empty-but-successful LIST,
    /// and accepting it would sweep every backend. A deleted Service is not
    /// affected: it is absent from `services`, so its slices do not count.
    pub fn replace_endpoint_slices(&mut self, items: &[Value]) -> anyhow::Result<()> {
        let mut fresh = WatchState::default();
        for item in items {
            fresh.apply_endpoint_slice_event(&added(item));
        }
        let tracked_with_slices =
            |slices: &HashMap<ServiceKey, HashMap<String, RawEndpointSlice>>| {
                slices
                    .iter()
                    .filter(|(key, set)| self.services.contains_key(key) && !set.is_empty())
                    .count()
            };
        let (held, listed) = (
            tracked_with_slices(&self.slices),
            tracked_with_slices(&fresh.slices),
        );
        if held > 0 && listed == 0 {
            anyhow::bail!(
                "relist refused: EndpointSlice relist of {} item(s): none belongs to a tracked Service \
                 while {held} tracked Service(s) hold slices; keeping the previous set",
                items.len()
            );
        }
        self.slices = fresh.slices;
        self.slices_listed = true;
        Ok(())
    }

    /// Replaces the Node set with a complete LIST's items in one step and
    /// marks the Node set known (`nodes_listed`). A Node still listed but
    /// without a parseable address keeps its previous addresses, as
    /// `apply_node_event` does for the same update, and stays present even
    /// with none.
    ///
    /// Refuses (keeping the held set) a list in which this node's own Node
    /// (matched by `local_node_ip`) is missing while a non-empty Node set is
    /// already held: this node is running, so its Node object exists, and
    /// such a list is empty or truncated; accepting it would read every
    /// peer's backends as departed. With nothing held the list is accepted,
    /// so a `--node-ip` that matches no Node cannot wedge startup.
    pub fn replace_nodes(&mut self, items: &[Value], local_node_ip: IpAddr) -> anyhow::Result<()> {
        let mut fresh = WatchState::default();
        for item in items {
            fresh.apply_node_event(&added(item));
            if let Some(name) = metadata_name(item) {
                if let Some(prev) = self.node_ips.get(&name) {
                    fresh.node_ips.entry(name).or_insert_with(|| prev.clone());
                }
            }
        }
        if fresh.own_node_addrs(local_node_ip).is_none() {
            if !self.node_names.is_empty() {
                anyhow::bail!(
                    "relist refused: Node relist of {} item(s): none carries this node's address \
                     {local_node_ip}; keeping the previous set of {} node(s)",
                    items.len(),
                    self.node_names.len()
                );
            }
            eprintln!(
                "controller: WARNING: accepted Node list of {} item(s) none of which carries \
                 this node's address {local_node_ip}; check --node-ip",
                items.len()
            );
        }
        self.node_ips = fresh.node_ips;
        self.node_names = fresh.node_names;
        self.nodes_listed = true;
        Ok(())
    }

    /// Whether the first successful LIST of Services, EndpointSlices and
    /// Nodes has completed. Until then `desired` withholds every map rewrite
    /// (`fronts_known`/`pod_targets_known`): the pinned maps stay as the
    /// previous process left them, so live fronts keep serving. A LIST that
    /// keeps failing therefore never wedges anything -- existing pins keep
    /// working and `run_list_watch` logs each failure.
    fn fully_listed(&self) -> bool {
        self.nodes_listed && self.services_listed && self.slices_listed
    }

    /// Marks every initial LIST complete, as the three relists do.
    #[cfg(test)]
    pub fn mark_fully_listed(&mut self) {
        self.nodes_listed = true;
        self.services_listed = true;
        self.slices_listed = true;
    }

    /// Resolves a Service port's numeric target port against one
    /// EndpointSlice's `ports[]` by name -- or positionally when both sides
    /// have exactly one, unnamed port, the common single-port-Service case
    /// (naming is only mandatory once a Service exposes more than one port).
    /// Returns `None` when it can't be resolved unambiguously (e.g. no
    /// EndpointSlice observed yet), which drops this front from
    /// `reconcile_service`'s input -- the same "no entries yet" outcome as
    /// a Service with no ready endpoints.
    fn resolve_target_port(port: &RawServicePort, slice_ports: &[RawSlicePort]) -> Option<u16> {
        match &port.name {
            Some(name) => slice_ports
                .iter()
                .find(|sp| sp.name.as_deref() == Some(name.as_str()))
                .map(|sp| sp.port),
            None if slice_ports.len() == 1 => Some(slice_ports[0].port),
            None => None,
        }
    }

    /// Aggregates every known Service's `reconcile_service` output into one
    /// desired map state -- the controller writes all fronts from a single
    /// pass, not one dataplane write per Service.
    pub fn desired(&self, node: &NodeContext) -> DesiredEntries {
        // See `pod_targets_known`'s doc comment: this node's own entry can
        // land at any position in the startup Node LIST independent of
        // every OTHER node's position, so it's tracked separately from
        // `nodes_listed` (the whole-list latch `fronts_known` reuses).
        // Unlike `nodes_listed`, this is recomputed fresh on every call, not
        // latched: if THIS node's own Node object is later deleted mid-run,
        // `self_node_known` flips back to false and the POD_TARGETS
        // full-sync FREEZES (stops updating) rather than wiping -- worse
        // than staying current, but self-healing on relist and strictly
        // better than the pre-fix full-wipe.
        let fully_listed = self.fully_listed();
        let self_node_known = self.own_node_addrs(node.node_ip).is_some();
        let mut aggregate = DesiredEntries {
            fronts_known: fully_listed,
            pod_targets_known: fully_listed && self_node_known,
            ..DesiredEntries::default()
        };
        let mut warnings = std::collections::BTreeSet::new();
        if !fully_listed {
            let missing: Vec<&str> = [
                ("Services", self.services_listed),
                ("EndpointSlices", self.slices_listed),
                ("Nodes", self.nodes_listed),
            ]
            .into_iter()
            .filter(|(_, listed)| !listed)
            .map(|(name, _)| name)
            .collect();
            warnings.insert(format!(
                "controller: INFO initial LIST of {} has not completed; leaving FRONT_META, \
                 FRONT_ENDPOINTS and POD_TARGETS as the previous process left them",
                missing.join(", ")
            ));
        }
        let no_slices = HashMap::new();
        let mut quota_notices = HashMap::new();
        // The front-IP model (ebpf-lb-dataplane.md's "Packet flow" step 1):
        // every node's own address is a valid front for every Service, so
        // FRONT_META/FRONT_ENDPOINTS need one entry per KNOWN node address, not
        // just this controller's own `node.node_ip` -- the backend node's
        // decap (`try_geneve_decap_forward`) looks up FRONT_ENDPOINTS keyed on
        // whichever node the client actually dialed, which is any node in
        // the cluster, not necessarily this one.
        // Startup ordering: `node_ips` is empty until the Node LIST (run
        // concurrently with the Service/EndpointSlice watches in
        // `run_controller_loop`'s `tokio::join!`) delivers its first event.
        // On a FRESH start that's harmless fail-closed self-healing -- there
        // is nothing programmed yet to lose, and the Node LIST's own events
        // each re-trigger a reconcile, so the correct front set lands as
        // soon as it catches up. On a RESTART it is not harmless:
        // FRONT_META/FRONT_ENDPOINTS pins survive the process exit, and
        // the front sync deletes any current entry missing from
        // `desired` -- so reconciling with `node_ips` still empty (or
        // partial) would wipe every already-programmed front. `nodes_listed`
        // gates only the front_ip loop below (FRONT_META/FRONT_ENDPOINTS) on the
        // initial Node LIST having actually completed, and `fronts_known`
        // above carries that gate into `DesiredEntries` so `PinnedMaps::apply`
        // knows to leave FRONT_META/FRONT_ENDPOINTS untouched rather than diff them
        // against an empty desired set while the node set isn't known yet.
        // POD_TARGETS is not gated on the FULL Node LIST: it's
        // EndpointSlice/local-node-derived (`reconcile::pod_targets_for_node`),
        // not front-derived, so it's still computed below even while
        // `nodes_listed` is false. Its destructive full-sync is gated on the
        // narrower `pod_targets_known`/`self_node_known` above, and the
        // conntrack orphan sweep waits for the full listing (`fronts_known`)
        // since a partial one would make every pin look orphaned.
        // `pod_targets_for_node` can only match an endpoint once THIS
        // node's own address has resolved, and `PinnedMaps::apply` skips
        // the destructive POD_TARGETS full-sync until then, or a restart
        // (pins survive process exit) would wipe an already-pinned local
        // backend for as long as this node's own Node LIST/watch entry
        // takes to land -- the same restart bug `fronts_known` exists to
        // prevent, just keyed on this node's own entry instead of the
        // whole list.
        // Every front/underlay address of every known node, not
        // one-per-node: a dual-stack node's v4 AND v6 address must each
        // become a NODE_ALLOW peer (underlay) and a candidate
        // FRONT_META/FRONT_ENDPOINTS front -- narrowing the latter to a
        // specific Service's own `spec.ipFamilies` happens in the
        // per-Service loop below (`RawService::fronts_family`), not here:
        // NODE_ALLOW's peer set must stay every family regardless of which
        // families any one Service opts into. The two sets are separate
        // (`NodeAddrs`): a node with both InternalIP and ExternalIP fronts
        // its ExternalIP but is a tunnel peer on its InternalIP.
        let front_ips: Vec<IpAddr> = self
            .node_ips
            .values()
            .flat_map(|a| a.fronts.iter())
            .copied()
            .collect();
        // NODE_ALLOW's peer set is every node's underlay addresses --
        // host-native, wrapped in `tunnel_remote_v6` to match NODE_ALLOW's
        // `[u8; 16]` key, matching `tkey.remote_ipv4`'s convention
        // (`DesiredEntries::node_allow`'s doc comment). Unlike
        // FRONT_META/FRONT_ENDPOINTS, `PinnedMaps::apply_node_allow` upserts
        // this set every tick regardless of `fronts_known` (set above) --
        // only its delete half is latched on `fronts_known` having been seen
        // true once, the same restart-wipe reason `front_ips` itself is
        // gated for.
        aggregate.node_allow = self
            .node_ips
            .values()
            .flat_map(|a| a.underlay.iter())
            .copied()
            .map(tunnel_remote_v6)
            .collect();
        let local_ips = self.own_node_ips(node.node_ip);
        let owners = self.port_owners();
        let mut tracked_backends: Vec<(IpAddr, Option<String>)> = Vec::new();
        for (key, svc) in &self.services {
            let slices = self.slices.get(key).unwrap_or(&no_slices);

            // Each slice resolves the Service's ports against its own
            // `ports[]`, as kube-proxy does: a named targetPort whose number
            // differs between a rollout's old and new pods lives in separate
            // slices, and each endpoint must be reached on its own slice's
            // number.
            let resolved: HashMap<&String, Vec<ResolvedPort>> = slices
                .iter()
                .map(|(name, slice)| {
                    let resolved = svc
                        .ports
                        .iter()
                        .filter_map(|p| {
                            Self::resolve_target_port(p, &slice.ports)
                                .map(|target| ((p.port, p.protocol), target))
                        })
                        .collect();
                    (name, resolved)
                })
                .collect();

            let ports: Vec<ServicePort> = svc
                .ports
                .iter()
                .filter(|p| {
                    resolved
                        .values()
                        .any(|r| r.iter().any(|(key, _)| *key == (p.port, p.protocol)))
                })
                .map(|p| ServicePort {
                    port: p.port,
                    protocol: p.protocol,
                    target_port: None,
                })
                .collect();

            let endpoint_slices: Vec<EndpointSliceView> = slices
                .iter()
                .map(|(slice_name, slice)| EndpointSliceView {
                    endpoints: slice
                        .endpoints
                        .iter()
                        .filter_map(|e| {
                            // An endpoint whose node hasn't been resolved
                            // yet (Node watch/list lagging EndpointSlice) is
                            // dropped for THIS reconcile pass rather than
                            // guessed at -- the next Node event re-triggers
                            // a reconcile that picks it up correctly.
                            let mut node_addrs = Vec::new();
                            let node_ip = e.node_name.as_deref().and_then(|peer_name| {
                                let peer = self.node_ips.get(peer_name)?;
                                node_addrs = peer
                                    .underlay
                                    .iter()
                                    .chain(peer.fronts.iter())
                                    .copied()
                                    .collect();
                                let pick = pick_underlay_ip(&peer.underlay, node.node_ip)?;
                                if !pick.shared_family && !shares_family(&local_ips, &peer.underlay)
                                {
                                    let peer_family = family_label(pick.ip);
                                    eprintln!(
                                        "controller: WARN peer node {peer_name:?} shares no \
                                         address family with this node's own --node-ip ({}) \
                                         -- peer only has {peer_family}; falling back to its \
                                         {peer_family} address {} as the Geneve tunnel remote, \
                                         which this node may not be able to route",
                                        family_label(node.node_ip),
                                        pick.ip,
                                    );
                                }
                                Some(pick.ip)
                            })?;
                            Some(Endpoint {
                                pod_ip: e.pod_ip,
                                node_ip,
                                node_addrs,
                                ready: e.ready,
                                terminating: e.terminating,
                                serving: e.serving,
                                ports: resolved[slice_name].iter().map(|(_, t)| *t).collect(),
                                target_overrides: resolved[slice_name].clone(),
                                pod_uid: e.pod_uid.clone(),
                            })
                        })
                        .collect(),
                })
                .collect();

            aggregate
                .pod_targets
                .extend(reconcile::pod_targets_for_node(&endpoint_slices, node));
            // Tracked independently of node resolution: an endpoint whose
            // Node is merely unresolved (Node list not complete yet) has not
            // departed, and reading it as departed would sweep a live peer's
            // pins. Only a Node absent from a complete Node set -- deleted --
            // ends its backends.
            let tracked = slices
                .values()
                .flat_map(|slice| slice.endpoints.iter())
                .filter(|e| {
                    e.node_name
                        .as_deref()
                        .is_some_and(|n| !self.nodes_listed || self.node_names.contains(n))
                })
                .map(|e| {
                    // The uid is only believed for an endpoint that would be
                    // admitted as a pod of this cluster.
                    let admitted = e
                        .node_name
                        .as_deref()
                        .and_then(|n| self.node_ips.get(n))
                        .is_some_and(|peer| {
                            let addrs: Vec<IpAddr> = peer
                                .underlay
                                .iter()
                                .chain(peer.fronts.iter())
                                .copied()
                                .collect();
                            reconcile::pod_ip_admitted(e.pod_ip, &addrs, node)
                        });
                    (e.pod_ip, e.pod_uid.clone().filter(|_| admitted))
                });
            tracked_backends.extend(tracked);
            aggregate
                .rejected
                .extend(reconcile::rejected_endpoints_for_node(
                    &endpoint_slices,
                    node,
                ));

            if !fully_listed {
                continue;
            }
            // Scoped to THIS Service's own spec.ipFamilies: a SingleStack
            // [IPv4] Service must not become reachable on a node's v6
            // address just because that node happens to have one.
            // Endpoint selection depends on the family, not the address, so
            // it runs once per family and every front of that family shares it.
            let mut per_family = Vec::new();
            let mut canonical = Vec::new();
            for family in [Family::V4, Family::V6] {
                if !svc.fronts_family(family) {
                    continue;
                }
                let family_fronts: Vec<IpAddr> = front_ips
                    .iter()
                    .copied()
                    .filter(|ip| Family::of(*ip) == family)
                    .collect();
                let Some(first) = family_fronts.first() else {
                    continue;
                };
                let view = ServiceView {
                    front_ip: *first,
                    policy: svc.policy,
                    client_ip_affinity: svc.client_ip_affinity,
                    ports: ports
                        .iter()
                        .filter(|p| owners.get(&(p.port, p.protocol, family)) == Some(key))
                        .copied()
                        .collect(),
                };
                let fronts =
                    reconcile::reconcile_fronts(&view, &family_fronts, &endpoint_slices, node);
                if svc.policy != EndpointPolicy::Uniform {
                    let uniform = ServiceView {
                        policy: EndpointPolicy::Uniform,
                        ..view.clone()
                    };
                    canonical.push(reconcile::reconcile_fronts(
                        &uniform,
                        &family_fronts,
                        &endpoint_slices,
                        node,
                    ));
                }
                for port in reconcile::ports_without_same_family_endpoint(&view, &endpoint_slices) {
                    for front_ip in &family_fronts {
                        warnings.insert(format!(
                            "controller: WARN service {}/{} front {front_ip}:{} has no ready {} \
                             endpoint, only endpoints of the other family; the front silently \
                             drops new connections",
                            key.namespace,
                            key.name,
                            port.port,
                            family_label(*front_ip),
                        ));
                    }
                }
                per_family.push(fronts);
            }
            let served = truncate_families(
                &mut per_family,
                self.front_quota.fronts,
                self.front_quota.rows,
            );
            // The condition is the cluster-wide signal and every node writes
            // it, so it is computed from every ready endpoint regardless of
            // policy and locality: all nodes then agree byte for byte.
            let cut = if svc.policy == EndpointPolicy::Uniform {
                served
            } else {
                truncate_families(
                    &mut canonical,
                    self.front_quota.fronts,
                    self.front_quota.rows,
                )
            };
            for fronts in per_family {
                aggregate.add_source_ranges(&svc.source_ranges, fronts);
            }
            if cut.exceeded() {
                let message = format!(
                    "front quota exceeded: serving {} of {} front(s) and {} of {} endpoint \
                     row(s) (fronts x endpoints, per node address and port); quota is {} and \
                     {}. Each address family gets an even share of the quota, and the endpoints \
                     with the lowest IPs are kept",
                    cut.fronts_kept,
                    cut.fronts_total,
                    cut.rows_kept,
                    cut.rows_total,
                    self.front_quota.fronts,
                    self.front_quota.rows,
                );
                warnings.insert(format!(
                    "controller: WARN service {}/{}: {message}",
                    key.namespace, key.name
                ));
                quota_notices.insert(
                    key.clone(),
                    Notice {
                        type_: crate::status::QUOTA_CONDITION_TYPE,
                        reason: if cut.fronts_kept < cut.fronts_total {
                            "FrontsTruncated"
                        } else {
                            "EndpointsTruncated"
                        },
                        message,
                    },
                );
            }
        }
        let (backends, ambiguous) = reconcile::cluster_backends(tracked_backends);
        aggregate.cluster_backends = backends;
        for ip in ambiguous {
            warnings.insert(format!(
                "controller: WARN pod IP {ip} is reported with different pod uids by different \
                 EndpointSlices; ignoring its uid, so it is never treated as reused"
            ));
        }
        if fully_listed {
            self.record_quota_notices(quota_notices);
        }
        for msg in newly_warned(&mut self.other_family_warned.lock().unwrap(), warnings) {
            eprintln!("{msg}");
        }
        aggregate
    }
}

// ---------------------------------------------------------------------------
// List-then-watch reconnect loop
// ---------------------------------------------------------------------------

const INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Whether a watch failure means its cached `resourceVersion` is no longer
/// valid and a fresh LIST (full relist) is required, rather than a bare
/// reconnect at the same `resourceVersion`. The apiserver reports this as
/// HTTP 410 Gone; `HyperApiClient::watch_stream` surfaces a non-success
/// status as `anyhow::bail!("watch returned HTTP {status}")`, so the code
/// lands in the error's `Display` text -- every other failure (idle
/// timeout, TCP reset, EOF) is a transient connection loss the same
/// `resourceVersion` can resume from without missing anything.
pub fn is_resource_expired(err: &anyhow::Error) -> bool {
    format!("{err:#}").contains("410")
}

/// Whether the apiserver refused the request for lack of RBAC permission.
fn is_forbidden(err: &anyhow::Error) -> bool {
    format!("{err:#}").contains("HTTP 403")
}

fn observe_forbidden(events: &NodeEvents, resource_path: &str, err: &anyhow::Error) {
    if is_forbidden(err) {
        events.observe(
            NodeCondition::WatchForbidden,
            resource_path,
            Some(&format!(
                "the apiserver refused to list or watch {resource_path} (check this controller's ClusterRole): {err:#}"
            )),
        );
    }
}

/// A successful LIST proves the list verb is permitted again. A bare watch
/// success does not clear it: a ClusterRole missing only `watch` would flap.
fn list_succeeded(events: &NodeEvents, resource_path: &str) {
    events.observe(NodeCondition::WatchForbidden, resource_path, None);
}

/// Whether a watch ended only because no frame arrived within the client's
/// idle window -- routine on a quiet cluster, not a fault.
fn is_idle_timeout(err: &anyhow::Error) -> bool {
    format!("{err:#}").contains("watch stream idle timeout")
}

/// The `resourceVersion` a BOOKMARK event carries. A bookmark is a progress
/// marker with no object change, so it must only advance the resume point and
/// never reach the state handlers.
fn bookmark_resource_version(event: &Value) -> Option<&str> {
    if event["type"].as_str()? != "BOOKMARK" {
        return None;
    }
    event["object"]["metadata"]["resourceVersion"].as_str()
}

/// Exponential backoff for the list-watch loop, capped so a persistently
/// unreachable apiserver doesn't get hammered, but this node's dataplane
/// maps also don't go stale forever waiting on a slow backoff. A successful
/// cycle resets to the floor immediately, so one bad connection doesn't
/// leave every later reconnect artificially slow.
pub fn next_backoff(current: Duration, succeeded: bool) -> Duration {
    if succeeded {
        INITIAL_BACKOFF
    } else {
        (current * 2).min(MAX_BACKOFF)
    }
}

/// Extracts `metadata.resourceVersion` from a LIST response body, so a
/// subsequent watch resumes from exactly the point the list snapshot was
/// taken. Starting a watch from an empty/unset `resourceVersion` instead
/// would silently miss any change made between the list and watch calls.
pub fn list_resource_version(list_body: &Value) -> Option<&str> {
    list_body["metadata"]["resourceVersion"].as_str()
}

async fn list(client: &HyperApiClient, path: &str) -> anyhow::Result<(Vec<Value>, String)> {
    let (status, body) = client
        .request(Method::GET, path, None)
        .await
        .with_context(|| format!("list {path}"))?;
    if !status.is_success() {
        anyhow::bail!("list {path} returned HTTP {status}");
    }
    parse_list(&body).with_context(|| format!("list {path}"))
}

/// Parses a LIST body into its items and `resourceVersion`. A non-empty
/// `metadata.continue` means the items are one page, and a page handed to a
/// relist would read as the whole set, so it is an error.
fn parse_list(body: &str) -> anyhow::Result<(Vec<Value>, String)> {
    let parsed: Value = serde_json::from_str(body).context("parse list response")?;
    if parsed["metadata"]["continue"]
        .as_str()
        .is_some_and(|c| !c.is_empty())
    {
        anyhow::bail!("list response is paginated (metadata.continue set); not a complete set");
    }
    let resource_version = list_resource_version(&parsed)
        .context("list response missing metadata.resourceVersion")?
        .to_owned();
    let items = parsed["items"].as_array().cloned().unwrap_or_default();
    Ok((items, resource_version))
}

/// Lists `resource_path` (e.g. `/api/v1/services`, no query string) once,
/// then watches it from the list's `resourceVersion` forever, feeding every
/// watch event to `on_event`. Every successful LIST (the first, and each
/// relist after a 410 Gone) is handed whole to `on_relist`, which must treat
/// it as the complete current set -- objects deleted while the watch was
/// disconnected are only visible as absent from it. A failed LIST delivers
/// nothing, and an `on_relist` error (a list it judged implausible) is
/// treated like a failed LIST: back off and list again.
/// On a watch failure, relists (fresh `resourceVersion`) if the failure was
/// a 410 Gone, otherwise reconnects at the same `resourceVersion`; either
/// way, backs off exponentially between attempts. In practice this never
/// returns (there is no persistent proxy loop to hand control back to --
/// `ebpf-lb-dataplane.md`'s "Userspace control plane" section); the declared
/// `Result` (rather than `!`) is solely so three of these compose cleanly
/// under `tokio::join!`, which mishandles literally-`!`-typed branches.
pub async fn run_list_watch(
    client: &HyperApiClient,
    resource_path: &str,
    mut on_event: impl FnMut(Value),
    mut on_relist: impl FnMut(Vec<Value>) -> anyhow::Result<()>,
    events: &NodeEvents,
) -> anyhow::Result<()> {
    let mut backoff = INITIAL_BACKOFF;
    let mut resource_version: Option<String> = None;
    loop {
        if resource_version.is_none() {
            match list(client, resource_path)
                .await
                .and_then(|(items, rv)| on_relist(items).map(|()| rv))
            {
                Ok(rv) => {
                    list_succeeded(events, resource_path);
                    resource_version = Some(rv);
                    backoff = INITIAL_BACKOFF;
                }
                Err(e) => {
                    eprintln!("controller: list {resource_path} failed: {e:#}");
                    observe_forbidden(events, resource_path, &e);
                    backoff = next_backoff(backoff, false);
                    tokio::time::sleep(backoff).await;
                    continue;
                }
            }
        }

        let rv = resource_version.clone().expect("set above");
        let path =
            format!("{resource_path}?watch=true&allowWatchBookmarks=true&resourceVersion={rv}");
        let mut latest_rv: Option<String> = None;
        let result = client
            .watch_stream(&path, &mut |event: Value| {
                if let Some(bookmark_rv) = bookmark_resource_version(&event) {
                    latest_rv = Some(bookmark_rv.to_owned());
                } else {
                    on_event(event);
                }
            })
            .await;
        // A bookmark proves nothing changed up to its resourceVersion, so the
        // reconnect resumes there rather than at the (possibly compacted) LIST one.
        if let Some(bookmark_rv) = latest_rv {
            resource_version = Some(bookmark_rv);
        }
        match result {
            Ok(()) => {
                events.observe(NodeCondition::WatchForbidden, resource_path, None);
                // Clean EOF (apiserver closed the connection, e.g. its own
                // watch timeout) -- resume at the same resourceVersion, no
                // backoff needed.
                backoff = INITIAL_BACKOFF;
            }
            Err(e) => {
                if is_idle_timeout(&e) {
                    eprintln!("controller: INFO watch {path} idle; reconnecting: {e:#}");
                    events.observe(NodeCondition::WatchForbidden, resource_path, None);
                } else {
                    eprintln!("controller: WARN watch {path} failed: {e:#}");
                    observe_forbidden(events, resource_path, &e);
                }
                if is_resource_expired(&e) {
                    resource_version = None;
                }
                backoff = next_backoff(backoff, false);
                tokio::time::sleep(backoff).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashSet,
        net::{Ipv4Addr, Ipv6Addr},
    };

    #[test]
    fn a_persisting_warning_is_reported_once_and_again_after_it_clears() {
        let set = |m: &[&str]| m.iter().map(|s| s.to_string()).collect();
        let mut warned = Default::default();

        assert_eq!(newly_warned(&mut warned, set(&["a"])), vec!["a"]);
        assert!(
            newly_warned(&mut warned, set(&["a"])).is_empty(),
            "an unchanged condition must not re-log on every reconcile tick"
        );
        assert!(newly_warned(&mut warned, set(&[])).is_empty());
        assert_eq!(
            newly_warned(&mut warned, set(&["a"])),
            vec!["a"],
            "a condition that cleared and came back is new information"
        );
    }

    use beep::wire_ip_v6;
    use beep_common::unmap_ipv4;

    use super::*;

    #[test]
    fn v4_mapped_literals_are_rejected_because_they_collide_with_the_v4_dataplane_key() {
        // `::ffff:10.244.0.5` encodes to the same key as `10.244.0.5`, so
        // accepting it would let one address stand in for another family.
        let slice = parse_endpoint_slice(&serde_json::json!({
            "endpoints": [
                {"addresses": ["::ffff:10.244.0.5"]},
                {"addresses": ["10.244.0.6"]},
            ]
        }));
        assert_eq!(slice.endpoints.len(), 1, "mapped pod must be dropped");
        for mapped in ["::ffff:203.0.113.7", "::ffff:10.0.0.5"] {
            assert!(
                !is_usable_node_addr(mapped.parse().unwrap()),
                "{mapped} must not be a front or peer"
            );
        }
    }

    #[test]
    fn dropped_v4_mapped_endpoint_is_warned_once_naming_service_and_slice() {
        // A silent drop leaves an operator wondering why a listed pod gets no
        // traffic; a warning on every resync would flood the log.
        let owner = ServiceKey {
            namespace: "ns".into(),
            name: "web".into(),
        };
        let slice = parse_endpoint_slice(&serde_json::json!({
            "endpoints": [{"addresses": ["::ffff:10.244.0.5"]}, {"addresses": ["10.244.0.6"]}]
        }));
        let warning = v4_mapped_drop_warning(&owner, "web-abc", None, &slice)
            .expect("first sight of a dropped address must warn");
        for needle in ["ns/web", "web-abc", "::ffff:10.244.0.5"] {
            assert!(warning.contains(needle), "{needle} missing from {warning}");
        }
        assert!(
            v4_mapped_drop_warning(&owner, "web-abc", Some(&slice), &slice).is_none(),
            "an unchanged slice must not repeat the warning"
        );
        let clean = parse_endpoint_slice(&serde_json::json!({
            "endpoints": [{"addresses": ["10.244.0.6"]}]
        }));
        assert!(v4_mapped_drop_warning(&owner, "web-abc", None, &clean).is_none());
    }

    #[test]
    fn endpoint_slice_parse_carries_target_ref_uid_and_tolerates_its_absence() {
        // The pod uid is the only signal that an IP changed owner; an
        // endpoint without a targetRef must still parse (uid unknown).
        let slice = parse_endpoint_slice(&serde_json::json!({
            "endpoints": [
                {"addresses": ["10.244.0.5"], "targetRef": {"kind": "Pod", "uid": "u-1"}},
                {"addresses": ["10.244.0.6"]},
            ]
        }));
        assert_eq!(slice.endpoints[0].pod_uid.as_deref(), Some("u-1"));
        assert_eq!(slice.endpoints[1].pod_uid, None);
    }

    // The apiserver drops `endpoints` from a slice whose last pod is gone.
    // Ignoring that update would leave the departed endpoint, and its pins,
    // in place forever.
    #[test]
    fn slice_modified_to_omit_endpoints_removes_the_departed_pod_and_sweeps_its_pins() {
        let pods: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", pods)]);
        let mut known = known_after(&state);
        let mut emptied = slice_obj("s1", &[]);
        emptied.as_object_mut().unwrap().remove("endpoints");

        state.apply_endpoint_slice_event(
            &serde_json::json!({"type": "MODIFIED", "object": emptied}),
        );

        assert_eq!(swept(&state, &mut known), HashSet::from([pod_wire(9)]));
    }

    fn node(ip: Ipv4Addr) -> NodeContext {
        NodeContext {
            node_ip: IpAddr::V4(ip),
            pod_cidr: reconcile::PodCidrs::new([reconcile::IpCidr::V4(reconcile::Ipv4Cidr::new(
                Ipv4Addr::new(10, 244, 0, 0),
                16,
            ))])
            .unwrap(),
        }
    }

    // A watch that skipped type=LoadBalancer filtering would program
    // FRONT_META for a ClusterIP Service too -- exposing a Service never meant
    // to accept external traffic.
    #[test]
    fn cluster_ip_service_is_not_tracked() {
        let event = serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {"type": "ClusterIP", "ports": [{"port": 80, "protocol": "TCP"}]},
            },
        });
        let mut state = WatchState::default();
        state.apply_service_event(&event);
        assert!(
            state.services.is_empty(),
            "a non-LoadBalancer Service must never reach reconcile_service, or this node would \
             front traffic for a Service that never asked to be externally exposed"
        );
    }

    // A rolling update that flips a Service's type away from LoadBalancer
    // must stop fronting it -- a MODIFIED event, not just DELETED, is the
    // real-world shape that transition takes.
    #[test]
    fn service_modified_to_non_load_balancer_type_is_removed() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        assert_eq!(
            state.services.len(),
            1,
            "setup: the LB Service must be tracked first"
        );

        state.apply_service_event(&serde_json::json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {"type": "ClusterIP", "ports": [{"port": 80, "protocol": "TCP"}]},
            },
        }));
        assert!(
            state.services.is_empty(),
            "a Service edited away from type=LoadBalancer must stop being fronted, or this node \
             keeps routing external traffic at a Service that opted out"
        );
    }

    // Deleting a Service must free its slot, or a later Service reusing the
    // same namespace/name would inherit stale reconcile state instead of
    // starting clean.
    #[test]
    fn deleted_service_is_removed_from_state() {
        let mut state = WatchState::default();
        let add = serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        });
        state.apply_service_event(&add);
        state.apply_service_event(&serde_json::json!({
            "type": "DELETED",
            "object": add["object"],
        }));
        assert!(state.services.is_empty());
    }

    // The caller (`publish_ingress`) uses this return value to scope a
    // status-publish to only the Service that actually changed -- a `None`
    // here for a delete/non-LB transition must not trigger a wasted (or
    // outright failing, for a since-deleted Service) status GET/PATCH.
    #[test]
    fn apply_service_event_returns_key_only_for_a_tracked_upsert() {
        let mut state = WatchState::default();
        let added = state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        assert_eq!(
            added,
            Some(ServiceKey {
                namespace: "default".to_owned(),
                name: "svc-a".to_owned(),
            }),
            "an ADDED LoadBalancer Service must yield its own key, so publish_ingress targets \
             just this Service"
        );

        let deleted = state.apply_service_event(&serde_json::json!({
            "type": "DELETED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        assert_eq!(
            deleted, None,
            "a DELETED event must not yield a key -- publishing status for a Service that no \
             longer exists would just fail the GET"
        );

        let non_lb = state.apply_service_event(&serde_json::json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-b"},
                "spec": {"type": "ClusterIP", "ports": [{"port": 80, "protocol": "TCP"}]},
            },
        }));
        assert_eq!(
            non_lb, None,
            "a Service that isn't type=LoadBalancer must not yield a key -- this dataplane never \
             fronts it, so there is no status to publish"
        );
    }

    // A Service sharded across two EndpointSlices (the real-world shape once
    // a Service exceeds ~100 endpoints) must pool endpoints from BOTH, or
    // the reconcile's deterministic backend pick could silently ignore a
    // lower-IP endpoint that happens to land in the second slice.
    #[test]
    fn endpoints_from_multiple_slices_for_one_service_are_pooled() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.mark_fully_listed();
        for (slice_name, pod_ip) in [
            ("svc-a-abcde", "10.244.0.20"),
            ("svc-a-fghij", "10.244.0.2"),
        ] {
            state.apply_endpoint_slice_event(&serde_json::json!({
                "type": "ADDED",
                "object": {
                    "metadata": {
                        "namespace": "default",
                        "name": slice_name,
                        "labels": {"kubernetes.io/service-name": "svc-a"},
                    },
                    "ports": [{"port": 8080, "protocol": "TCP"}],
                    "endpoints": [{
                        "addresses": [pod_ip],
                        "nodeName": "node-a",
                        "conditions": {"ready": true},
                    }],
                },
            }));
        }

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        let (_, backend) = desired
            .backends()
            .into_iter()
            .next()
            .expect("one front expected");
        assert_eq!(
            unmap_ipv4(&backend.pod_ip).unwrap().to_le_bytes(),
            [10, 244, 0, 2],
            "the lowest-IP endpoint across BOTH EndpointSlices must win -- pooling only the \
             first-seen slice would wrongly pick .20"
        );
    }

    // Removing one of two slices for a Service must drop only that slice's
    // endpoints, not the other's -- otherwise any per-slice update (a
    // routine EndpointSlice controller resync) would transiently blackhole
    // every backend on this node.
    #[test]
    fn removing_one_slice_keeps_the_other_slices_endpoints() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.mark_fully_listed();
        let slice_a = serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        });
        let slice_b = serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-bbbbb",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.40"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        });
        state.apply_endpoint_slice_event(&slice_a);
        state.apply_endpoint_slice_event(&slice_b);

        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "DELETED",
            "object": slice_b["object"],
        }));

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        let (_, backend) = desired
            .backends()
            .into_iter()
            .next()
            .expect("one front expected");
        assert_eq!(
            unmap_ipv4(&backend.pod_ip).unwrap().to_le_bytes(),
            [10, 244, 0, 9],
            "slice_a's endpoint must survive slice_b's deletion -- losing it too would \
             blackhole this front instead of just narrowing its candidate set"
        );
    }

    // Conntrack pins to a backend live on the ingress node, but POD_TARGETS only
    // holds this node's own pods: the departed/reused sweep needs the
    // cluster-wide set, or a remote pod's pins outlive the pod.
    #[test]
    fn desired_tracks_remote_backends_cluster_wide_but_pod_targets_stay_local() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        for (name, ip) in [("node-a", "10.0.0.5"), ("node-b", "10.0.0.6")] {
            state.apply_node_event(&serde_json::json!({
                "type": "ADDED",
                "object": {
                    "metadata": {"name": name},
                    "status": {"addresses": [{"type": "InternalIP", "address": ip}]},
                },
            }));
        }
        state.mark_fully_listed();
        let slice = serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [
                    {"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true},
                     "targetRef": {"kind": "Pod", "uid": "local"}},
                    {"addresses": ["10.244.1.9"], "nodeName": "node-b", "conditions": {"ready": true},
                     "targetRef": {"kind": "Pod", "uid": "remote"}},
                    {"addresses": ["10.244.1.10"], "nodeName": "node-b", "conditions": {"ready": false}},
                ],
            },
        });
        state.apply_endpoint_slice_event(&slice);
        let ingress = node(Ipv4Addr::new(10, 0, 0, 5));
        let wire = |ip: Ipv4Addr| wire_ip_v6(IpAddr::V4(ip));

        let desired = state.desired(&ingress);
        assert_eq!(
            desired.pod_targets,
            [wire(Ipv4Addr::new(10, 244, 0, 9))].into_iter().collect(),
            "decap admission stays this node's own pods only"
        );
        assert_eq!(
            desired.cluster_backends,
            HashMap::from([
                (wire(Ipv4Addr::new(10, 244, 0, 9)), Some("local".to_owned())),
                (
                    wire(Ipv4Addr::new(10, 244, 1, 9)),
                    Some("remote".to_owned())
                ),
                (wire(Ipv4Addr::new(10, 244, 1, 10)), None),
            ]),
            "every backend still in a slice cluster-wide, with its uid, ready or not"
        );

        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "DELETED",
            "object": slice["object"],
        }));
        assert!(
            state.desired(&ingress).cluster_backends.is_empty(),
            "a departed backend must leave the set so the sweep sees it go"
        );
    }

    /// Two nodes (so two fronts per port) and one single-port Service per
    /// entry of `services`: `(name, port, pod IPs)`.
    fn quota_state(quota: FrontQuota, services: &[(&str, u16, Vec<&str>)]) -> WatchState {
        let mut state = WatchState {
            front_quota: quota,
            ..Default::default()
        };
        for (name, port, _) in services {
            state.apply_service_event(&serde_json::json!({
                "type": "ADDED",
                "object": {
                    "metadata": {"namespace": "default", "name": name},
                    "spec": {
                        "type": "LoadBalancer",
                        "ports": [{"port": port, "protocol": "TCP"}],
                        "ipFamilies": ["IPv4"],
                    },
                },
            }));
        }
        for (name, ip) in [("node-a", "10.0.0.5"), ("node-b", "10.0.0.6")] {
            state.apply_node_event(&added(&node_obj(name, ip)));
        }
        state.mark_fully_listed();
        for (svc, port, pods) in services {
            state.apply_endpoint_slice_event(&quota_slice("ADDED", svc, *port, pods));
        }
        state
    }

    fn quota_slice(kind: &str, svc: &str, port: u16, pods: &[&str]) -> Value {
        let endpoints: Vec<Value> = pods
            .iter()
            .map(|ip| {
                serde_json::json!({
                    "addresses": [ip], "nodeName": "node-a", "conditions": {"ready": true},
                })
            })
            .collect();
        serde_json::json!({
            "type": kind,
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": format!("{svc}-aaaaa"),
                    "labels": {"kubernetes.io/service-name": svc},
                },
                "ports": [{"port": port + 8000, "protocol": "TCP"}],
                "endpoints": endpoints,
            },
        })
    }

    /// `(port, pod IPs)` per front of `desired`, ports ascending.
    fn front_rows(desired: &DesiredEntries) -> Vec<(u16, Vec<IpAddr>)> {
        let mut rows: Vec<(u16, Vec<IpAddr>)> = desired
            .fronts
            .iter()
            .map(|(k, f)| {
                let pods = f
                    .endpoints
                    .iter()
                    .map(|e| {
                        IpAddr::V4(
                            unmap_ipv4(&e.backend.pod_ip)
                                .expect("v4 pod")
                                .to_ne_bytes()
                                .into(),
                        )
                    })
                    .collect();
                (u16::from_be(k.front_port), pods)
            })
            .collect();
        rows.sort();
        rows
    }

    fn quota_node() -> NodeContext {
        node(Ipv4Addr::new(10, 0, 0, 5))
    }

    const BIG_PODS: [&str; 5] = [
        "10.244.0.14",
        "10.244.0.10",
        "10.244.0.12",
        "10.244.0.11",
        "10.244.0.13",
    ];

    #[test]
    fn an_over_quota_service_keeps_the_most_endpoints_that_fit_and_others_still_program() {
        // One tenant's Service with a huge endpoint list must not fill the
        // shared front maps (other Services' updates would be refused as
        // "map full" and serve stale backends), yet it must keep serving
        // rather than go dark.
        let state = quota_state(
            FrontQuota { fronts: 4, rows: 6 },
            &[
                ("svc-small", 80, vec!["10.244.0.9"]),
                ("svc-big", 81, BIG_PODS.to_vec()),
            ],
        );
        let rows = front_rows(&state.desired(&quota_node()));
        let big: Vec<&Vec<IpAddr>> = rows.iter().filter(|r| r.0 == 81).map(|r| &r.1).collect();
        assert_eq!(big.len(), 2, "one front per node address must remain");
        assert!(
            big.iter().all(|pods| pods.len() == 3),
            "6 rows over 2 fronts is 3 endpoints each, got {big:?}"
        );
        assert_eq!(
            big[0].iter().map(IpAddr::to_string).collect::<Vec<_>>(),
            ["10.244.0.10", "10.244.0.11", "10.244.0.12"],
            "the lowest IPs are kept, so the set depends on the endpoints alone and not on event order"
        );
        assert!(
            rows.iter().any(|r| r.0 == 80 && r.1.len() == 1),
            "the within-quota Service must program in full; got {rows:?}"
        );
    }

    #[test]
    fn the_truncated_set_does_not_flap_across_reconciles_with_shuffled_input() {
        // A flapping kept set would churn FRONT_ENDPOINTS and re-pin live
        // connections on every reconcile or controller restart.
        let quota = FrontQuota { fronts: 4, rows: 6 };
        let first = quota_state(quota, &[("svc-big", 81, BIG_PODS.to_vec())]);
        let mut shuffled = BIG_PODS.to_vec();
        shuffled.reverse();
        shuffled.swap(1, 3);
        let second = quota_state(quota, &[("svc-big", 81, shuffled)]);
        let node = quota_node();
        assert_eq!(
            front_rows(&first.desired(&node)),
            front_rows(&first.desired(&node)),
            "two reconciles of one state must agree"
        );
        assert_eq!(
            front_rows(&first.desired(&node)),
            front_rows(&second.desired(&node)),
            "a restart that lists the endpoints in another order must keep the same set"
        );
    }

    #[test]
    fn too_many_fronts_are_cut_from_the_highest_port_down() {
        // The fronts share of FRONT_META can be exceeded by ports alone; the
        // cut must be deterministic or the surviving ports flap.
        let mut state = quota_state(
            FrontQuota {
                fronts: 2,
                rows: 100,
            },
            &[("svc-a", 80, vec!["10.244.0.9"])],
        );
        state.apply_service_event(&serde_json::json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [
                        {"name": "b", "port": 90, "protocol": "TCP"},
                        {"name": "a", "port": 80, "protocol": "TCP"},
                    ],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        let slice = serde_json::json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [
                    {"name": "a", "port": 8080, "protocol": "TCP"},
                    {"name": "b", "port": 8090, "protocol": "TCP"},
                ],
                "endpoints": [{
                    "addresses": ["10.244.0.9"], "nodeName": "node-a",
                    "conditions": {"ready": true},
                }],
            },
        });
        state.apply_endpoint_slice_event(&slice);
        let ports: Vec<u16> = front_rows(&state.desired(&quota_node()))
            .iter()
            .map(|r| r.0)
            .collect();
        assert_eq!(
            ports,
            [80, 80],
            "port 90 is cut; both node addresses of port 80 stay"
        );
        let key = ServiceKey {
            namespace: "default".into(),
            name: "svc-a".into(),
        };
        assert_eq!(state.notices(&key)[0].reason, "FrontsTruncated");
    }

    #[test]
    fn the_quota_condition_is_set_when_over_quota_and_cleared_when_back_under() {
        // The tenant must be able to see why endpoints are missing, and a
        // stale condition after scaling back down would mislead.
        let state = quota_state(
            FrontQuota { fronts: 4, rows: 6 },
            &[("svc-big", 81, BIG_PODS.to_vec())],
        );
        let key = ServiceKey {
            namespace: "default".into(),
            name: "svc-big".into(),
        };
        let node = quota_node();
        assert!(state.notices(&key).is_empty(), "nothing computed yet");
        state.desired(&node);
        let notices = state.notices(&key);
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].type_, "beep.litehop.io/FrontQuotaExceeded");
        assert_eq!(notices[0].reason, "EndpointsTruncated");
        assert!(
            notices[0].message.contains("6 of 10 endpoint row(s)"),
            "message carries kept/total: {}",
            notices[0].message
        );
        assert_eq!(state.take_quota_changed(), std::slice::from_ref(&key));
        state.desired(&node);
        assert!(
            state.take_quota_changed().is_empty(),
            "an unchanged condition must not re-publish every reconcile"
        );

        let mut state = state;
        state.apply_endpoint_slice_event(&quota_slice("MODIFIED", "svc-big", 81, &BIG_PODS[..2]));
        state.desired(&node);
        assert!(
            state.notices(&key).is_empty(),
            "the condition must clear once the Service fits"
        );
        assert_eq!(
            state.take_quota_changed(),
            [key],
            "the clearing must be re-published"
        );
    }

    fn dual_stack_node() -> NodeContext {
        NodeContext {
            pod_cidr: reconcile::PodCidrs::new([
                reconcile::IpCidr::V4(reconcile::Ipv4Cidr::new(Ipv4Addr::new(10, 244, 0, 0), 16)),
                reconcile::IpCidr::V6(reconcile::Ipv6Cidr::new("fd00:244::".parse().unwrap(), 64)),
            ])
            .unwrap(),
            ..quota_node()
        }
    }

    #[test]
    fn a_dual_stack_service_keeps_endpoints_of_both_families_when_one_family_fills_the_budget() {
        // Filling the budget v4 first would leave the v6 front with no
        // endpoints and silently drop every v6 client of the Service.
        let mut state = WatchState {
            front_quota: FrontQuota { fronts: 4, rows: 6 },
            ..Default::default()
        };
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-dual"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 81, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4", "IPv6"],
                },
            },
        }));
        for (name, v4, v6) in [
            ("node-a", "10.0.0.5", "fd00::5"),
            ("node-b", "10.0.0.6", "fd00::6"),
        ] {
            state.apply_node_event(&added(&serde_json::json!({
                "metadata": {"name": name},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": v4},
                    {"type": "InternalIP", "address": v6},
                ]},
            })));
        }
        state.mark_fully_listed();
        let mut pods: Vec<&str> = BIG_PODS.to_vec();
        pods.push("fd00:244::1");
        let endpoints: Vec<Value> = pods
            .iter()
            .map(|ip| {
                serde_json::json!({
                    "addresses": [ip], "nodeName": "node-a", "conditions": {"ready": true},
                })
            })
            .collect();
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-dual-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-dual"},
                },
                "ports": [{"port": 8081, "protocol": "TCP"}],
                "endpoints": endpoints,
            },
        }));
        let desired = state.desired(&dual_stack_node());
        let rows_of = |v6: bool| -> Vec<usize> {
            desired
                .fronts
                .iter()
                .filter(|(k, _)| (unmap_ipv4(&k.front_ip).is_none()) == v6)
                .map(|(_, f)| f.endpoints.len())
                .collect()
        };
        let (v4, v6) = (rows_of(false), rows_of(true));
        assert_eq!((v4.len(), v6.len()), (2, 2), "all four fronts must stay");
        assert!(
            v6.iter().all(|&n| n == 1),
            "the v6 family keeps its one endpoint per front, got {v6:?}"
        );
        assert!(
            v4.iter().all(|&n| n == 2),
            "v4 gets what v6 did not use (6 rows - 2), got {v4:?}"
        );
    }

    /// One state per simulated node: the same Local-policy Service whose
    /// endpoints sit on node-a (four) and node-b (one).
    fn local_policy_quota_state() -> WatchState {
        let mut state = quota_state(
            FrontQuota { fronts: 4, rows: 6 },
            &[("svc-big", 81, BIG_PODS.to_vec())],
        );
        state.apply_service_event(&serde_json::json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-big"},
                "spec": {
                    "type": "LoadBalancer",
                    "externalTrafficPolicy": "Local",
                    "ports": [{"port": 81, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        let mut slice = quota_slice("MODIFIED", "svc-big", 81, &BIG_PODS);
        slice["object"]["endpoints"][0]["nodeName"] = "node-b".into();
        state.apply_endpoint_slice_event(&slice);
        state
    }

    #[test]
    fn nodes_with_different_local_endpoints_publish_the_same_quota_condition() {
        // Every node PATCHes the Condition. If its text followed the node's
        // own truncated view, nodes would overwrite each other's message and
        // re-fire the Warning Event on every flip; a node whose local set
        // fits would clear a Condition the others still need.
        let key = ServiceKey {
            namespace: "default".into(),
            name: "svc-big".into(),
        };
        let node_a = quota_node();
        let node_b = node(Ipv4Addr::new(10, 0, 0, 6));
        let (state_a, state_b) = (local_policy_quota_state(), local_policy_quota_state());
        let (rows_a, rows_b) = (
            front_rows(&state_a.desired(&node_a)),
            front_rows(&state_b.desired(&node_b)),
        );
        assert_ne!(
            rows_a, rows_b,
            "premise: the two nodes serve different local views"
        );
        assert!(
            rows_b.iter().map(|r| r.1.len()).sum::<usize>() < 6,
            "premise: node-b is under the quota on its own, got {rows_b:?}"
        );
        let (notices_a, notices_b) = (state_a.notices(&key), state_b.notices(&key));
        assert_eq!(notices_a.len(), 1, "the Condition is set cluster-wide");
        assert_eq!(
            notices_a, notices_b,
            "every node must write a byte-identical Condition"
        );
    }

    // End to end from raw API objects: nodeName must survive parsing to
    // decide locality, and `conditions.terminating` must exclude a pod whose
    // `ready` has not flipped yet.
    #[test]
    fn raw_slices_become_a_local_first_slot_list_without_terminating_pods() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "trafficDistribution": "PreferSameNode",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        for (name, ip) in [("node-a", "10.0.0.5"), ("node-b", "10.0.0.6")] {
            state.apply_node_event(&serde_json::json!({
                "type": "ADDED",
                "object": {
                    "metadata": {"name": name},
                    "status": {"addresses": [{"type": "InternalIP", "address": ip}]},
                },
            }));
        }
        state.mark_fully_listed();
        let ep = |ip: &str, node: &str, terminating: bool| {
            serde_json::json!({
                "addresses": [ip], "nodeName": node,
                "conditions": {"ready": true, "terminating": terminating},
            })
        };
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "s1",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [
                    ep("10.244.0.1", "node-b", false),
                    ep("10.244.1.30", "node-a", false),
                    ep("10.244.0.2", "node-b", true),
                    ep("10.244.1.20", "node-a", false),
                ],
            },
        }));

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));

        let front = desired.fronts.values().next().expect("one front");
        let wire =
            |third: u8, last: u8| wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, third, last)));
        let slots: Vec<_> = front.endpoints.iter().map(|e| e.backend.pod_ip).collect();
        assert_eq!(
            slots,
            vec![wire(1, 20), wire(1, 30), wire(0, 1)],
            "local pods first, then remote, with the terminating pod dropped"
        );
        assert_eq!(front.local_count(), 2);
    }

    // A terminating pod (ready=false, serving=true) and a pod flapping its
    // readiness probe keep their pinned flows until the endpoint leaves the
    // slice: the sweep keys on presence, so these must not look departed --
    // neither in the cluster-wide set nor in this node's POD_TARGETS (which
    // gates decap and return admission of the draining flows) -- while a
    // slice update that drops the endpoint, or an ADDED relist replay that
    // lists only some slices, must behave correctly too.
    #[test]
    fn draining_and_flapping_endpoints_stay_tracked_until_removed_from_the_slice() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        for (name, ip) in [("node-a", "10.0.0.5"), ("node-b", "10.0.0.6")] {
            state.apply_node_event(&serde_json::json!({
                "type": "ADDED",
                "object": {
                    "metadata": {"name": name},
                    "status": {"addresses": [{"type": "InternalIP", "address": ip}]},
                },
            }));
        }
        state.mark_fully_listed();
        let slice = |name: &str, endpoints: serde_json::Value| {
            serde_json::json!({
                "type": "MODIFIED",
                "object": {
                    "metadata": {
                        "namespace": "default",
                        "name": name,
                        "labels": {"kubernetes.io/service-name": "svc-a"},
                    },
                    "ports": [{"port": 8080, "protocol": "TCP"}],
                    "endpoints": endpoints,
                },
            })
        };
        let local = serde_json::json!({
            "addresses": ["10.244.0.9"], "nodeName": "node-a",
            "conditions": {"ready": false, "serving": true, "terminating": true},
        });
        let remote = serde_json::json!({
            "addresses": ["10.244.1.9"], "nodeName": "node-b",
            "conditions": {"ready": false, "serving": false, "terminating": false},
        });
        state.apply_endpoint_slice_event(&slice("s1", serde_json::json!([local, remote])));
        let other = serde_json::json!({
            "addresses": ["10.244.1.20"], "nodeName": "node-b", "conditions": {"ready": true},
        });
        state.apply_endpoint_slice_event(&slice("s2", serde_json::json!([other])));
        let ingress = node(Ipv4Addr::new(10, 0, 0, 5));
        let wire =
            |third: u8, last: u8| wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, third, last)));

        let desired = state.desired(&ingress);
        for pod in [wire(0, 9), wire(1, 9), wire(1, 20)] {
            assert!(
                desired.cluster_backends.contains_key(&pod),
                "a draining or flapping pod must not look departed or its pinned flows are cut"
            );
        }
        assert!(
            desired.pod_targets.contains(&wire(0, 9)),
            "the draining local pod keeps decap/return admission for its pinned flows"
        );
        assert!(
            desired.backends().values().all(|b| b.pod_ip == wire(1, 20)),
            "only the ready endpoint is selectable for new flows"
        );

        state.apply_endpoint_slice_event(&slice("s1", serde_json::json!([remote])));
        let desired = state.desired(&ingress);
        assert!(
            !desired.cluster_backends.contains_key(&wire(0, 9))
                && !desired.pod_targets.contains(&wire(0, 9)),
            "an endpoint removed from its slice has departed"
        );

        state
            .replace_endpoint_slices(&[
                slice("s1", serde_json::json!([remote]))["object"].clone(),
                slice("s2", serde_json::json!([other]))["object"].clone(),
            ])
            .unwrap();
        assert!(
            state
                .desired(&ingress)
                .cluster_backends
                .contains_key(&wire(1, 20)),
            "a relist that still contains a slice must keep its backends, or every relist \
             would sweep live flows"
        );
    }

    // A single-port Service and its EndpointSlice both omit the port name
    // (legal when there is exactly one port) -- target-port resolution must
    // still succeed positionally, or every unnamed single-port Service
    // (the common case) would silently get zero FRONT_META entries.
    #[test]
    fn unnamed_single_port_resolves_positionally() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(
            desired.fronts.len(),
            1,
            "an unnamed single Service port must still resolve against the sole unnamed \
             EndpointSlice port, not get silently dropped for lack of a name to match"
        );
        let target_port = desired.target_ports().into_values().next().unwrap();
        assert_eq!(
            target_port.to_le_bytes(),
            [0x1F, 0x90],
            "the resolved target port must be the EndpointSlice's 8080, not left unresolved"
        );
    }

    // Two named Service ports (HTTP + metrics) must each resolve against
    // their OWN matching EndpointSlice port by name -- resolving
    // positionally here (as the single-port case does) could silently
    // cross-wire the two ports' target ports.
    #[test]
    fn named_multi_port_service_resolves_each_port_by_name() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [
                        {"name": "http", "port": 80, "protocol": "TCP"},
                        {"name": "metrics", "port": 9000, "protocol": "TCP"},
                    ],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [
                    {"name": "http", "port": 8080, "protocol": "TCP"},
                    {"name": "metrics", "port": 9100, "protocol": "TCP"},
                ],
                "endpoints": [{
                    "addresses": ["10.244.0.9"],
                    "nodeName": "node-a",
                    "conditions": {"ready": true},
                }],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(desired.fronts.len(), 2);
        let ports: HashSet<u16> = desired
            .target_ports()
            .into_values()
            .map(|p| p.to_be())
            .collect();
        assert_eq!(
            ports,
            HashSet::from([9100, 8080]),
            "each named Service port must resolve its OWN EndpointSlice port by name -- \
             cross-wiring http<->metrics would route health checks at the wrong container port"
        );
    }

    // A rollout that renumbers a named targetPort leaves old and new pods in
    // different slices; resolving the name once per Service picks one number
    // arbitrarily and black-holes the other version's pods.
    #[test]
    fn named_target_port_resolves_per_slice_so_a_rollout_keeps_both_pod_versions() {
        let named_slice = |name: &str, port: u16, pod: &str| {
            let mut slice = slice_obj(name, &[(pod, "node-a")]);
            slice["ports"] = serde_json::json!([{"name": "http", "port": port, "protocol": "TCP"}]);
            slice
        };
        let old = named_slice("old", 8080, "10.244.1.1");
        let new = named_slice("new", 9090, "10.244.1.2");
        let mut results = Vec::new();
        for order in [[&old, &new], [&new, &old]] {
            let mut state = WatchState::default();
            let mut svc = svc_obj("svc-a");
            svc["spec"]["ports"] =
                serde_json::json!([{"name": "http", "port": 80, "protocol": "TCP"}]);
            state.replace_services(&[svc]).unwrap();
            state
                .replace_nodes(&[node_obj("node-a", "10.0.0.5")], IpAddr::V4(SELF_IP))
                .unwrap();
            for slice in order {
                state.apply_endpoint_slice_event(&added(slice));
            }
            state.mark_fully_listed();
            let desired = state.desired(&node(SELF_IP));
            let mut pairs: Vec<([u8; 16], u16)> = desired
                .fronts
                .values()
                .flat_map(|f| f.endpoints.iter())
                .map(|e| (e.backend.pod_ip, e.target_port.to_be()))
                .collect();
            pairs.sort();
            results.push(pairs);
        }
        let mut expected = vec![(pod_wire(1), 8080), (pod_wire(2), 9090)];
        expected.sort();
        assert_eq!(results[0], expected, "each pod keeps its own slice's port");
        assert_eq!(
            results[0], results[1],
            "slice order must not change the result"
        );
    }

    // An endpoint on a node this controller hasn't resolved an IP for yet
    // (Node watch/list still catching up) must not be admitted with a
    // wrong/zero node_ip -- dropping it for this pass is safer than
    // fabricating a Geneve tunnel remote.
    #[test]
    fn endpoint_on_unresolved_node_is_dropped_for_this_reconcile() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        // Deliberately no `apply_node_event` for "node-a".
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(
            desired.fronts.is_empty(),
            "an endpoint on an unresolved node must not produce a FRONT_META entry -- fabricating \
             a node_ip (e.g. 0.0.0.0) would misdirect the Geneve tunnel"
        );
    }

    // The front-IP model means EVERY node's own address is a valid ingress
    // for a Service (ebpf-lb-dataplane.md's "Packet flow" step 1) -- a
    // client dialing the OTHER node's address must still resolve on the
    // backend node's own FRONT_ENDPOINTS, or `try_geneve_decap_forward`'s
    // lookup misses and silently drops every forwarded packet before a
    // FLOW_TABLE entry is ever written -- this exact miss produced no
    // SYN-ACK and no FLOW_TABLE entry despite a working Geneve decap.
    #[test]
    fn desired_covers_every_known_node_as_a_front_not_just_the_local_one() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-b"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.6"}]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-b", "conditions": {"ready": true}}],
            },
        }));
        state.mark_fully_listed();

        // Reconciling from node-b's own perspective (the backend node) --
        // the ingress node in this flow is node-a, a DIFFERENT node.
        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 6)));
        let fronts: HashSet<[u8; 4]> = desired
            .fronts
            .keys()
            .map(|k| unmap_ipv4(&k.front_ip).unwrap().to_le_bytes())
            .collect();
        assert_eq!(
            fronts,
            HashSet::from([[10, 0, 0, 5], [10, 0, 0, 6]]),
            "FRONT_META/FRONT_ENDPOINTS must cover every known node's address as a front, not just \
             this node's own -- otherwise the backend node can never decap a forward packet \
             whose client dialed a DIFFERENT node's front IP"
        );
    }

    // The prune loop decides which Services to GET from the ingress addresses
    // the watch last delivered. If the cache never followed later events, a
    // dead node's address published after the first event would never be pruned.
    #[test]
    fn published_ingress_ips_follow_each_service_event() {
        let mut state = WatchState::default();
        let event = |ingress: &[&str]| {
            serde_json::json!({
                "type": "MODIFIED",
                "object": {
                    "metadata": {"namespace": "default", "name": "svc-a"},
                    "spec": {
                        "type": "LoadBalancer",
                        "ports": [{"port": 80, "protocol": "TCP"}],
                        "ipFamilies": ["IPv4"],
                    },
                    "status": {"loadBalancer": {"ingress": ingress
                        .iter()
                        .map(|ip| serde_json::json!({"ip": ip}))
                        .collect::<Vec<_>>()}},
                },
            })
        };
        let ips = |state: &WatchState| {
            state
                .published_ingress_ips()
                .into_iter()
                .map(|(_, ips)| ips)
                .collect::<Vec<_>>()
        };
        state.apply_service_event(&event(&["10.0.0.1"]));
        assert_eq!(ips(&state), vec![vec!["10.0.0.1".to_owned()]]);
        state.apply_service_event(&event(&["10.0.0.1", "10.0.0.9"]));
        assert_eq!(
            ips(&state),
            vec![vec!["10.0.0.1".to_owned(), "10.0.0.9".to_owned()]]
        );
    }

    // Endpoint selection is computed once per Service and family and shared
    // by every node address of that family. If sharing leaked across families
    // a v6 front would be handed a v4 pod (or the reverse) and silently drop
    // every connection; if it were skipped for some addresses a node would
    // serve a different backend set than its peers.
    #[test]
    fn every_front_address_of_a_family_gets_that_familys_endpoints() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4", "IPv6"],
                },
            },
        }));
        for (name, v4, v6) in [
            ("node-a", "10.0.0.5", "fd00::5"),
            ("node-b", "10.0.0.6", "fd00::6"),
        ] {
            state.apply_node_event(&serde_json::json!({
                "type": "ADDED",
                "object": {
                    "metadata": {"name": name},
                    "status": {"addresses": [
                        {"type": "InternalIP", "address": v4},
                        {"type": "InternalIP", "address": v6},
                    ]},
                },
            }));
        }
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [
                    {"addresses": ["10.244.0.9"], "nodeName": "node-b", "conditions": {"ready": true}},
                    {"addresses": ["fd00:244::9"], "nodeName": "node-b", "conditions": {"ready": true}},
                ],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 6)));
        let (v4, v6): (Vec<_>, Vec<_>) = desired
            .fronts
            .iter()
            .partition(|(k, _)| unmap_ipv4(&k.front_ip).is_some());
        assert_eq!((v4.len(), v6.len()), (2, 2), "one front per node address");
        for family in [&v4, &v6] {
            assert_eq!(family[0].1.endpoints.len(), 1);
            assert!(
                family.iter().all(|(_, f)| *f == family[0].1),
                "every front address of a family must carry the same endpoint set"
            );
        }
        assert_ne!(
            v4[0].1.endpoints, v6[0].1.endpoints,
            "a v6 front must not be handed the v4 pod"
        );
    }

    // Regression for the restart race: FRONT_META/FRONT_ENDPOINTS pins
    // survive a controller restart, and the front sync deletes any
    // current entry missing from `desired`. If a reconcile fires before the
    // initial Node LIST has ever completed (racing the Service watch in
    // `run_controller_loop`'s `tokio::join!`), `desired` must NOT report an
    // empty fronts as if there are truly no fronts -- doing so
    // would make `PinnedMaps::apply` delete every already-programmed front
    // and blackhole every Service on this node until the Node LIST catches
    // up. `fronts_known` is how `desired` tells "not known yet" apart from
    // "genuinely empty" (the next two tests cover that other side).
    #[test]
    fn desired_before_node_list_completes_reports_fronts_unknown_not_empty() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        // A Node event has already landed (the Node watch's own list races
        // the Service watch), but the initial Node LIST as a whole has not
        // completed -- mark_fully_listed() deliberately not called. svc-a
        // already has a ready backend, so this WOULD produce a front if
        // programmed.
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(
            !desired.fronts_known,
            "fronts_known must be false before the Node LIST has ever completed, or \
             PinnedMaps::apply would diff this pass's fronts against whatever \
             fronts a previous controller run already pinned (bpffs pins survive a restart) \
             and delete every one this pass doesn't also produce -- exactly the restart \
             blackhole this bug reported"
        );
        assert!(
            desired.fronts.is_empty(),
            "a pre-LIST reconcile must not program ANY front, even one whose backend is \
             already fully known -- reverting the gate that skips this loop would leak this \
             entry back into an aggregate the caller still can't safely diff against"
        );
    }

    // POD_TARGETS is slice-derived, so a rewrite from a partial view (slices
    // or Services still being listed) would delete the pinned rows of
    // backends the view has not caught up on. THIS node's own entry has
    // landed here, yet the initial LIST has not completed, so it must wait.
    // The companion case -- the full list done but THIS node's own entry
    // missing -- is covered by
    // `desired_with_a_not_yet_resolved_local_node_reports_pod_targets_unknown_not_empty`
    // below.
    #[test]
    fn desired_before_every_list_completes_withholds_pod_targets() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        // mark_fully_listed() deliberately not called -- this is the
        // pre-LIST restart window.
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(
            !desired.fronts_known,
            "fronts_known must still be false pre-LIST -- this test only guards pod_targets, \
             it must not weaken the fronts_known gate that keeps FRONT_META/FRONT_ENDPOINTS \
             untouched until the Node LIST completes"
        );
        assert!(
            !desired.pod_targets_known,
            "POD_TARGETS must not be rewritten before every initial LIST has completed, even \
             with this node's own entry resolved: a partial view would delete the pinned rows \
             of backends whose slices have not arrived and blackhole their decap"
        );
    }

    // `desired`'s `.rejected.extend(reconcile::rejected_endpoints_for_node(...))`
    // line is the production wiring that makes the pod-CIDR WARN in
    // `apply_reconcile` fire at all -- `rejected_endpoints_for_node` itself is
    // unit-tested in reconcile.rs, but nothing here exercised the aggregation
    // through `WatchState`. Reverting just that `.extend` line would pass
    // every other test in this file while silently re-breaking the WARN a
    // misconfigured `--pod-cidr` depends on to be diagnosable at all, instead
    // of surfacing as no traffic delivered and nothing in any log naming why.
    #[test]
    fn desired_surfaces_a_rejected_out_of_cidr_endpoint_from_watch_state() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        // 192.168.1.9 is outside the 10.244.0.0/16 pod_cidr `node()` sets up
        // below, and not equal to the node_ip, so it's neither cidr-admitted
        // nor the hostNetwork signature.
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["192.168.1.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));

        assert_eq!(
            desired.rejected,
            vec![reconcile::RejectedEndpoint {
                pod_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9)),
                reason: "pod_ip is outside the configured --pod-cidr and is not this node's \
                         own address (hostNetwork)",
            }],
            "WatchState::desired must surface a pod-CIDR-rejected endpoint through its own \
             `.rejected.extend(...)` wiring, not just through the pure rejected_endpoints_for_node \
             fn it calls -- a revert of that one aggregation line would leave every other test \
             green while silently re-breaking the WARN a misconfigured --pod-cidr needs to be \
             diagnosable at all"
        );
    }

    // Regression: in a multi-node cluster, THIS node's own Node LIST/watch
    // entry can land AFTER some OTHER node's, independent of whether the
    // list as a whole has completed. `pod_targets_for_node` only admits an
    // endpoint whose resolved node_ip equals THIS node's own, so while that
    // one specific resolution is missing, a pod that genuinely IS hosted
    // here computes an empty pod_targets -- gating the destructive
    // POD_TARGETS full-sync on `fronts_known`/`nodes_listed` (the whole-list
    // latch) would NOT catch this, since a remote node landing late never
    // flips those. Without `pod_targets_known` this backend's decap
    // blackholes for as long as ITS OWN node happens to sort after another
    // node in the LIST response -- self-healing once that event lands, but
    // a real transient outage until then.
    #[test]
    fn desired_with_a_not_yet_resolved_local_node_reports_pod_targets_unknown_not_empty() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        // node-b (a DIFFERENT, remote node) has already landed in the
        // startup Node LIST; THIS node ("node-a", 10.0.0.5 below) has not
        // -- its own entry is ordered later in the same LIST response.
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-b"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.6"}]},
            },
        }));
        // The backend pod is hosted on THIS node (node-a), not node-b.
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));

        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(
            !desired.pod_targets_known,
            "node-a's own Node LIST/watch entry hasn't landed yet (only node-b's has) -- \
             pod_targets_known must be false so PinnedMaps::apply skips the destructive \
             POD_TARGETS full-sync, or a controller restart would blackhole this backend \
             pod's decap for as long as node-a's own entry sorts after other nodes' in the \
             startup LIST"
        );
        assert!(
            desired.pod_targets.is_empty(),
            "the endpoint's node_ip can't resolve to node-a yet, so pod_targets_for_node \
             correctly can't include it either -- pod_targets_known (not pod_targets) is what \
             must carry the 'not known yet' distinction through to PinnedMaps::apply"
        );
    }

    // The flip side of the previous test: once the Node LIST has genuinely
    // completed and found zero nodes, `desired` must go back to reporting
    // the correct (destructive) result -- proving the fix gates on the
    // race window, not on emptiness itself. Disabling deletes outright
    // instead of gating on `nodes_listed` would fail this.
    #[test]
    fn desired_after_node_list_completes_with_zero_nodes_still_reports_fronts_known() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        // The Node LIST completed and genuinely found zero Node objects.
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(
            desired.fronts_known,
            "fronts_known must be true once the Node LIST has actually completed, even with \
             zero nodes -- otherwise a real no-node cluster could never prune a stale front, \
             and this fix would have just disabled deletes outright instead of gating on the \
             startup race"
        );
        assert!(
            desired.fronts.is_empty(),
            "with genuinely zero known nodes there is no valid front, so fronts must still \
             be empty here"
        );
    }

    // A normal, fully-caught-up reconcile (the common case, and every other
    // test in this file) must be unaffected by the new gate -- it must not
    // have narrowed to only cover the race window's opposite case.
    #[test]
    fn desired_with_a_known_node_set_reports_fronts_known_and_programs_them() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.mark_fully_listed();
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(
            desired.fronts_known,
            "a normal, fully-caught-up reconcile must report fronts_known -- the gate must \
             only suppress the pre-LIST race window, not every reconcile"
        );
        assert_eq!(
            desired.fronts.len(),
            1,
            "a normal populated reconcile must still program its front -- the fix must not \
             have accidentally suppressed the common case along with the race window"
        );
    }

    // is_resource_expired must key off the HTTP 410 status watch_stream
    // embeds in its error text -- any other failure (idle timeout, reset)
    // must NOT trigger a full relist, or a merely-flaky connection would pay
    // a LIST round trip on every reconnect for no reason.
    #[test]
    fn only_410_gone_is_treated_as_resource_expired() {
        let gone = anyhow::anyhow!("watch returned HTTP 410 Gone");
        let reset = anyhow::anyhow!("watch stream idle timeout after 300s");
        assert!(is_resource_expired(&gone), "410 Gone must trigger a relist");
        assert!(
            !is_resource_expired(&reset),
            "a transient idle-timeout disconnect must resume at the same resourceVersion, not \
             pay for a full relist"
        );
    }

    // WatchForbidden is for an RBAC gap the operator must fix; a 500 or a
    // reset heals itself, and an Event for it would be noise.
    #[test]
    fn only_http_403_is_reported_as_forbidden() {
        assert!(is_forbidden(&anyhow::anyhow!(
            "list /api/v1/nodes returned HTTP 403 Forbidden"
        )));
        assert!(!is_forbidden(&anyhow::anyhow!("watch returned HTTP 500")));
        assert!(!is_forbidden(&anyhow::anyhow!(
            "watch stream idle timeout after 300s"
        )));
    }

    // After RBAC is fixed the relist succeeds before any watch EOF; without
    // clearing there the Warning stays unresolved on the Node.
    #[tokio::test]
    async fn a_successful_list_resolves_a_watch_forbidden_warning() {
        let (events, mut rx) = NodeEvents::new("n1");
        let err = anyhow::anyhow!("list /api/v1/services returned HTTP 403 Forbidden");
        observe_forbidden(&events, "/api/v1/services", &err);
        list_succeeded(&events, "/api/v1/services");
        let (_, warn) = rx.try_recv().expect("the Warning is posted");
        assert_eq!(warn["type"], "Warning");
        let (_, ok) = rx
            .try_recv()
            .expect("the list success must post the recovery");
        assert_eq!(ok["type"], "Normal");
    }

    // A BOOKMARK must advance the resume point and never be handed to the
    // state handlers; if a real change were mistaken for one, that change would be
    // swallowed and the dataplane would miss an update.
    #[test]
    fn bookmark_advances_resume_point_and_real_events_do_not() {
        let bookmark = serde_json::json!({
            "type": "BOOKMARK",
            "object": {"metadata": {"resourceVersion": "42"}}
        });
        assert_eq!(bookmark_resource_version(&bookmark), Some("42"));
        let modified = serde_json::json!({
            "type": "MODIFIED",
            "object": {"metadata": {"resourceVersion": "43"}}
        });
        assert_eq!(
            bookmark_resource_version(&modified),
            None,
            "a real change must flow to the handlers, not be consumed as a bookmark"
        );
    }

    // An idle-timeout reconnect is routine; reporting it as a failure makes
    // operators ignore the WARNs that matter.
    #[test]
    fn idle_timeout_is_benign_but_other_watch_errors_are_not() {
        assert!(is_idle_timeout(&anyhow::anyhow!(
            "watch stream idle timeout after 300s"
        )));
        assert!(!is_idle_timeout(&anyhow::anyhow!(
            "watch returned HTTP 500"
        )));
    }

    // The backoff must grow on repeated failure (so a down apiserver isn't
    // hammered) but reset immediately on success (so one bad connection
    // doesn't leave every later reconnect artificially slow).
    #[test]
    fn backoff_grows_on_failure_and_resets_on_success() {
        let mut backoff = INITIAL_BACKOFF;
        backoff = next_backoff(backoff, false);
        assert_eq!(backoff, INITIAL_BACKOFF * 2);
        backoff = next_backoff(backoff, false);
        assert_eq!(backoff, INITIAL_BACKOFF * 4);
        backoff = next_backoff(backoff, true);
        assert_eq!(
            backoff, INITIAL_BACKOFF,
            "a successful reconnect must reset backoff to the floor immediately"
        );
    }

    #[test]
    fn backoff_is_capped_and_does_not_grow_unbounded() {
        let mut backoff = INITIAL_BACKOFF;
        for _ in 0..20 {
            backoff = next_backoff(backoff, false);
        }
        assert_eq!(
            backoff, MAX_BACKOFF,
            "repeated failures must not grow backoff past the cap -- an uncapped exponential \
             backoff would eventually wait hours between reconnect attempts"
        );
    }

    // list_resource_version is the one thing standing between "watch from
    // exactly where the list snapshot ended" and "watch from nothing,
    // silently missing every change made during the list call".
    #[test]
    fn list_resource_version_reads_metadata_field() {
        let body = serde_json::json!({"metadata": {"resourceVersion": "12345"}, "items": []});
        assert_eq!(list_resource_version(&body), Some("12345"));
    }

    #[test]
    fn list_resource_version_is_none_when_missing() {
        let body = serde_json::json!({"items": []});
        assert_eq!(list_resource_version(&body), None);
    }

    // Regression for the v6-only-node gap: `parse_node_internal_ip` used to
    // return `Option<Ipv4Addr>`, so a v6-only node's InternalIP failed
    // `.parse::<Ipv4Addr>()` and returned `None` with no log -- that node
    // never entered front_ips/NODE_ALLOW and was invisible to the whole
    // reconcile loop, even though it genuinely serves this Service.
    #[test]
    fn v6_only_node_is_not_invisible_to_the_reconcile_loop() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4", "IPv6"],
                },
            },
        }));
        let v6_node_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": v6_node_ip.to_string()},
                ]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["2001:db8::9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 9)));

        assert!(
            desired
                .node_allow
                .contains(&tunnel_remote_v6(IpAddr::V6(v6_node_ip))),
            "a v6-only node's InternalIP must be admitted into NODE_ALLOW, or a mixed fleet \
             can never attest that peer's Geneve tunnel"
        );
        assert_eq!(
            desired.fronts.len(),
            1,
            "a v6-only node's own address must still become a FRONT_META front -- \
             silently dropping an unparseable-as-v4 InternalIP would make that node invisible \
             as an ingress, even though it genuinely serves this Service"
        );
        let front_key = desired.fronts.keys().next().unwrap();
        assert_eq!(
            front_key.front_ip,
            wire_ip_v6(IpAddr::V6(v6_node_ip)),
            "the front's front_ip must be the v6-only node's own address, not silently dropped \
             or truncated"
        );
    }

    // A dual-stack node reports one InternalIP per family in the SAME
    // `status.addresses` list; collecting only the first entry (the
    // pre-fix behavior) would silently drop whichever family sorts second,
    // splitting a mixed v4/v6 fleet's front set in half.
    #[test]
    fn dual_stack_node_with_two_internal_ip_entries_fronts_both_families() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": "10.0.0.5"},
                    {"type": "InternalIP", "address": "2001:db8::5"},
                ]},
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));

        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5));
        assert!(
            desired.node_allow.contains(&tunnel_remote_v6(v4)),
            "the dual-stack node's v4 InternalIP must still reach NODE_ALLOW"
        );
        assert!(
            desired.node_allow.contains(&tunnel_remote_v6(v6)),
            "the dual-stack node's v6 InternalIP must ALSO reach NODE_ALLOW -- picking only \
             the first-seen family would leave v6 peers unattested on a mixed fleet"
        );
    }

    fn node_with(addrs: &[(&str, &str)]) -> Value {
        let list: Vec<Value> = addrs
            .iter()
            .map(|(ty, a)| serde_json::json!({"type": ty, "address": a}))
            .collect();
        serde_json::json!({"metadata": {"name": "n"}, "status": {"addresses": list}})
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn non_unicast_node_addresses_are_never_peers_or_fronts() {
        // A Node status writer could otherwise make loopback, wildcard,
        // multicast or link-local addresses accepted Geneve peers and fronts
        // on every node.
        for bad in [
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "169.254.1.1",
            "255.255.255.255",
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ] {
            let got = parse_node_addrs(&node_with(&[("ExternalIP", bad)]));
            assert_eq!(got, NodeAddrs::default(), "{bad} must be rejected");
        }
        let got = parse_node_addrs(&node_with(&[
            ("ExternalIP", "127.0.0.1"),
            ("InternalIP", "10.0.0.5"),
        ]));
        assert_eq!(got.underlay, vec![ip("10.0.0.5")]);
        assert_eq!(got.fronts, vec![ip("10.0.0.5")]);
    }

    #[test]
    fn addresses_per_node_are_capped_so_one_node_cannot_flood_node_allow() {
        // NODE_ALLOW holds 32 entries by default; an unbounded list from one
        // Node pushes real peers out.
        let many: Vec<(&str, String)> = (1..=40)
            .map(|i| ("ExternalIP", format!("203.0.113.{i}")))
            .collect();
        let refs: Vec<(&str, &str)> = many.iter().map(|(t, a)| (*t, a.as_str())).collect();
        let got = parse_node_addrs(&node_with(&refs));
        assert_eq!(got.underlay.len(), MAX_ADDRS_PER_TYPE);
        assert_eq!(got.fronts.len(), MAX_ADDRS_PER_TYPE);
    }

    #[test]
    fn an_address_claimed_by_another_node_is_not_reassigned() {
        // Two Nodes sharing an address make own-node identity and the peer
        // set depend on event order.
        let mut state = WatchState::default();
        state.apply_node_event(&added(&node_obj("honest", "10.0.0.5")));
        state.apply_node_event(&added(&node_obj("liar", "10.0.0.5")));
        assert_eq!(state.node_ips["honest"].underlay, vec![ip("10.0.0.5")]);
        assert!(
            !state.node_ips.contains_key("liar"),
            "a Node whose only address is claimed elsewhere must not become a peer"
        );

        let dual = serde_json::json!({
            "metadata": {"name": "dual"},
            "status": {"addresses": [
                {"type": "InternalIP", "address": "10.0.0.5"},
                {"type": "InternalIP", "address": "10.0.0.9"},
            ]},
        });
        state.apply_node_event(&added(&dual));
        assert_eq!(state.node_ips["dual"].underlay, vec![ip("10.0.0.9")]);
        assert_eq!(
            state.own_node_ips(ip("10.0.0.5")),
            vec![ip("10.0.0.5")],
            "the first claimant keeps the address"
        );
    }

    // The common no-cloud-provider case: the kubelet only sets InternalIP,
    // and the node must serve both roles from it.
    #[test]
    fn internal_ip_only_node_uses_it_for_underlay_and_fronts() {
        let got = parse_node_addrs(&node_with(&[("InternalIP", "10.0.0.5")]));
        assert_eq!(got.underlay, vec![ip("10.0.0.5")]);
        assert_eq!(
            got.fronts,
            vec![ip("10.0.0.5")],
            "an InternalIP-only node must still be fronted, or it serves no traffic"
        );
    }

    // A CCM-managed node can carry only ExternalIP; reading InternalIP alone
    // dropped it from the mesh entirely.
    #[test]
    fn external_ip_only_node_is_not_dropped_from_the_mesh() {
        let got = parse_node_addrs(&node_with(&[("ExternalIP", "203.0.113.5")]));
        assert_eq!(
            got.underlay,
            vec![ip("203.0.113.5")],
            "an ExternalIP-only node must still be a tunnel peer (NODE_ALLOW/Geneve remote)"
        );
        assert_eq!(got.fronts, vec![ip("203.0.113.5")]);
    }

    // Operator rules: underlay prefers InternalIP, fronts prefer ExternalIP.
    #[test]
    fn node_with_both_tunnels_on_internal_and_fronts_on_external() {
        let got = parse_node_addrs(&node_with(&[
            ("InternalIP", "10.0.0.5"),
            ("ExternalIP", "203.0.113.5"),
        ]));
        assert_eq!(
            got.underlay,
            vec![ip("10.0.0.5")],
            "tunnel traffic must stay on the private underlay address"
        );
        assert_eq!(
            got.fronts,
            vec![ip("203.0.113.5")],
            "the internet-facing address must be fronted and published, not the private one"
        );
    }

    // The rule applies per family, not per node: v4 has both, v6 only
    // InternalIP, so the v6 side must not be lost or promoted wrongly.
    #[test]
    fn mixed_per_family_addresses_resolve_each_family_independently() {
        let got = parse_node_addrs(&node_with(&[
            ("InternalIP", "10.0.0.5"),
            ("InternalIP", "2001:db8::5"),
            ("ExternalIP", "203.0.113.5"),
        ]));
        assert_eq!(got.underlay, vec![ip("10.0.0.5"), ip("2001:db8::5")]);
        assert_eq!(
            got.fronts,
            vec![ip("203.0.113.5"), ip("2001:db8::5")],
            "v4 fronts on ExternalIP while v6, having no ExternalIP, must still be fronted on \
             its InternalIP -- otherwise the v6 family goes unserved"
        );
    }

    #[test]
    fn dual_stack_with_both_roles_in_both_families() {
        let got = parse_node_addrs(&node_with(&[
            ("InternalIP", "10.0.0.5"),
            ("InternalIP", "fd00::5"),
            ("ExternalIP", "203.0.113.5"),
            ("ExternalIP", "2001:db8::5"),
        ]));
        assert_eq!(got.underlay, vec![ip("10.0.0.5"), ip("fd00::5")]);
        assert_eq!(got.fronts, vec![ip("203.0.113.5"), ip("2001:db8::5")]);
    }

    #[test]
    fn dual_stack_external_only_in_v6_falls_back_to_external_for_underlay_v6() {
        let got = parse_node_addrs(&node_with(&[
            ("InternalIP", "10.0.0.5"),
            ("ExternalIP", "2001:db8::5"),
        ]));
        assert_eq!(
            got.underlay,
            vec![ip("10.0.0.5"), ip("2001:db8::5")],
            "a v6 family with only ExternalIP must still be a tunnel peer"
        );
        assert_eq!(got.fronts, vec![ip("2001:db8::5"), ip("10.0.0.5")]);
    }

    // End to end: NODE_ALLOW attests the underlay address, while the front
    // map and the published ingress carry the external one.
    #[test]
    fn desired_keeps_underlay_and_front_sets_separate() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": "10.0.0.5"},
                    {"type": "ExternalIP", "address": "203.0.113.5"},
                ]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));
        state.mark_fully_listed();

        let local = node(Ipv4Addr::new(10, 0, 0, 5));
        let desired = state.desired(&local);

        assert_eq!(
            desired.node_allow,
            [tunnel_remote_v6(ip("10.0.0.5"))].into_iter().collect(),
            "NODE_ALLOW must hold only the underlay address"
        );
        let front_ips: Vec<_> = desired.fronts.keys().map(|k| k.front_ip).collect();
        assert_eq!(
            front_ips,
            vec![wire_ip_v6(ip("203.0.113.5"))],
            "the front map must serve the ExternalIP, leaving the internet-facing address served"
        );
        let key = ServiceKey {
            namespace: "default".into(),
            name: "svc-a".into(),
        };
        assert_eq!(
            state.ips_to_publish(&key, local.node_ip),
            vec![ip("203.0.113.5")],
            "status.loadBalancer.ingress must advertise the ExternalIP"
        );
    }

    // RawEndpoint.pod_ip used to be Ipv4Addr-typed, so
    // `.parse::<Ipv4Addr>().ok()?` inside `parse_endpoint_slice`'s
    // filter_map silently dropped every v6 pod address, leaving a Service
    // backed only by v6 pods with zero admitted backends.
    #[test]
    fn v6_pod_address_in_an_endpoint_slice_is_admitted_as_a_backend() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv6"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "2001:db8::5"}]},
            },
        }));
        let v6_pod_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": [v6_pod_ip.to_string()], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));

        assert_eq!(
            desired.fronts.len(),
            1,
            "a v6 pod address must still resolve to a backend candidate -- an Ipv4Addr-typed \
             RawEndpoint.pod_ip would drop it at parse time and leave this front with no \
             backend at all"
        );
        let (_, backend) = desired.backends().into_iter().next().unwrap();
        assert_eq!(
            backend.pod_ip,
            wire_ip_v6(IpAddr::V6(v6_pod_ip)),
            "the resolved backend's pod_ip must be the v6 address itself, not a mangled or \
             zeroed value"
        );
    }

    // The Geneve tunnel remote for a peer node that reports more than one
    // InternalIP family: same-family-as-local wins when available, so a
    // same-family front stays same-family end to end.
    #[test]
    fn pick_underlay_ip_local_v4_peer_dual_stack_prefers_v4() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 6));
        let local_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let pick = pick_underlay_ip(&[v4, v6], local_v4).expect("peer_ips is non-empty");
        assert_eq!(
            pick.ip, v4,
            "a v4 local node reaching a dual-stack peer must tunnel over the peer's v4 \
             address, keeping the common case same-family end to end"
        );
        assert!(
            pick.shared_family,
            "a peer address in the local node's own family must never be reported as the \
             no-common-family fallback, or the WARN this flag drives would fire on the \
             common, healthy case"
        );
    }

    #[test]
    fn pick_underlay_ip_local_v6_peer_dual_stack_prefers_v6() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 6));
        let local_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5));
        let pick = pick_underlay_ip(&[v4, v6], local_v6).expect("peer_ips is non-empty");
        assert_eq!(
            pick.ip, v6,
            "a v6 local node reaching a dual-stack peer must tunnel over the peer's v6 \
             address, keeping the common case same-family end to end"
        );
        assert!(
            pick.shared_family,
            "a peer address in the local node's own family must never be reported as the \
             no-common-family fallback, or the WARN this flag drives would fire on the \
             common, healthy case"
        );
    }

    // The other side: a peer that reports only ONE family, different from
    // the local node's own -- there is no common family, so this must fall
    // back to the peer's lone address instead of leaving it unreachable, and
    // must flag the fallback so the caller can WARN that the resulting
    // Geneve tunnel remote may not be routable from this node. Reverting
    // `shared_family` back to always-`true` would pass every other test in
    // this file while silently dropping that WARN.
    #[test]
    fn pick_underlay_ip_local_v4_peer_v6_only_falls_back() {
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 6));
        let local_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let pick = pick_underlay_ip(&[v6], local_v4).expect("peer_ips is non-empty");
        assert_eq!(
            pick.ip, v6,
            "a v4 local node reaching a v6-only peer has no common family -- it must still \
             fall back to the peer's only address, or that peer's backends become \
             permanently unreachable from this node"
        );
        assert!(
            !pick.shared_family,
            "no family is shared here, so this must be flagged as the fallback -- the caller \
             uses this flag to WARN that the Geneve tunnel remote it just programmed may not \
             be routable from this node"
        );
    }

    #[test]
    fn pick_underlay_ip_local_v6_peer_v4_only_falls_back() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));
        let local_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5));
        let pick = pick_underlay_ip(&[v4], local_v6).expect("peer_ips is non-empty");
        assert_eq!(
            pick.ip, v4,
            "a v6 local node reaching a v4-only peer must fall back the same way, in the \
             other direction"
        );
        assert!(
            !pick.shared_family,
            "no family is shared here either -- this direction must be flagged as the \
             fallback too, not just the v4-local case above"
        );
    }

    // A dual-stack local node with a v4 --node-ip tunnels to a v6-only peer
    // over the peer's v6 (kernel-chosen v6 source), so the no-shared-family
    // WARN must not fire: a false alarm sends an operator chasing a non-fault.
    #[test]
    fn dual_stack_local_and_v6_only_peer_share_a_family_so_no_warn() {
        let local = [
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5)),
        ];
        let peer = [IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 6))];
        assert!(
            shares_family(&local, &peer),
            "a dual-stack local node can reach a v6-only peer over v6; warning here is a \
             false alarm that sends the operator chasing a non-fault"
        );
    }

    #[test]
    fn v4_only_local_and_v6_only_peer_share_no_family_so_warn() {
        let local = [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))];
        let peer = [IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 6))];
        assert!(
            !shares_family(&local, &peer),
            "a genuinely unroutable pair must still WARN, or the operator gets no hint why \
             that peer's backends are unreachable"
        );
    }

    // The WARN is fed `own_node_ips`, which includes front addresses. A front
    // family absent from the underlay would hide a genuinely unroutable peer;
    // `parse_node_addrs` makes that impossible (per-family fallback), and this
    // pins it.
    #[test]
    fn external_ip_fronts_never_add_a_family_the_underlay_lacks() {
        let state_for = |addrs: &[Value]| {
            let mut state = WatchState::default();
            state.apply_node_event(&serde_json::json!({
                "type": "ADDED",
                "object": {
                    "metadata": {"name": "node-a"},
                    "status": {"addresses": addrs},
                },
            }));
            state
        };
        let local = ip("10.0.0.5");
        let v6_only_peer = [ip("2001:db8::6")];

        let v4_underlay_v4_front = state_for(&[
            serde_json::json!({"type": "InternalIP", "address": "10.0.0.5"}),
            serde_json::json!({"type": "ExternalIP", "address": "203.0.113.5"}),
        ]);
        assert!(
            !shares_family(&v4_underlay_v4_front.own_node_ips(local), &v6_only_peer),
            "a v4-only node (with a v4 ExternalIP front) cannot reach a v6-only peer; the \
             WARN must fire or the operator gets no hint why its backends are unreachable"
        );

        let v4_underlay_v6_front = state_for(&[
            serde_json::json!({"type": "InternalIP", "address": "10.0.0.5"}),
            serde_json::json!({"type": "ExternalIP", "address": "2001:db8::5"}),
        ]);
        let own = v4_underlay_v6_front.own_node_ips(local);
        let underlay = &v4_underlay_v6_front
            .own_node_addrs(local)
            .expect("own node resolved")
            .underlay;
        assert_eq!(
            own.iter().any(|a| a.is_ipv6()),
            underlay.iter().any(|a| a.is_ipv6()),
            "a front family missing from the underlay would suppress the no-shared-family \
             WARN for a peer this node cannot route to"
        );
    }

    // Operator decision (HONOUR spec.ipFamilies): a SingleStack [IPv4]
    // Service must not become reachable on a node's v6 address just
    // because that node happens to have one.
    #[test]
    fn single_stack_v4_service_is_not_fronted_on_a_dual_stack_nodes_v6_address() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": "10.0.0.5"},
                    {"type": "InternalIP", "address": "2001:db8::5"},
                ]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));

        assert_eq!(
            desired.fronts.len(),
            1,
            "a SingleStack IPv4 Service must front on this node's v4 address only, not also \
             create a front on the same node's v6 address"
        );
        let front_key = desired.fronts.keys().next().unwrap();
        assert_eq!(
            unmap_ipv4(&front_key.front_ip).unwrap().to_le_bytes(),
            [10, 0, 0, 5],
            "the sole front that exists must be this node's v4 address, not its v6 one"
        );
    }

    // The v6 side of the same decision, so a SingleStack [IPv6] Service is
    // symmetric with the v4 case above rather than just falling through to
    // "front every family" by omission.
    #[test]
    fn single_stack_v6_service_is_fronted_only_on_the_v6_address() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv6"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": "10.0.0.5"},
                    {"type": "InternalIP", "address": "2001:db8::5"},
                ]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["2001:db8::9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));

        assert_eq!(
            desired.fronts.len(),
            1,
            "a SingleStack IPv6 Service must front on this node's v6 address only, not also \
             create a front on the same node's v4 address"
        );
        let front_key = desired.fronts.keys().next().unwrap();
        assert_eq!(
            front_key.front_ip,
            wire_ip_v6(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5))),
            "the sole front that exists must be this node's v6 address, not its v4 one"
        );
    }

    // RequireDualStack/PreferDualStack both list both families in
    // spec.ipFamilies -- a dual-stack Service on a dual-stack node must
    // front on both, or a client of whichever family is missing can never
    // reach this node for the Service at all.
    #[test]
    fn dual_stack_service_on_a_dual_stack_node_is_fronted_on_both_families() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4", "IPv6"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": "10.0.0.5"},
                    {"type": "InternalIP", "address": "2001:db8::5"},
                ]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [
                    {"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}},
                    {"addresses": ["2001:db8::9"], "nodeName": "node-a", "conditions": {"ready": true}},
                ],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));

        assert_eq!(
            desired.fronts.len(),
            2,
            "a dual-stack Service on a dual-stack node must front on BOTH families, not just \
             whichever one the reconciling node's own --node-ip happens to be"
        );
    }

    // A v6-only node has no v4 address to front on at all -- a v4-only
    // Service must front nowhere on it, not fall back to some other
    // address.
    #[test]
    fn v6_only_node_fronts_nothing_for_a_v4_only_service() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "2001:db8::5"}]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));

        assert!(
            desired.fronts.is_empty(),
            "a v6-only node must front nothing for a v4-only Service -- there is no v4 \
             address on this node to front on"
        );
    }

    // The apiserver always populates spec.ipFamilies on a live Service; the
    // only source of a missing/empty value is an old cached object or
    // malformed input. Fronting every known family in that case (the
    // pre-fix default) would expose the Service on a family it never
    // declared support for, exactly where ipFamilies-scoping matters most
    // -- so parse_service skips the Service entirely instead, the same as
    // any other unparseable Service.
    #[test]
    fn missing_ip_families_service_is_not_fronted() {
        let mut state = WatchState::default();
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {"type": "LoadBalancer", "ports": [{"port": 80, "protocol": "TCP"}]},
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": "10.0.0.5"},
                    {"type": "InternalIP", "address": "2001:db8::5"},
                ]},
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}}],
            },
        }));
        state.mark_fully_listed();

        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));

        assert!(
            desired.fronts.is_empty(),
            "a Service with no spec.ipFamilies must be skipped entirely, not fronted on every \
             known family -- fronting it anyway would expose the Service on a family it never \
             declared support for"
        );
    }

    // status.rs's ensure_node_ingress publishes one ingress entry per IP
    // this returns -- a dual-stack Service on a dual-stack node must
    // return BOTH of this node's own addresses, or a client of whichever
    // family is missing could never discover this node as ready.
    #[test]
    fn ips_to_publish_returns_both_families_for_a_dual_stack_service_on_a_dual_stack_node() {
        let mut state = WatchState::default();
        let key = ServiceKey {
            namespace: "default".to_owned(),
            name: "svc-a".to_owned(),
        };
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4", "IPv6"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": "10.0.0.5"},
                    {"type": "InternalIP", "address": "2001:db8::5"},
                ]},
            },
        }));

        let publish_ips: HashSet<IpAddr> = state
            .ips_to_publish(&key, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)))
            .into_iter()
            .collect();
        assert_eq!(
            publish_ips,
            HashSet::from([
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5)),
            ]),
            "a dual-stack Service on a dual-stack node must publish BOTH of this node's own \
             addresses, so status.loadBalancer.ingress ends up with a two-entry ingress"
        );
    }

    // The other side: a SingleStack [IPv4] Service on the same dual-stack
    // node must publish ONLY the v4 address -- publishing the v6 one too
    // would claim readiness on a family this node isn't actually fronting
    // the Service on.
    #[test]
    fn ips_to_publish_narrows_to_the_services_own_ip_families() {
        let mut state = WatchState::default();
        let key = ServiceKey {
            namespace: "default".to_owned(),
            name: "svc-a".to_owned(),
        };
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": "10.0.0.5"},
                    {"type": "InternalIP", "address": "2001:db8::5"},
                ]},
            },
        }));

        let publish_ips = state.ips_to_publish(&key, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(
            publish_ips,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
            "a SingleStack IPv4 Service must publish only this node's v4 address, not also \
             its v6 one"
        );
    }

    // A v6-only node has no v4 address at all, so a v4-only Service must
    // publish nothing for it -- there is no ingress entry to add, and this
    // node genuinely isn't reachable on that family.
    #[test]
    fn ips_to_publish_is_empty_when_the_node_has_no_address_in_the_services_families() {
        let mut state = WatchState::default();
        let key = ServiceKey {
            namespace: "default".to_owned(),
            name: "svc-a".to_owned(),
        };
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        let v6_only = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": v6_only.to_string()}]},
            },
        }));

        assert!(
            state.ips_to_publish(&key, v6_only).is_empty(),
            "a v6-only node must publish nothing for a v4-only Service -- it has no v4 \
             address to add"
        );
    }

    // `--node-ip` set to the ExternalIP of a node that also has an
    // InternalIP must still identify this node; otherwise POD_TARGETS stays
    // frozen forever and local backends are never programmed.
    #[test]
    fn node_ip_matching_only_the_external_ip_still_identifies_the_local_node() {
        let mut state = WatchState::default();
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [
                    {"type": "InternalIP", "address": "10.0.0.5"},
                    {"type": "ExternalIP", "address": "203.0.113.5"},
                ]},
            },
        }));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-b"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.6"}]},
            },
        }));
        state.apply_service_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"namespace": "default", "name": "svc-a"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            },
        }));
        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "svc-a-aaaaa",
                    "labels": {"kubernetes.io/service-name": "svc-a"},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [
                    {"addresses": ["10.244.0.9"], "nodeName": "node-a", "conditions": {"ready": true}},
                    {"addresses": ["10.244.1.9"], "nodeName": "node-b", "conditions": {"ready": true}},
                ],
            },
        }));
        state.mark_fully_listed();
        let local = node(Ipv4Addr::new(203, 0, 113, 5));
        let desired = state.desired(&local);
        assert!(
            desired.pod_targets_known,
            "a node whose --node-ip is its ExternalIP must be recognised, or the POD_TARGETS \
             full-sync stays gated"
        );
        assert_eq!(
            desired.pod_targets,
            HashSet::from([wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 9)))]),
            "a node whose --node-ip is its ExternalIP must still program its own backend into \
             POD_TARGETS (endpoint nodes resolve to the InternalIP underlay) and never a \
             peer's backend"
        );
        let mut own = state.own_node_ips(local.node_ip);
        own.sort();
        assert_eq!(
            own,
            vec![ip("10.0.0.5"), ip("203.0.113.5")],
            "the removal anchor set must cover both the underlay and front addresses"
        );
    }

    // Before this node's own Node object has resolved (startup race, or a
    // relist in progress), own_node_ips must still return the
    // CLI-configured --node-ip alone, or status-publishing for that
    // already-known family would regress to publishing nothing until the
    // Node LIST catches up -- a real behavior loss versus before this node
    // gained multi-family awareness.
    #[test]
    fn own_node_ips_falls_back_to_the_configured_node_ip_before_the_node_list_resolves() {
        let state = WatchState::default();
        let local = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(
            state.own_node_ips(local),
            vec![local],
            "before this node's own Node object has resolved, own_node_ips must still return \
             its CLI-configured --node-ip alone"
        );
    }

    // A restarted controller publishes its Lease address set on its first
    // renew; from the pre-LIST fallback that set lacks the front addresses, so
    // peers would prune the node from ingress while its dataplane still serves.
    #[test]
    fn lease_ips_are_withheld_until_the_initial_node_list_completes() {
        let mut state = WatchState::default();
        let local = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(
            state.lease_ips(local),
            None,
            "the Lease must not publish the pre-LIST fallback address set"
        );
        state
            .replace_nodes(&[node_obj("node-a", "10.0.0.5")], local)
            .unwrap();
        assert_eq!(
            state.lease_ips(local),
            Some(state.own_node_ips(local)),
            "once the Node LIST completes the Lease publishes this node's resolved addresses"
        );
    }

    fn svc_obj(name: &str) -> Value {
        serde_json::json!({
            "metadata": {"namespace": "default", "name": name},
            "spec": {
                "type": "LoadBalancer",
                "ports": [{"port": 80, "protocol": "TCP"}],
                "ipFamilies": ["IPv4"],
            },
        })
    }

    fn node_obj(name: &str, ip: &str) -> Value {
        serde_json::json!({
            "metadata": {"name": name},
            "status": {"addresses": [{"type": "InternalIP", "address": ip}]},
        })
    }

    fn slice_obj(name: &str, pods: &[(&str, &str)]) -> Value {
        let endpoints: Vec<Value> = pods
            .iter()
            .map(|(ip, node)| {
                serde_json::json!({
                    "addresses": [ip], "nodeName": node, "conditions": {"ready": true},
                })
            })
            .collect();
        serde_json::json!({
            "metadata": {
                "namespace": "default",
                "name": name,
                "labels": {"kubernetes.io/service-name": "svc-a"},
            },
            "ports": [{"port": 8080, "protocol": "TCP"}],
            "endpoints": endpoints,
        })
    }

    fn pod_wire(last: u8) -> [u8; 16] {
        wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, last)))
    }

    const SELF_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);

    /// Self + peer nodes known, svc-a with one slice per `(slice, pods)`.
    fn relist_state(slices: &[(&str, &[(&str, &str)])]) -> WatchState {
        let mut state = WatchState::default();
        state.replace_services(&[svc_obj("svc-a")]).unwrap();
        state
            .replace_nodes(
                &[
                    node_obj("node-a", "10.0.0.5"),
                    node_obj("node-b", "10.0.0.6"),
                ],
                IpAddr::V4(SELF_IP),
            )
            .unwrap();
        let items: Vec<Value> = slices.iter().map(|(n, p)| slice_obj(n, p)).collect();
        state.replace_endpoint_slices(&items).unwrap();
        state
    }

    /// Runs one real `plan_tick` over `state`'s desired set, returning the
    /// pod IPs the conntrack sweep was asked to evict.
    fn swept(
        state: &WatchState,
        known: &mut HashMap<[u8; 16], Option<String>>,
    ) -> HashSet<[u8; 16]> {
        let desired = state.desired(&node(SELF_IP));
        let mut evicted = HashSet::new();
        crate::apply::plan_tick(&desired, &[], known, None, |pods| {
            evicted.extend(pods.iter().copied());
            Ok(())
        });
        evicted
    }

    /// What `PinnedMaps::apply` would sweep on its first fully-listed tick:
    /// `pinned` stands in for the backend IPs the conntrack walk found.
    fn swept_as_orphans(
        state: &WatchState,
        installed: &[[u8; 16]],
        pinned: &[[u8; 16]],
    ) -> HashSet<[u8; 16]> {
        let desired = state.desired(&node(SELF_IP));
        let live: HashSet<[u8; 16]> = desired.cluster_backends.keys().copied().collect();
        let orphans = beep::backends_absent_from(&pinned.iter().copied().collect(), &live);
        let mut evicted = HashSet::new();
        crate::apply::plan_tick(
            &desired,
            installed,
            &mut HashMap::new(),
            Some(&orphans),
            |pods| {
                evicted.extend(pods.iter().copied());
                Ok(())
            },
        );
        evicted
    }

    // After a restart the Service watch can deliver before the slices do.
    // Fronts built from Services alone would all sit at count 0 and refuse
    // new flows until the slices land.
    #[test]
    fn restart_with_services_listed_but_slices_pending_leaves_fronts_untouched() {
        let mut state = WatchState::default();
        state.replace_services(&[svc_obj("svc-a")]).unwrap();
        state
            .replace_nodes(&[node_obj("node-a", "10.0.0.5")], IpAddr::V4(SELF_IP))
            .unwrap();

        let desired = state.desired(&node(SELF_IP));
        assert!(
            !desired.fronts_known && !desired.pod_targets_known,
            "front and POD_TARGETS rewrites must wait for the slices, or live fronts drop \
             to count 0 and new flows are refused"
        );
        assert!(desired.fronts.is_empty());

        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-a")];
        state
            .replace_endpoint_slices(&[slice_obj("s1", peer)])
            .unwrap();
        let desired = state.desired(&node(SELF_IP));
        assert!(
            desired.fronts_known && desired.pod_targets_known,
            "once every resource is listed the normal reconcile resumes"
        );
        assert!(
            desired.backends().values().all(|b| b.pod_ip == pod_wire(9))
                && !desired.fronts.is_empty(),
            "fronts are programmed from the full view"
        );
    }

    #[test]
    fn restart_with_slices_listed_but_services_or_nodes_pending_leaves_fronts_untouched() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-a")];
        let mut no_services = WatchState::default();
        no_services
            .replace_nodes(&[node_obj("node-a", "10.0.0.5")], IpAddr::V4(SELF_IP))
            .unwrap();
        no_services
            .replace_endpoint_slices(&[slice_obj("s1", peer)])
            .unwrap();
        let mut no_nodes = WatchState::default();
        no_nodes.replace_services(&[svc_obj("svc-a")]).unwrap();
        no_nodes
            .replace_endpoint_slices(&[slice_obj("s1", peer)])
            .unwrap();
        for state in [no_services, no_nodes] {
            let desired = state.desired(&node(SELF_IP));
            assert!(!desired.fronts_known && !desired.pod_targets_known);
        }
    }

    // The orphan walk only runs after the full listing; a remote backend that
    // left while the controller was down appears in neither `known` nor
    // POD_TARGETS, so only the walk can free its pins.
    #[test]
    fn remote_backend_that_departed_while_down_is_swept_once_fully_listed() {
        let live: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let state = relist_state(&[("s1", live)]);

        assert_eq!(
            swept_as_orphans(&state, &[], &[pod_wire(8), pod_wire(9)]),
            HashSet::from([pod_wire(8)]),
            "the departed pod's pins are swept; the live pod's flows are not reset"
        );
    }

    // A terminating pod stays in its slice (ready=false) until it is removed;
    // sweeping its pins would cut the graceful-drain flows the operator chose
    // to keep.
    #[test]
    fn draining_backend_still_in_a_slice_is_not_swept_as_an_orphan() {
        let mut slice = slice_obj("s1", &[("10.244.1.9", "node-b"), ("10.244.1.10", "node-b")]);
        slice["endpoints"][1]["conditions"]["ready"] = serde_json::json!(false);
        let mut state = WatchState::default();
        state.replace_services(&[svc_obj("svc-a")]).unwrap();
        state
            .replace_nodes(
                &[
                    node_obj("node-a", "10.0.0.5"),
                    node_obj("node-b", "10.0.0.6"),
                ],
                IpAddr::V4(SELF_IP),
            )
            .unwrap();
        state.replace_endpoint_slices(&[slice]).unwrap();

        assert_eq!(
            swept_as_orphans(&state, &[], &[pod_wire(9), pod_wire(10)]),
            HashSet::new(),
            "a draining endpoint is still in the slice: its pinned flows continue"
        );
    }

    #[test]
    fn local_backend_that_departed_while_down_is_still_swept_via_its_pod_targets_row() {
        let live: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let state = relist_state(&[("s1", live)]);

        assert_eq!(
            swept_as_orphans(&state, &[pod_wire(5)], &[]),
            HashSet::from([pod_wire(5)])
        );
    }

    // An EndpointSlice with every endpoint removed is serialized without an
    // `endpoints` key; the relist must read that as an emptied slice, not as
    // a malformed one that keeps the old pods.
    #[test]
    fn relist_where_every_slice_omits_endpoints_empties_them_and_sweeps_their_pods() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", peer)]);
        let mut known = known_after(&state);
        assert!(known.contains_key(&pod_wire(9)));

        let mut emptied = slice_obj("s1", peer);
        emptied.as_object_mut().unwrap().remove("endpoints");
        state.replace_endpoint_slices(&[emptied]).unwrap();

        assert_eq!(
            swept(&state, &mut known),
            HashSet::from([pod_wire(9)]),
            "the slice has no endpoints left, so its former pod's pins must be swept"
        );
        let desired = state.desired(&node(SELF_IP));
        assert!(desired.cluster_backends.is_empty());
        assert!(desired.fronts.values().all(|f| f.endpoints.is_empty()));
    }

    fn known_after(state: &WatchState) -> HashMap<[u8; 16], Option<String>> {
        state.desired(&node(SELF_IP)).cluster_backends
    }

    fn lb_service(namespace: &str, name: &str) -> Value {
        let mut svc = svc_obj(name);
        svc["metadata"]["namespace"] = namespace.into();
        svc
    }

    /// One slice of `service` in `namespace` naming `pod_ip` on node-b with
    /// the given `targetRef`.
    fn ref_slice(namespace: &str, service: &str, pod_ip: &str, target_ref: Value) -> Value {
        serde_json::json!({
            "metadata": {
                "namespace": namespace,
                "name": format!("{service}-slice"),
                "labels": {"kubernetes.io/service-name": service},
            },
            "ports": [{"port": 8080, "protocol": "TCP"}],
            "endpoints": [{
                "addresses": [pod_ip], "nodeName": "node-b",
                "conditions": {"ready": true}, "targetRef": target_ref,
            }],
        })
    }

    fn pod_ref(uid: &str) -> Value {
        serde_json::json!({"kind": "Pod", "uid": uid})
    }

    /// The victim's `default/svc-a` serving pod 10.244.1.9 under uid `victim`,
    /// plus `attackers` Services in namespace `evil` claiming that IP under
    /// `forged_ref`.
    fn state_with_attackers(attackers: usize, forged_ref: &Value) -> WatchState {
        let mut state = relist_state(&[]);
        let mut services = vec![svc_obj("svc-a")];
        let mut slices = vec![ref_slice(
            "default",
            "svc-a",
            "10.244.1.9",
            pod_ref("victim"),
        )];
        for i in 0..attackers {
            let name = format!("evil-{i}");
            services.push(lb_service("evil", &name));
            slices.push(ref_slice("evil", &name, "10.244.1.9", forged_ref.clone()));
        }
        state.replace_services(&services).unwrap();
        state.replace_endpoint_slices(&slices).unwrap();
        state
    }

    #[test]
    fn a_tenant_slice_naming_a_victim_pod_ip_with_a_fake_uid_does_not_sweep_the_victims_flows() {
        // Sweeping a pod IP evicts every pinned flow naming it, across
        // Services, so one tenant's forged uid must not be able to trigger it.
        let before = state_with_attackers(0, &Value::Null);
        let mut known = known_after(&before);
        for forged in [
            pod_ref("fake"),
            serde_json::json!({"kind": "Pod", "uid": "fake",
            "namespace": "default"}),
        ] {
            let attacked = state_with_attackers(8, &forged);
            assert_eq!(
                swept(&attacked, &mut known),
                HashSet::new(),
                "forged uid {forged} must not read as pod-IP reuse"
            );
            assert_eq!(
                swept(&before, &mut known),
                HashSet::new(),
                "withdrawing the forged slices must not sweep either"
            );
        }
    }

    #[test]
    fn a_pod_ip_handed_to_a_new_pod_still_sweeps_the_old_pods_flows() {
        // Reuse detection is the point of tracking uids: without it, flows
        // pinned to the old pod would reach whatever pod now holds the IP.
        let mut state = state_with_attackers(0, &Value::Null);
        let mut known = known_after(&state);
        state
            .replace_endpoint_slices(&[ref_slice(
                "default",
                "svc-a",
                "10.244.1.9",
                pod_ref("successor"),
            )])
            .unwrap();
        assert_eq!(swept(&state, &mut known), HashSet::from([pod_wire(9)]));
    }

    #[test]
    fn a_target_ref_outside_the_slices_own_pod_identity_carries_no_uid() {
        // The author of a slice can write any targetRef; only a Pod in the
        // slice's own namespace can vouch for a pod uid.
        for target_ref in [
            serde_json::json!({"kind": "Node", "uid": "u"}),
            serde_json::json!({"uid": "u"}),
            serde_json::json!({"kind": "Pod", "uid": "u", "namespace": "other"}),
        ] {
            let slice = ref_slice("evil", "s", "10.244.1.9", target_ref.clone());
            assert_eq!(
                parse_endpoint_slice(&slice).endpoints[0].pod_uid,
                None,
                "{target_ref} must not supply a uid"
            );
        }
        let ok = ref_slice(
            "evil",
            "s",
            "10.244.1.9",
            serde_json::json!({"kind": "Pod", "uid": "u", "namespace": "evil"}),
        );
        assert_eq!(
            parse_endpoint_slice(&ok).endpoints[0].pod_uid.as_deref(),
            Some("u")
        );
    }

    #[test]
    fn a_uid_on_an_ip_outside_the_pod_cidr_is_not_believed() {
        // A made-up address with a real nodeName must not enter the reuse
        // tracking with a uid it could later flip.
        let mut state = relist_state(&[]);
        state
            .replace_services(&[lb_service("evil", "evil-0")])
            .unwrap();
        state
            .replace_endpoint_slices(&[ref_slice("evil", "evil-0", "192.0.2.7", pod_ref("fake"))])
            .unwrap();
        let backends = known_after(&state);
        assert_eq!(
            backends.get(&wire_ip_v6(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)))),
            Some(&None),
            "tracked for departure, but with no uid"
        );
    }

    // A 410-Gone relist is the only way the controller learns of a slice
    // deleted while disconnected; if it only adds, the dead pod keeps
    // receiving new flows and its pins are never swept.
    #[test]
    fn slice_deleted_during_disconnect_is_removed_and_swept_when_the_relist_lands() {
        let gone: &[(&str, &str)] = &[("10.244.1.8", "node-b")];
        let kept: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s-gone", gone), ("s-kept", kept)]);
        let mut known = known_after(&state);
        assert_eq!(swept(&state, &mut known), HashSet::new());

        state
            .replace_endpoint_slices(&[slice_obj("s-kept", kept)])
            .unwrap();

        assert_eq!(
            swept(&state, &mut known),
            HashSet::from([pod_wire(8)]),
            "the pod of a slice absent from the relist is gone: its pins must be swept"
        );
        let desired = state.desired(&node(SELF_IP));
        assert!(
            desired.backends().values().all(|b| b.pod_ip == pod_wire(9)),
            "new flows must stop being routed to the deleted slice's pod"
        );
    }

    // Before the relist completes the held set is untouched, and a relist
    // carrying the same set changes nothing: neither may read as departure,
    // or every 410 would sweep every live flow.
    #[test]
    fn relist_of_an_unchanged_set_sweeps_nothing() {
        let s1: &[(&str, &str)] = &[("10.244.1.8", "node-b")];
        let s2: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", s1), ("s2", s2)]);
        let mut known = known_after(&state);

        assert!(
            known.contains_key(&pod_wire(8)) && known.contains_key(&pod_wire(9)),
            "both pods are known before the relist"
        );
        state
            .replace_endpoint_slices(&[slice_obj("s2", s2), slice_obj("s1", s1)])
            .unwrap();
        assert_eq!(
            swept(&state, &mut known),
            HashSet::new(),
            "an identical relist must not sweep live flows"
        );
    }

    // A peer's Node not (yet) resolved is not that peer's departure; sweeping
    // here would cut live flows to a healthy remote pod.
    #[test]
    fn peer_backend_with_unresolved_node_keeps_its_pins() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", peer)]);
        let mut known = known_after(&state);
        assert!(known.contains_key(&pod_wire(9)));

        // Node set not complete (e.g. a restarted watch): node-b unresolved.
        state.nodes_listed = false;
        state.node_ips.remove("node-b");

        assert_eq!(
            swept(&state, &mut known),
            HashSet::new(),
            "an unresolved peer node must not read as a departure"
        );
        assert!(known.contains_key(&pod_wire(9)));
    }

    // Once the Node set is complete, a node absent from it is deleted and its
    // pods are dead: their pins are swept.
    #[test]
    fn backends_of_a_deleted_node_are_swept() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", peer)]);
        let mut known = known_after(&state);

        state.apply_node_event(&serde_json::json!({
            "type": "DELETED", "object": node_obj("node-b", "10.0.0.6"),
        }));
        assert_eq!(
            swept(&state, &mut known),
            HashSet::from([pod_wire(9)]),
            "a deleted node's pods are dead; their pins must be swept"
        );
    }

    // Same, discovered via a node relist after a disconnect.
    #[test]
    fn node_absent_from_a_node_relist_is_deleted_and_its_backends_swept() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", peer)]);
        let mut known = known_after(&state);

        state
            .replace_nodes(&[node_obj("node-a", "10.0.0.5")], IpAddr::V4(SELF_IP))
            .unwrap();

        assert_eq!(swept(&state, &mut known), HashSet::from([pod_wire(9)]));
        assert!(
            !state
                .desired(&node(SELF_IP))
                .node_allow
                .contains(&tunnel_remote_v6(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6)))),
            "a deleted node must stop being an allowed tunnel peer"
        );
    }

    // A still-listed Node whose update carries no parseable address is a
    // transient gap, not a deletion.
    #[test]
    fn node_relist_keeps_a_listed_node_whose_addresses_did_not_parse() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", peer)]);
        let mut known = known_after(&state);

        state
            .replace_nodes(
                &[
                    node_obj("node-a", "10.0.0.5"),
                    serde_json::json!({"metadata": {"name": "node-b"}, "status": {"addresses": []}}),
                ],
                IpAddr::V4(SELF_IP),
            )
            .unwrap();

        assert_eq!(swept(&state, &mut known), HashSet::new());
    }

    // A peer Node listed without ever having had a parseable address is
    // present, not deleted: sweeping its pods would cut live flows to it.
    #[test]
    fn listed_node_that_never_had_an_address_keeps_its_backends_pinned() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = WatchState::default();
        state.replace_services(&[svc_obj("svc-a")]).unwrap();
        let nodes = [
            node_obj("node-a", "10.0.0.5"),
            serde_json::json!({"metadata": {"name": "node-b"}, "status": {}}),
        ];
        state.replace_nodes(&nodes, IpAddr::V4(SELF_IP)).unwrap();
        state
            .replace_endpoint_slices(&[slice_obj("s1", peer)])
            .unwrap();
        let mut known = known_after(&state);
        assert!(
            known.contains_key(&pod_wire(9)),
            "a listed node's pod is a tracked backend even before its address resolves"
        );

        state.replace_nodes(&nodes, IpAddr::V4(SELF_IP)).unwrap();

        assert_eq!(
            swept(&state, &mut known),
            HashSet::new(),
            "a listed-but-unaddressed node is not a departure"
        );
    }

    // A Node LIST without this node's own Node is empty or truncated, never
    // real; applying it would sweep every peer backend on the node.
    #[test]
    fn node_relist_missing_this_node_is_refused_and_sweeps_nothing() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", peer)]);
        let mut known = known_after(&state);

        for items in [vec![], vec![node_obj("node-b", "10.0.0.6")]] {
            assert!(state.replace_nodes(&items, IpAddr::V4(SELF_IP)).is_err());
            assert_eq!(
                swept(&state, &mut known),
                HashSet::new(),
                "a refused Node relist must leave the held set, and every pin, intact"
            );
        }
        assert!(known.contains_key(&pod_wire(9)));
    }

    // With no Node set held yet, refusing a self-less first LIST would leave
    // `nodes_listed` unlatched forever (a mistyped --node-ip), suppressing
    // every front.
    #[test]
    fn first_node_list_without_this_node_is_accepted_so_startup_is_not_wedged() {
        let mut state = WatchState::default();

        state
            .replace_nodes(&[node_obj("node-b", "10.0.0.6")], IpAddr::V4(SELF_IP))
            .expect("the first LIST must be accepted even when --node-ip matches no Node");

        assert!(
            state.nodes_listed,
            "an unlatched Node set would suppress every front forever"
        );
        assert!(state.node_names.contains("node-b"));
    }

    // An empty-but-successful EndpointSlice LIST while Services hold slices
    // is implausible; accepting it would sweep every backend.
    #[test]
    fn empty_slice_relist_with_tracked_services_is_refused_and_sweeps_nothing() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", peer)]);
        let mut known = known_after(&state);

        assert!(state.replace_endpoint_slices(&[]).is_err());

        assert_eq!(swept(&state, &mut known), HashSet::new());
        assert!(!state.desired(&node(SELF_IP)).fronts.is_empty());
    }

    // The guard must not block the real case: the Service was deleted, so
    // its slices are legitimately gone and its backends must be swept.
    #[test]
    fn empty_slice_relist_after_the_service_was_deleted_still_sweeps_its_backends() {
        let peer: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", peer)]);
        let mut known = known_after(&state);

        state.replace_services(&[cluster_ip_svc()]).unwrap();
        state.replace_endpoint_slices(&[]).unwrap();

        assert_eq!(
            swept(&state, &mut known),
            HashSet::from([pod_wire(9)]),
            "a deleted Service's backends are dead; their pins must be swept"
        );
    }

    // A page handed to a relist would read as the whole set and sweep every
    // backend on the next page.
    #[test]
    fn paginated_list_response_is_an_error_not_a_relist() {
        let paged = r#"{"metadata":{"resourceVersion":"5","continue":"abc"},"items":[]}"#;
        assert!(parse_list(paged).is_err());

        let whole = r#"{"metadata":{"resourceVersion":"5","continue":""},"items":[{}]}"#;
        let (items, rv) = parse_list(whole).unwrap();
        assert_eq!((items.len(), rv.as_str()), (1, "5"));
    }

    // A Service deleted while disconnected must stop fronting traffic.
    #[test]
    fn service_deleted_during_disconnect_stops_fronting_when_the_relist_lands() {
        let pods: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", pods)]);
        assert!(!state.desired(&node(SELF_IP)).fronts.is_empty());

        let keys = state.replace_services(&[cluster_ip_svc()]).unwrap();

        assert!(keys.is_empty());
        assert!(
            state.desired(&node(SELF_IP)).fronts.is_empty(),
            "a Service absent from the relist is deleted; its fronts must be withdrawn"
        );
    }

    fn cluster_ip_svc() -> Value {
        serde_json::json!({
            "metadata": {"namespace": "default", "name": "kubernetes"},
            "spec": {"type": "ClusterIP", "ports": [{"port": 443}]},
        })
    }

    // An empty cluster-wide Service LIST is never real (`kubernetes` always
    // exists); applying it would withdraw every front and pass all traffic
    // through to the host.
    #[test]
    fn empty_service_relist_is_refused_and_keeps_every_front() {
        let pods: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", pods)]);
        let before = state.desired(&node(SELF_IP)).fronts.len();
        assert!(before > 0);

        assert!(state.replace_services(&[]).is_err());

        assert_eq!(
            state.desired(&node(SELF_IP)).fronts.len(),
            before,
            "a refused Service relist must leave fronts programmed"
        );
    }

    // Every endpoint going not-ready (rolling update, failing probe) must keep
    // the Service's front owned at zero endpoints: new flows are silently dropped and
    // flows pinned to the draining pod keep working. Dropping the front would
    // pass new SYNs to the host (hang) and cut the pinned flows.
    #[test]
    fn all_endpoints_not_ready_keeps_an_empty_front_and_does_not_sweep_the_draining_pod() {
        let pods: &[(&str, &str)] = &[("10.244.1.9", "node-b")];
        let mut state = relist_state(&[("s1", pods)]);
        let mut known = known_after(&state);
        let mut draining = slice_obj("s1", pods);
        draining["endpoints"][0]["conditions"]["ready"] = false.into();

        state.replace_endpoint_slices(&[draining]).unwrap();

        let desired = state.desired(&node(SELF_IP));
        assert_eq!(desired.fronts.len(), 2, "one front per node address");
        assert!(
            desired.fronts.values().all(|f| f.endpoints.is_empty()),
            "a not-ready endpoint must never be selected for new flows"
        );
        assert_eq!(
            swept(&state, &mut known),
            HashSet::new(),
            "the not-ready pod is still in the slice, so its pinned flows must not be swept"
        );
        assert!(desired.cluster_backends.contains_key(&pod_wire(9)));
    }

    // Deleting one of two Services is legitimate and must withdraw only it.
    #[test]
    fn relist_dropping_one_of_two_services_withdraws_only_its_front() {
        let mut state = relist_state(&[]);
        let mut svc_b = svc_obj("svc-b");
        svc_b["spec"]["ports"][0]["port"] = 81.into();
        let slice_b = {
            let mut s = slice_obj("sb", &[("10.244.1.9", "node-b")]);
            s["metadata"]["labels"]["kubernetes.io/service-name"] = "svc-b".into();
            s
        };
        let slice_a = slice_obj("sa", &[("10.244.1.8", "node-b")]);
        state.replace_services(&[svc_obj("svc-a"), svc_b]).unwrap();
        state.replace_endpoint_slices(&[slice_a, slice_b]).unwrap();
        let ports = |s: &WatchState| -> HashSet<u16> {
            let desired = s.desired(&node(SELF_IP));
            desired
                .fronts
                .keys()
                .map(|k| u16::from_be(k.front_port))
                .collect()
        };
        assert_eq!(ports(&state), HashSet::from([80, 81]));

        state.replace_services(&[svc_obj("svc-a")]).unwrap();

        assert_eq!(
            ports(&state),
            HashSet::from([80]),
            "only the deleted Service's front goes"
        );
    }

    fn policy_service(name: &str, spec_extra: serde_json::Value) -> Value {
        let mut spec = serde_json::json!({
            "type": "LoadBalancer",
            "ports": [{"port": 80, "protocol": "TCP"}],
            "ipFamilies": ["IPv4"],
        });
        spec.as_object_mut()
            .unwrap()
            .extend(spec_extra.as_object().unwrap().clone());
        serde_json::json!({
            "type": "ADDED",
            "object": {"metadata": {"namespace": "default", "name": name}, "spec": spec},
        })
    }

    fn policy_slice(svc: &str, pods: &[(&str, &str, bool, bool)]) -> Value {
        let endpoints: Vec<Value> = pods
            .iter()
            .map(|(ip, node, ready, serving)| {
                serde_json::json!({
                    "addresses": [ip],
                    "nodeName": node,
                    "conditions": {"ready": ready, "serving": serving, "terminating": !ready},
                })
            })
            .collect();
        serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": format!("{svc}-aaaaa"),
                    "labels": {"kubernetes.io/service-name": svc},
                },
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": endpoints,
            },
        })
    }

    // This node's own controller writes only this node's entry, so withholding
    // it here is what keeps a node without a usable local pod out of
    // status.loadBalancer.ingress.
    #[test]
    fn external_traffic_policy_local_lists_this_node_only_while_it_hosts_a_usable_pod() {
        let this = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let key = |n: &str| ServiceKey {
            namespace: "default".to_owned(),
            name: n.to_owned(),
        };
        let mut state = WatchState::default();
        state.apply_service_event(&policy_service(
            "local",
            serde_json::json!({"externalTrafficPolicy": "Local"}),
        ));
        // A distinct port: two Services on one front port make the younger lose
        // ownership, which would suppress its ingress for an unrelated reason.
        state.apply_service_event(&policy_service(
            "cluster",
            serde_json::json!({"ports": [{"port": 81, "protocol": "TCP"}]}),
        ));
        for (name, ip) in [("node-a", "10.0.0.5"), ("node-b", "10.0.0.6")] {
            state.apply_node_event(&serde_json::json!({
                "type": "ADDED",
                "object": {
                    "metadata": {"name": name},
                    "status": {"addresses": [{"type": "InternalIP", "address": ip}]},
                },
            }));
        }
        assert_eq!(
            state.ips_to_publish(&key("local"), this),
            vec![this],
            "a Service with no pods anywhere fails open so it still gets an ingress"
        );
        let remote_only = [("10.244.1.9", "node-b", true, true)];
        for svc in ["local", "cluster"] {
            state.apply_endpoint_slice_event(&policy_slice(svc, &remote_only));
        }

        assert!(
            state.ips_to_publish(&key("local"), this).is_empty(),
            "eTP=Local with only a remote pod must not advertise this node"
        );
        assert_eq!(
            state.ips_to_publish(&key("cluster"), this),
            vec![this],
            "eTP=Cluster advertises every node, which forwards cross-node"
        );

        let changed = state.apply_endpoint_slice_event(&policy_slice(
            "local",
            &[
                ("10.244.1.9", "node-b", true, true),
                ("10.244.0.9", "node-a", true, true),
            ],
        ));
        assert_eq!(
            changed,
            Some(key("local")),
            "a slice change under eTP=Local must trigger a re-publish"
        );
        assert_eq!(state.ips_to_publish(&key("local"), this), vec![this]);

        let draining = state.apply_endpoint_slice_event(&policy_slice(
            "local",
            &[("10.244.0.9", "node-a", false, true)],
        ));
        assert_eq!(draining, Some(key("local")));
        assert_eq!(
            state.ips_to_publish(&key("local"), this),
            vec![this],
            "a serving-terminating local pod still serves, so the node stays listed"
        );

        let dead = state.apply_endpoint_slice_event(&policy_slice(
            "local",
            &[("10.244.0.9", "node-a", false, false)],
        ));
        assert_eq!(dead, Some(key("local")));
        assert_eq!(
            state.ips_to_publish(&key("local"), this),
            vec![this],
            "only a terminating non-serving pod: nothing usable anywhere, fail open"
        );

        state.apply_endpoint_slice_event(&policy_slice("local", &remote_only));
        assert!(
            state.ips_to_publish(&key("local"), this).is_empty(),
            "a usable pod reappearing on another node ends the fail-open"
        );
        let emptied = state.apply_endpoint_slice_event(&policy_slice("local", &[]));
        assert_eq!(
            emptied,
            Some(key("local")),
            "dropping to zero usable pods must trigger a re-publish"
        );
        assert_eq!(state.ips_to_publish(&key("local"), this), vec![this]);

        assert_eq!(
            state.apply_endpoint_slice_event(&policy_slice("cluster", &remote_only)),
            None,
            "eTP=Cluster ingress never depends on slices, so no re-publish"
        );
    }

    // Before the first LISTs `desired` programs no front, so a published
    // address would send clients to a node that does not forward for it; and
    // with no EndpointSlices an eTP=Local Service would fail open and list a
    // podless node.
    #[test]
    fn ingress_is_withheld_until_service_slice_and_node_lists_all_complete() {
        let local = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let mut state = WatchState::default();
        state.apply_service_event(&policy_service("cluster", serde_json::json!({})));
        assert!(
            !state.ingress_decidable(),
            "a cluster-policy Service must not be published before any LIST completes"
        );
        state
            .replace_nodes(&[node_obj("node-a", "10.0.0.5")], local)
            .unwrap();
        assert!(
            !state.ingress_decidable(),
            "the Node LIST alone leaves the node without programmed fronts"
        );
        state.replace_services(&[svc_obj("cluster")]).unwrap();
        assert!(
            !state.ingress_decidable(),
            "without the EndpointSlice LIST a Local Service would fail open onto a podless node"
        );
        state
            .replace_endpoint_slices(&[policy_slice("cluster", &[])])
            .unwrap();
        assert!(state.ingress_decidable());
    }

    // New flows move to the local pod once one is ready, but the remote pods
    // the fallback was serving stay in cluster_backends (the departed-pod
    // sweep's input), so conntrack pins to them drain naturally instead of
    // being evicted.
    #[test]
    fn local_pod_turning_ready_after_remote_fallback_does_not_sweep_pinned_remote_pods() {
        let this = Ipv4Addr::new(10, 0, 0, 5);
        let mut state = WatchState::default();
        state.apply_service_event(&policy_service(
            "local",
            serde_json::json!({"externalTrafficPolicy": "Local"}),
        ));
        for (name, ip) in [("node-a", "10.0.0.5"), ("node-b", "10.0.0.6")] {
            state.apply_node_event(&serde_json::json!({
                "type": "ADDED",
                "object": {
                    "metadata": {"name": name},
                    "status": {"addresses": [{"type": "InternalIP", "address": ip}]},
                },
            }));
        }
        state.mark_fully_listed();
        let remote = ("10.244.1.9", "node-b", true, true);
        state.apply_endpoint_slice_event(&policy_slice("local", &[remote]));
        let fallback = state.desired(&node(this));
        let remote_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 9)));
        let local_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 0, 9)));
        assert!(
            fallback.fronts.values().all(|f| f
                .endpoints
                .iter()
                .map(|e| e.backend.pod_ip)
                .eq([remote_pod])),
            "with no local pod the front falls back to the remote one"
        );

        state.apply_endpoint_slice_event(&policy_slice(
            "local",
            &[remote, ("10.244.0.9", "node-a", true, true)],
        ));
        let local = state.desired(&node(this));
        assert!(
            local.fronts.values().all(|f| f
                .endpoints
                .iter()
                .map(|e| e.backend.pod_ip)
                .eq([local_pod])),
            "new flows narrow to the local pod"
        );
        assert!(
            local.cluster_backends.contains_key(&remote_pod),
            "a flow pinned to the fallback pod must not be swept when a local pod turns ready"
        );
    }

    #[test]
    fn service_spec_policy_fields_reach_the_published_front() {
        let mut state = WatchState::default();
        state.apply_service_event(&policy_service(
            "pref",
            serde_json::json!({"trafficDistribution": "PreferSameNode"}),
        ));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.mark_fully_listed();
        state.apply_endpoint_slice_event(&policy_slice(
            "pref",
            &[
                ("10.244.0.9", "node-a", true, true),
                ("10.244.0.1", "node-a", true, true),
            ],
        ));
        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        let front = desired.fronts.values().next().expect("one front");
        assert!(
            front.prefer_local,
            "trafficDistribution is read from the Service spec"
        );
        assert_eq!(front.local_count(), 2);
    }

    #[test]
    fn service_spec_session_affinity_reaches_the_published_front() {
        let mut state = WatchState::default();
        state.apply_service_event(&policy_service(
            "sticky",
            serde_json::json!({"sessionAffinity": "ClientIP"}),
        ));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.mark_fully_listed();
        state.apply_endpoint_slice_event(&policy_slice(
            "sticky",
            &[("10.244.0.9", "node-a", true, true)],
        ));
        let desired = state.desired(&node(Ipv4Addr::new(10, 0, 0, 5)));
        let front = desired.fronts.values().next().expect("one front");
        assert_eq!(
            front.flags,
            beep_common::FRONT_FLAG_CLIENT_IP_AFFINITY,
            "sessionAffinity is read from the Service spec; ignoring it breaks sticky sessions"
        );
    }

    fn desired_for_source_ranges(ranges: Option<Value>) -> (DesiredEntries, Vec<Notice>) {
        let mut state = WatchState::default();
        let fields = match ranges {
            Some(r) => serde_json::json!({"loadBalancerSourceRanges": r}),
            None => serde_json::json!({}),
        };
        state.apply_service_event(&policy_service("restricted", fields));
        state.apply_node_event(&serde_json::json!({
            "type": "ADDED",
            "object": {
                "metadata": {"name": "node-a"},
                "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
            },
        }));
        state.mark_fully_listed();
        state.apply_endpoint_slice_event(&policy_slice(
            "restricted",
            &[("10.244.0.9", "node-a", true, true)],
        ));
        let key = ServiceKey {
            namespace: "default".into(),
            name: "restricted".into(),
        };
        let notices = state.notices(&key);
        (state.desired(&node(Ipv4Addr::new(10, 0, 0, 5))), notices)
    }

    #[test]
    fn load_balancer_source_ranges_reach_the_front_flag_and_the_trie_rows() {
        let (desired, notices) =
            desired_for_source_ranges(Some(serde_json::json!(["192.0.2.0/24", "198.51.100.7/32"])));
        let front = desired.fronts.values().next().expect("one front");
        assert_eq!(
            front.flags & beep_common::FRONT_FLAG_SOURCE_RANGES,
            beep_common::FRONT_FLAG_SOURCE_RANGES,
            "ignoring the field leaves the front open to every client"
        );
        assert_eq!(desired.source_ranges.len(), 2);
        assert!(notices.is_empty(), "valid ranges raise no condition");
    }

    #[test]
    fn unset_or_empty_source_ranges_leave_the_front_unrestricted() {
        for ranges in [None, Some(serde_json::json!([]))] {
            let (desired, _) = desired_for_source_ranges(ranges);
            let front = desired.fronts.values().next().expect("one front");
            assert_eq!(front.flags & beep_common::FRONT_FLAG_SOURCE_RANGES, 0);
            assert!(desired.source_ranges.is_empty());
        }
    }

    #[test]
    fn an_invalid_source_range_restricts_the_front_to_nobody_and_raises_a_condition() {
        let (desired, notices) =
            desired_for_source_ranges(Some(serde_json::json!(["192.0.2.0/24", "not-a-cidr"])));
        let front = desired.fronts.values().next().expect("one front");
        assert_ne!(
            front.flags & beep_common::FRONT_FLAG_SOURCE_RANGES,
            0,
            "an invalid list must not fall back to an open front"
        );
        assert!(
            desired.source_ranges.is_empty(),
            "no row may admit a client while an entry is invalid"
        );
        let notice = notices
            .iter()
            .find(|n| n.type_ == crate::status::SOURCE_RANGES_CONDITION_TYPE)
            .expect("an invalid entry must be reported on the Service");
        assert!(notice.message.contains("not-a-cidr"), "{}", notice.message);
    }

    fn svc_with_type_and_ingress(service_type: &str, ingress: &[&str]) -> Value {
        let ingress: Vec<Value> = ingress
            .iter()
            .map(|ip| serde_json::json!({"ip": ip}))
            .collect();
        serde_json::json!({
            "metadata": {"namespace": "default", "name": "web"},
            "spec": {"type": service_type, "ports": [{"port": 80}], "ipFamilies": ["IPv4"]},
            "status": {"loadBalancer": {"ingress": ingress}},
        })
    }

    // A Service edited LoadBalancer -> ClusterIP stops forwarding; if beep
    // doesn't withdraw its ingress, the Service keeps advertising an address
    // that no longer answers.
    #[test]
    fn service_that_left_load_balancer_with_ingress_is_flagged_for_clearing() {
        let key = ServiceKey {
            namespace: "default".into(),
            name: "web".into(),
        };
        for service_type in ["ClusterIP", "NodePort", "ExternalName"] {
            let event = serde_json::json!({
                "type": "MODIFIED",
                "object": svc_with_type_and_ingress(service_type, &["10.0.0.5"]),
            });
            assert_eq!(
                stale_ingress_key(&event),
                Some(key.clone()),
                "a {service_type} Service still carrying a beep ingress must be cleared"
            );
        }
    }

    // A Service that lost its ingress but kept the timeout condition would
    // otherwise advertise a warning for a Service beep no longer fronts.
    #[test]
    fn non_load_balancer_service_with_only_the_timeout_condition_is_flagged_for_clearing() {
        let mut obj = svc_with_type_and_ingress("ClusterIP", &[]);
        obj["status"]["conditions"] = serde_json::json!([
            {"type": "Other", "status": "True"},
            {"type": crate::status::AFFINITY_CONDITION_TYPE, "status": "True"},
        ]);
        let event = serde_json::json!({"type": "MODIFIED", "object": obj});
        assert!(
            stale_ingress_key(&event).is_some(),
            "the condition must be cleared even when status.loadBalancer.ingress is empty"
        );
    }

    // Clearing a Service that never had an ingress, still is a LoadBalancer,
    // or was deleted would be a pointless (or wrong) API write per event.
    #[test]
    fn services_with_nothing_stale_are_not_flagged_for_clearing() {
        let modified = |obj: Value| serde_json::json!({"type": "MODIFIED", "object": obj});
        assert_eq!(
            stale_ingress_key(&modified(svc_with_type_and_ingress("ClusterIP", &[]))),
            None,
            "a ClusterIP Service with no ingress has nothing to clear"
        );
        assert_eq!(
            stale_ingress_key(&modified(svc_with_type_and_ingress(
                "LoadBalancer",
                &["10.0.0.5"]
            ))),
            None,
            "a LoadBalancer Service's ingress is live and must be kept"
        );
        assert_eq!(
            stale_ingress_key(&serde_json::json!({
                "type": "DELETED",
                "object": svc_with_type_and_ingress("ClusterIP", &["10.0.0.5"]),
            })),
            None,
            "a deleted Service has no status left to patch"
        );
    }

    // A Service retyped while the controller was down only shows up in the
    // relist; without this the stale ingress would survive every restart.
    #[test]
    fn relist_flags_services_that_changed_type_while_controller_was_down() {
        let mut stale = svc_with_type_and_ingress("ClusterIP", &["10.0.0.5"]);
        stale["metadata"]["name"] = "old".into();
        let items = [
            stale,
            svc_with_type_and_ingress("LoadBalancer", &["10.0.0.5"]),
        ];
        assert_eq!(
            stale_ingress_keys(&items),
            vec![ServiceKey {
                namespace: "default".into(),
                name: "old".into()
            }]
        );
    }

    fn svc_a() -> ServiceKey {
        ServiceKey {
            namespace: "default".into(),
            name: "svc-a".into(),
        }
    }

    // An SCTP port is not fronted; without a notice the user sees a Service
    // with an ingress address that never answers on that port.
    #[test]
    fn sctp_port_is_reported_instead_of_silently_dropped() {
        let mut obj = svc_obj("svc-a");
        obj["spec"]["ports"] = serde_json::json!([
            {"port": 80, "protocol": "TCP"},
            {"port": 9999, "protocol": "SCTP"},
        ]);
        let mut state = WatchState::default();
        state.replace_services(&[obj]).unwrap();
        let notices = state.notices(&svc_a());
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].type_, crate::status::UNSUPPORTED_CONDITION_TYPE);
        assert!(
            notices[0].message.contains("9999/SCTP") && !notices[0].message.contains("80/TCP"),
            "only the dropped port is named: {}",
            notices[0].message
        );
    }

    // Selector-less (external) backends carry no nodeName and are dropped
    // from the dataplane; the Service must say so, and the slice event that
    // introduces them must trigger a republish of the condition.
    #[test]
    fn selector_less_endpoints_are_reported_and_trigger_a_republish() {
        let mut state = WatchState::default();
        state.replace_services(&[svc_obj("svc-a")]).unwrap();
        assert!(state.notices(&svc_a()).is_empty());
        let mut slice = slice_obj("s1", &[]);
        slice["endpoints"] = serde_json::json!([{"addresses": ["192.0.2.7"]}]);
        let republish = state.apply_endpoint_slice_event(&added(&slice));
        assert_eq!(
            republish,
            Some(svc_a()),
            "the condition changed, so the Service's status must be rewritten"
        );
        let notices = state.notices(&svc_a());
        assert!(notices[0]
            .message
            .contains("1 endpoint(s) have no nodeName"));
        slice["endpoints"] = serde_json::json!([]);
        assert_eq!(
            state.apply_endpoint_slice_event(&added(&slice)),
            Some(svc_a()),
            "removing them must clear the condition"
        );
        assert!(state.notices(&svc_a()).is_empty());
    }

    fn lb_svc(name: &str, created: &str, port: u16) -> Value {
        let mut s = svc_obj(name);
        s["metadata"]["creationTimestamp"] = created.into();
        s["spec"]["ports"][0]["port"] = port.into();
        s
    }

    fn svc_slice(svc: &str, pod: &str) -> Value {
        let mut s = slice_obj(&format!("{svc}-s"), &[(pod, "node-a")]);
        s["metadata"]["labels"]["kubernetes.io/service-name"] = svc.into();
        s
    }

    fn key_of(name: &str) -> ServiceKey {
        ServiceKey {
            namespace: "default".into(),
            name: name.into(),
        }
    }

    fn state_with(reserved: Vec<u16>, services: &[Value], slices: &[Value]) -> WatchState {
        let mut state = WatchState::for_node("node-a".into(), reserved);
        state.replace_services(services).unwrap();
        state
            .replace_nodes(&[node_obj("node-a", "10.0.0.5")], IpAddr::V4(SELF_IP))
            .unwrap();
        state.replace_endpoint_slices(slices).unwrap();
        state
    }

    fn front_pods(state: &WatchState) -> HashSet<[u8; 16]> {
        state
            .desired(&node(SELF_IP))
            .fronts
            .values()
            .flat_map(|f| f.endpoints.iter())
            .map(|e| e.backend.pod_ip)
            .collect()
    }

    fn published(state: &WatchState, name: &str) -> bool {
        !state
            .ips_to_publish(&key_of(name), IpAddr::V4(SELF_IP))
            .is_empty()
    }

    // The oldest Service must keep the port whatever order the apiserver
    // lists Services in and whatever their names sort as; otherwise a newly
    // created Service takes over a live Service's traffic, and different
    // nodes could disagree.
    #[test]
    fn second_service_on_same_port_never_steals_the_oldest_services_front() {
        let old = lb_svc("zeta", "2026-01-01T00:00:00Z", 80);
        let new = lb_svc("alpha", "2026-06-01T00:00:00Z", 80);
        let slices = [
            svc_slice("zeta", "10.244.1.1"),
            svc_slice("alpha", "10.244.1.2"),
        ];
        for services in [[&old, &new], [&new, &old]] {
            let services: Vec<Value> = services.into_iter().cloned().collect();
            let state = state_with(Vec::new(), &services, &slices);
            assert_eq!(
                front_pods(&state),
                HashSet::from([pod_wire(1)]),
                "the front must belong to the older Service regardless of list order"
            );
            assert!(published(&state, "zeta"));
            assert!(
                !published(&state, "alpha"),
                "the loser must not advertise an address that forwards to another Service"
            );
            assert!(state.notices(&key_of("zeta")).is_empty());
            let loser = state.notices(&key_of("alpha"));
            assert_eq!(loser.len(), 1);
            assert_eq!(loser[0].type_, crate::status::PORT_CONDITION_TYPE);
            assert!(
                loser[0].message.contains("80/TCP"),
                "the condition names the port: {}",
                loser[0].message
            );
        }
    }

    // The loser's condition and Event are readable by its own namespace's
    // users; naming the owner would reveal another tenant's Service to a
    // principal who cannot read it.
    #[test]
    fn port_notice_does_not_name_another_namespaces_service() {
        let old = lb_svc("secret-old", "2026-01-01T00:00:00Z", 80);
        let mut new = lb_svc("new", "2026-06-01T00:00:00Z", 80);
        new["metadata"]["namespace"] = "ns-b".into();
        let state = state_with(Vec::new(), &[old, new], &[]);
        let loser = state.notices(&ServiceKey {
            namespace: "ns-b".into(),
            name: "new".into(),
        });
        assert_eq!(loser.len(), 1, "the younger Service must be told it lost");
        let msg = &loser[0].message;
        assert!(msg.contains("80/TCP"), "{msg}");
        assert!(
            !msg.contains("default") && !msg.contains("secret-old"),
            "the message leaks the owner's namespace/name: {msg}"
        );
    }

    // Identical timestamps (one-second resolution) must still resolve the
    // same way on every node.
    #[test]
    fn equal_creation_timestamps_resolve_by_namespace_and_name() {
        let a = lb_svc("a", "2026-01-01T00:00:00Z", 80);
        let b = lb_svc("b", "2026-01-01T00:00:00Z", 80);
        let slices = [svc_slice("a", "10.244.1.1"), svc_slice("b", "10.244.1.2")];
        for services in [[&a, &b], [&b, &a]] {
            let services: Vec<Value> = services.into_iter().cloned().collect();
            let state = state_with(Vec::new(), &services, &slices);
            assert_eq!(front_pods(&state), HashSet::from([pod_wire(1)]));
        }
    }

    // Same number on different protocols are different fronts, so they must
    // not be treated as a clash.
    #[test]
    fn same_port_number_on_different_protocols_does_not_clash() {
        let tcp = lb_svc("tcp", "2026-01-01T00:00:00Z", 53);
        let mut udp = lb_svc("udp", "2026-06-01T00:00:00Z", 53);
        udp["spec"]["ports"][0]["protocol"] = "UDP".into();
        let slices = [
            svc_slice("tcp", "10.244.1.1"),
            svc_slice("udp", "10.244.1.2"),
        ];
        let state = state_with(Vec::new(), &[tcp, udp], &slices);
        assert_eq!(front_pods(&state).len(), 2);
        assert!(published(&state, "tcp") && published(&state, "udp"));
    }

    // A front on a node address shadows the host's own listener; fronting
    // sshd's port would lock operators out of the node.
    #[test]
    fn reserved_port_is_never_fronted_or_published() {
        let ssh = lb_svc("ssh", "2026-01-01T00:00:00Z", 22);
        let web = lb_svc("web", "2026-01-01T00:00:00Z", 80);
        let slices = [
            svc_slice("ssh", "10.244.1.1"),
            svc_slice("web", "10.244.1.2"),
        ];
        let state = state_with(vec![22, 6443], &[ssh.clone(), web.clone()], &slices);
        assert_eq!(front_pods(&state), HashSet::from([pod_wire(2)]));
        assert!(!published(&state, "ssh"));
        assert!(published(&state, "web"));
        let notices = state.notices(&key_of("ssh"));
        assert!(notices[0].message.contains("22/TCP") && notices[0].message.contains("reserved"));
        let open = state_with(Vec::new(), &[ssh, web], &slices);
        assert_eq!(
            front_pods(&open).len(),
            2,
            "an empty deny list must allow every port"
        );
    }

    // Chosen behaviour: a clashing port loses alone. The Service's other
    // ports stay fronted and its address stays published, since ingress is
    // per address, not per port.
    #[test]
    fn only_the_clashing_port_of_a_multi_port_service_is_dropped() {
        let old = lb_svc("old", "2026-01-01T00:00:00Z", 80);
        let mut multi = lb_svc("multi", "2026-06-01T00:00:00Z", 80);
        multi["spec"]["ports"] = serde_json::json!([
            {"name": "http", "port": 80, "protocol": "TCP"},
            {"name": "admin", "port": 9000, "protocol": "TCP"},
        ]);
        let mut multi_slice = svc_slice("multi", "10.244.1.2");
        multi_slice["ports"] = serde_json::json!([
            {"name": "http", "port": 8080, "protocol": "TCP"},
            {"name": "admin", "port": 9100, "protocol": "TCP"},
        ]);
        let slices = [svc_slice("old", "10.244.1.1"), multi_slice];
        let state = state_with(Vec::new(), &[old, multi], &slices);
        let ports: HashSet<u16> = state
            .desired(&node(SELF_IP))
            .fronts
            .keys()
            .map(|k| u16::from_be(k.front_port))
            .collect();
        assert_eq!(ports, HashSet::from([80, 9000]));
        assert!(published(&state, "multi"));
        let notices = state.notices(&key_of("multi"));
        assert!(notices[0].message.contains("80/TCP") && !notices[0].message.contains("9000"));
    }

    // When the owner goes away the loser must be told, or it stays
    // unpublished and unfronted until some unrelated event touches it.
    #[test]
    fn deleting_the_owning_service_promotes_the_loser_and_flags_it_for_republish() {
        let old = lb_svc("old", "2026-01-01T00:00:00Z", 80);
        let new = lb_svc("new", "2026-06-01T00:00:00Z", 80);
        let slices = [
            svc_slice("old", "10.244.1.1"),
            svc_slice("new", "10.244.1.2"),
        ];
        let mut state = state_with(Vec::new(), &[old.clone(), new], &slices);
        assert!(!published(&state, "new"));
        let before = state.port_owners();
        state.apply_service_event(&serde_json::json!({"type": "DELETED", "object": old}));
        assert_eq!(
            state.services_with_changed_ports(&before),
            vec![key_of("new")]
        );
        assert!(published(&state, "new"));
        assert!(state.notices(&key_of("new")).is_empty());
        assert_eq!(front_pods(&state), HashSet::from([pod_wire(2)]));
    }

    // Characterises the accepted hostNetwork exposure: a hand-written slice
    // whose address is a node's own IP is fronted on any target port, the
    // reserved list (front ports only) does not stop it, and nothing marks it
    // as a non-hostNetwork author claim. A fix must flip this on purpose.
    #[test]
    fn slice_naming_a_node_ip_fronts_a_reserved_host_port_as_a_hostnetwork_backend() {
        let mut slice = svc_slice("evil", "10.0.0.5");
        slice["ports"] = serde_json::json!([{"port": 10250, "protocol": "TCP"}]);
        let state = state_with(
            vec![22, 6443, 10250],
            &[lb_svc("evil", "2026-01-01T00:00:00Z", 8080)],
            &[slice],
        );

        let desired = state.desired(&node(SELF_IP));

        let node_ip = wire_ip_v6(IpAddr::V4(SELF_IP));
        assert!(
            published(&state, "evil"),
            "the front port 8080 is not reserved, so the Service is fronted"
        );
        assert_eq!(
            desired.pod_targets,
            HashSet::from([node_ip]),
            "the node's own IP is admitted into POD_TARGETS from an author-written slice"
        );
        let ports: HashSet<u16> = desired
            .fronts
            .values()
            .flat_map(|f| f.endpoints.iter())
            .map(|e| e.target_port.to_be())
            .collect();
        assert_eq!(
            ports,
            HashSet::from([10250]),
            "the reserved list guards front ports only, so kubelet's port is a valid target"
        );
        assert!(desired.rejected.is_empty());
    }
}
