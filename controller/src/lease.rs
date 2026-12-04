//! Per-node liveness for `status.loadBalancer.ingress`. Each controller renews
//! one `coordination.k8s.io/v1` Lease (`beep-node-<node>`) carrying its node's
//! addresses; every controller prunes ingress entries whose address has no
//! live Lease, so a node whose beep pod died stops receiving new connections
//! even though nothing was left running to remove its own entry.
//!
//! Liveness is judged by observation, as leader election does: a Lease is
//! live while its `renewTime` keeps changing as seen by THIS process's
//! monotonic clock. Wall-clock skew between nodes therefore cannot expire a
//! healthy node or keep a dead one.
//!
//! Timing mirrors Kubernetes node leases: 40 s duration, 10 s renew; four
//! missed renewals are tolerated before a healthy node is dropped. The
//! worst-case time for a lost node to leave ingress is `max_prune_latency`:
//! a controller that is told to stop (SIGTERM) first publishes an empty
//! address set in its Lease, so peers prune it within two prune passes; one
//! that dies silently is pruned after its Lease expires plus the same two
//! passes, because an address is only pruned once it is unmatched on two
//! consecutive passes (`PruneSuspects`).

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context};
use hyper::{Method, StatusCode};
use politeia::HyperApiClient;
use serde_json::{json, Value};

use crate::event::{NodeCondition, NodeEvents, LEASE_FAILURES_BEFORE_EVENT};

pub const LEASE_DURATION: Duration = Duration::from_secs(40);
pub const LEASE_RENEW: Duration = Duration::from_secs(10);
/// Upper bound of the random delay added to each prune interval so
/// controllers started together do not all prune at the same instant.
pub const PRUNE_JITTER_MAX: Duration = Duration::from_secs(5);

/// Longest the SIGTERM withdraw may run; well under the pod's
/// `terminationGracePeriodSeconds`.
const WITHDRAW_TIMEOUT: Duration = Duration::from_secs(5);

/// Deadline for each Lease request. Unlike an outer `tokio::time::timeout`,
/// politeia evicts the request's connection when this fires, so the retry
/// dials fresh instead of waiting for keepalive to notice a blackholed one.
const LEASE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest gap between two prune passes of one controller.
pub const PRUNE_INTERVAL_MAX: Duration =
    Duration::from_secs(LEASE_RENEW.as_secs() + PRUNE_JITTER_MAX.as_secs());

/// Upper bound on how long a lost node's address stays in
/// `status.loadBalancer.ingress`, measured from its last Lease write.
/// `graceful`: the node's controller withdrew its addresses on shutdown (one
/// pass sees them unmatched, the next prunes). Otherwise: the last
/// observed renewal can be one pass old, the Lease then needs `LEASE_DURATION`
/// to expire, a pass must notice, and a second must confirm.
///
/// Both figures assume the pruning controller has run for at least
/// `LEASE_DURATION` (`warmed_up`). A controller that started `T` seconds
/// before a node's graceful withdraw prunes it at most `max(30, 70 - T)` s
/// after the withdraw, i.e. no later than `LEASE_DURATION + 2 * pass` after
/// its own start. A silently dead node is pruned within the non-graceful
/// figure of its last write, or of the pruning controller's start if later:
/// a controller that started after the death stamps the dead Lease at its first
/// pass (up to one pass after its start), so the expiry clock and both passes
/// follow from there. That figure is tight, and the warm-up never adds to it
/// because the expiry already outlasts it.
pub const fn max_prune_latency(graceful: bool) -> Duration {
    let pass = PRUNE_INTERVAL_MAX.as_secs();
    if graceful {
        Duration::from_secs(2 * pass)
    } else {
        Duration::from_secs(LEASE_DURATION.as_secs() + 3 * pass)
    }
}

const NAME_PREFIX: &str = "beep-node-";
const LABEL_SELECTOR: &str = "app.kubernetes.io%2Fcomponent%3Dnode-lease";
const IPS_ANNOTATION: &str = "beep.litehop.io/node-ips";

pub fn lease_name(node: &str) -> String {
    format!("{NAME_PREFIX}{node}")
}

/// RFC 3339 with microseconds, the apiserver's `MicroTime` format.
pub fn micro_time(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (hour, minute, second) = ((secs % 86400) / 3600, (secs % 3600) / 60, secs % 60);
    // Days since epoch to civil date (Hinnant's algorithm).
    let z = (secs / 86400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:06}Z",
        d.subsec_micros()
    )
}

fn lease_body(namespace: &str, node: &str, ips: &[IpAddr], renew_time: &str) -> Value {
    let ips: Vec<String> = ips.iter().map(IpAddr::to_string).collect();
    json!({
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {
            "name": lease_name(node),
            "namespace": namespace,
            "labels": {"app.kubernetes.io/component": "node-lease"},
            "annotations": {IPS_ANNOTATION: ips.join(",")},
        },
        "spec": {
            "holderIdentity": node,
            "leaseDurationSeconds": LEASE_DURATION.as_secs(),
            "renewTime": renew_time,
        },
    })
}

/// Writes this node's Lease with a fresh `renewTime`, creating it if absent.
/// An update must carry the live `resourceVersion`, so it is read first.
pub async fn renew_lease(
    client: &HyperApiClient,
    namespace: &str,
    node: &str,
    ips: &[IpAddr],
) -> anyhow::Result<()> {
    let collection = format!("/apis/coordination.k8s.io/v1/namespaces/{namespace}/leases");
    let item = format!("{collection}/{}", lease_name(node));
    let mut body = lease_body(namespace, node, ips, &micro_time(SystemTime::now()));
    let (status, current) = client
        .request_with_timeout(Method::GET, &item, None, LEASE_REQUEST_TIMEOUT)
        .await
        .with_context(|| format!("GET {item}"))?;
    if status == StatusCode::NOT_FOUND {
        let (status, _) = client
            .request_with_timeout(
                Method::POST,
                &collection,
                Some(body.to_string()),
                LEASE_REQUEST_TIMEOUT,
            )
            .await
            .with_context(|| format!("POST {collection}"))?;
        if !status.is_success() {
            bail!("POST {collection} returned HTTP {status}");
        }
        return Ok(());
    }
    if !status.is_success() {
        bail!("GET {item} returned HTTP {status}");
    }
    let current: Value = serde_json::from_str(&current).context("parse Lease GET response")?;
    body["metadata"]["resourceVersion"] = current["metadata"]["resourceVersion"].clone();
    let (status, _) = client
        .request_with_timeout(
            Method::PUT,
            &item,
            Some(body.to_string()),
            LEASE_REQUEST_TIMEOUT,
        )
        .await
        .with_context(|| format!("PUT {item}"))?;
    if !status.is_success() {
        bail!("PUT {item} returned HTTP {status}");
    }
    Ok(())
}

/// How often `run_lease_loop` re-checks `lease_ips` while it yields `None`.
const LEASE_IPS_POLL: Duration = Duration::from_secs(1);

/// Pause after a failed renewal. Each failed attempt can take two request
/// timeouts (GET and PUT), so waiting a full `LEASE_RENEW` would let two
/// failures in a row consume `LEASE_DURATION`.
const LEASE_RETRY: Duration = Duration::from_secs(2);

/// Renews this node's Lease every `LEASE_RENEW`. The first renew runs as soon
/// as `lease_ips` yields an address set (after the initial Node LIST), so the
/// Lease exists before peers' warm-up ends and never carries a partial set.
pub async fn run_lease_loop(
    client: &HyperApiClient,
    mut lease_ips: impl FnMut() -> Option<Vec<IpAddr>>,
    namespace: &str,
    node_name: &str,
    events: &NodeEvents,
) -> anyhow::Result<()> {
    let mut consecutive_failures = 0u32;
    loop {
        let Some(ips) = lease_ips() else {
            tokio::time::sleep(LEASE_IPS_POLL).await;
            continue;
        };
        let pause = match renew_lease(client, namespace, node_name, &ips).await {
            Ok(()) => {
                consecutive_failures = 0;
                events.observe(NodeCondition::LeaseUnavailable, "", None);
                LEASE_RENEW
            }
            Err(e) => {
                eprintln!("controller: WARN renewing node Lease failed (will retry): {e:#}");
                consecutive_failures += 1;
                if consecutive_failures >= LEASE_FAILURES_BEFORE_EVENT {
                    events.observe(
                        NodeCondition::LeaseUnavailable,
                        "",
                        Some(&format!(
                            "renewing node Lease {} in {namespace} failed {consecutive_failures} \
                             times in a row: {e:#}. Peers will drop this node's addresses when the \
                             Lease expires.",
                            lease_name(node_name)
                        )),
                    );
                }
                LEASE_RETRY
            }
        };
        tokio::time::sleep(pause).await;
    }
}

/// Publishes an empty address set in this node's Lease so peers drop the
/// node's addresses from ingress without waiting for the Lease to expire.
/// For a controller that is about to stop; a restarted one re-publishes.
/// Bounded by `WITHDRAW_TIMEOUT` so a hung apiserver cannot hold up exit until
/// the kubelet's SIGKILL.
pub async fn withdraw_lease(
    client: &HyperApiClient,
    namespace: &str,
    node: &str,
) -> anyhow::Result<()> {
    bounded_withdraw(renew_lease(client, namespace, node, &[])).await
}

async fn bounded_withdraw(
    write: impl std::future::Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    tokio::time::timeout(WITHDRAW_TIMEOUT, write)
        .await
        .context("withdrawing node Lease timed out")?
}

/// One node Lease as listed from the apiserver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedLease {
    pub name: String,
    pub renew_time: String,
    pub ips: Vec<String>,
}

pub fn parse_lease_list(body: &str) -> anyhow::Result<Vec<ListedLease>> {
    let list: Value = serde_json::from_str(body).context("parse Lease list response")?;
    let items = list["items"].as_array().cloned().unwrap_or_default();
    Ok(items
        .iter()
        .filter_map(|item| {
            let name = item["metadata"]["name"].as_str()?;
            let renew_time = item["spec"]["renewTime"].as_str()?;
            let ips = item["metadata"]["annotations"][IPS_ANNOTATION]
                .as_str()
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            Some(ListedLease {
                name: name.to_owned(),
                renew_time: renew_time.to_owned(),
                ips,
            })
        })
        .collect())
}

pub async fn list_leases(
    client: &HyperApiClient,
    namespace: &str,
) -> anyhow::Result<Vec<ListedLease>> {
    let path = format!(
        "/apis/coordination.k8s.io/v1/namespaces/{namespace}/leases?labelSelector={LABEL_SELECTOR}"
    );
    let (status, body) = client
        .request(Method::GET, &path, None)
        .await
        .with_context(|| format!("GET {path}"))?;
    if !status.is_success() {
        bail!("GET {path} returned HTTP {status}");
    }
    parse_lease_list(&body)
}

/// A Lease as last seen by this process: `changed_at` is when its
/// `renewTime` last differed from the previous observation.
#[derive(Debug, Clone)]
pub struct ObservedLease {
    renew_time: String,
    pub ips: Vec<String>,
    pub changed_at: Instant,
}

impl ObservedLease {
    fn is_live(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.changed_at) < LEASE_DURATION
    }
}

pub struct LeaseTracker {
    started: Instant,
    leases: HashMap<String, ObservedLease>,
}

impl LeaseTracker {
    pub fn new(now: Instant) -> Self {
        Self {
            started: now,
            leases: HashMap::new(),
        }
    }

    /// Records a full Lease listing: a Lease absent from it is forgotten, an
    /// unchanged `renewTime` keeps its old `changed_at`.
    pub fn observe(&mut self, listed: Vec<ListedLease>, now: Instant) {
        let mut previous = std::mem::take(&mut self.leases);
        for lease in listed {
            let changed_at = match previous.remove(&lease.name) {
                Some(old) if old.renew_time == lease.renew_time => old.changed_at,
                _ => now,
            };
            self.leases.insert(
                lease.name,
                ObservedLease {
                    renew_time: lease.renew_time,
                    ips: lease.ips,
                    changed_at,
                },
            );
        }
    }

    pub fn leases(&self) -> &HashMap<String, ObservedLease> {
        &self.leases
    }

    pub fn is_live(&self, lease_name: &str, now: Instant) -> bool {
        self.leases.get(lease_name).is_some_and(|l| l.is_live(now))
    }

    /// A process that just started has not watched long enough to call a
    /// missing or silent Lease dead: every live node needs a full
    /// `LEASE_DURATION` of renewals to show up as changing.
    pub fn warmed_up(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started) >= LEASE_DURATION
    }
}

/// Whether this process may prune at all: it must have observed leases for a
/// full duration and see its own Lease renewing. If the Lease path is broken
/// (e.g. RBAC) every node would otherwise look dead.
pub fn may_prune(tracker: &LeaseTracker, own_lease: &str, now: Instant) -> bool {
    tracker.warmed_up(now) && tracker.is_live(own_lease, now)
}

/// Drops every ingress entry whose address is not carried by a live Lease --
/// an expired Lease and a missing one are both a node whose beep is not
/// running. Entries without an `ip` (hostname-only) are not beep's and stay.
/// `None` when nothing needs pruning, so the caller skips the PATCH.
pub fn pruned_ingress(
    existing: &[Value],
    leases: &HashMap<String, ObservedLease>,
    now: Instant,
) -> Option<Vec<Value>> {
    let kept: Vec<Value> = existing
        .iter()
        .filter(|entry| {
            entry["ip"]
                .as_str()
                .is_none_or(|ip| is_live_ip(leases, now, ip))
        })
        .cloned()
        .collect();
    (kept.len() != existing.len()).then_some(kept)
}

fn is_live_ip(leases: &HashMap<String, ObservedLease>, now: Instant, ip: &str) -> bool {
    leases
        .values()
        .any(|l| l.is_live(now) && l.ips.iter().any(|i| i == ip))
}

/// The Services a prune pass must GET: those whose last observed ingress names
/// an address no live Lease carries. A Service whose cached ingress is all live
/// needs no request; if the cache lags the apiserver, the event that catches it
/// up makes the next pass visit it.
pub fn services_to_prune<K>(
    published: impl IntoIterator<Item = (K, Vec<String>)>,
    leases: &HashMap<String, ObservedLease>,
    now: Instant,
) -> Vec<K> {
    published
        .into_iter()
        .filter(|(_, ips)| ips.iter().any(|ip| !is_live_ip(leases, now, ip)))
        .map(|(key, _)| key)
        .collect()
}

/// Addresses found without a live Lease on the previous prune pass. A node's
/// Lease annotation can lag its published address by up to one renew, so an
/// address is only pruned once it is unmatched on two consecutive passes.
#[derive(Debug, Default)]
pub struct PruneSuspects {
    previous: HashSet<String>,
    current: HashSet<String>,
}

impl PruneSuspects {
    /// Ends a pass: this pass's unmatched addresses become the suspects the
    /// next pass may prune.
    pub fn end_pass(&mut self) {
        self.previous = std::mem::take(&mut self.current);
    }

    /// Forgets all suspicion, e.g. when a pass was skipped: the next pass must
    /// not treat a stale sighting as the first of two.
    pub fn reset(&mut self) {
        self.previous.clear();
        self.current.clear();
    }
}

/// `pruned_ingress` that only drops an address already unmatched on the
/// previous pass (see `PruneSuspects`). Call `end_pass` after covering every
/// Service.
pub fn confirmed_pruned_ingress(
    existing: &[Value],
    leases: &HashMap<String, ObservedLease>,
    now: Instant,
    suspects: &mut PruneSuspects,
) -> Option<Vec<Value>> {
    let kept: Vec<Value> = existing
        .iter()
        .filter(|entry| {
            let Some(ip) = entry["ip"].as_str() else {
                return true;
            };
            if is_live_ip(leases, now, ip) {
                return true;
            }
            suspects.current.insert(ip.to_owned());
            !suspects.previous.contains(ip)
        })
        .cloned()
        .collect();
    (kept.len() != existing.len()).then_some(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(name: &str, renew: &str, ips: &[&str]) -> ListedLease {
        ListedLease {
            name: name.to_owned(),
            renew_time: renew.to_owned(),
            ips: ips.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn tracker_with(base: Instant, leases: Vec<ListedLease>) -> LeaseTracker {
        let mut t = LeaseTracker::new(base);
        t.observe(leases, base);
        t
    }

    fn ingress(ips: &[&str]) -> Vec<Value> {
        ips.iter().map(|ip| json!({"ip": ip})).collect()
    }

    // The point of the feature: a node whose beep stopped renewing must stop
    // being advertised, or clients keep sending ~1/N of new connections to it.
    #[test]
    fn expired_lease_removes_the_dead_nodes_entry_so_clients_stop_hitting_it() {
        let base = Instant::now();
        let t = tracker_with(
            base,
            vec![
                listed("beep-node-a", "t0", &["10.0.0.1"]),
                listed("beep-node-b", "t0", &["10.0.0.2"]),
            ],
        );
        let now = base + LEASE_DURATION + Duration::from_secs(1);
        let pruned = pruned_ingress(&ingress(&["10.0.0.1", "10.0.0.2"]), t.leases(), now);
        assert_eq!(pruned, Some(vec![])); // both silent for > duration
    }

    // Every prune pass on every node used to GET every LoadBalancer Service even
    // when all nodes were live (S x N GETs per pass cluster-wide). Only a
    // Service whose ingress names a dead node's address needs a request, and a
    // Service that gains such an address (event arrives later) is picked up
    // by the next pass.
    #[test]
    fn prune_pass_visits_only_services_naming_a_dead_nodes_address() {
        let base = Instant::now();
        let t = tracker_with(
            base,
            vec![
                listed("beep-node-a", "t0", &["10.0.0.1"]),
                listed("beep-node-b", "t0", &["10.0.0.2"]),
            ],
        );
        let now = base + Duration::from_secs(1);
        let cache = |svc_b: &[&str]| {
            vec![
                ("svc-a", vec!["10.0.0.1".to_owned(), "10.0.0.2".to_owned()]),
                ("svc-b", svc_b.iter().map(|s| s.to_string()).collect()),
                ("svc-c", vec![]),
            ]
        };
        assert_eq!(
            services_to_prune(cache(&["10.0.0.2"]), t.leases(), now),
            Vec::<&str>::new(),
            "all nodes live: a pass must issue no Service requests"
        );
        assert_eq!(
            services_to_prune(cache(&["10.0.0.2", "10.0.0.9"]), t.leases(), now),
            vec!["svc-b"],
            "a Service whose ingress names an address with no Lease must still be visited"
        );
    }

    // A node renewing on schedule must survive the prune, or every healthy
    // node would flap out of ingress each time any controller prunes.
    #[test]
    fn renewing_lease_keeps_its_entry_and_only_the_silent_node_is_pruned() {
        let base = Instant::now();
        let mut t = tracker_with(
            base,
            vec![
                listed("beep-node-a", "t0", &["10.0.0.1"]),
                listed("beep-node-b", "t0", &["10.0.0.2"]),
            ],
        );
        let later = base + Duration::from_secs(35);
        t.observe(
            vec![
                listed("beep-node-a", "t35", &["10.0.0.1"]),
                listed("beep-node-b", "t0", &["10.0.0.2"]),
            ],
            later,
        );
        let now = later + Duration::from_secs(10);
        assert_eq!(
            pruned_ingress(&ingress(&["10.0.0.1", "10.0.0.2"]), t.leases(), now),
            Some(ingress(&["10.0.0.1"]))
        );
    }

    // An entry with no Lease at all (a node that never ran this version, or
    // whose Lease was deleted) is a node we cannot prove alive.
    #[test]
    fn entry_with_no_lease_is_pruned_because_the_node_cannot_be_proven_alive() {
        let base = Instant::now();
        let t = tracker_with(base, vec![listed("beep-node-a", "t0", &["10.0.0.1"])]);
        assert_eq!(
            pruned_ingress(&ingress(&["10.0.0.1", "10.0.0.9"]), t.leases(), base),
            Some(ingress(&["10.0.0.1"]))
        );
    }

    // The common steady state must be a no-op, or every prune pass would
    // issue a pointless PATCH racing the nodes' own ingress writes.
    #[test]
    fn all_fresh_is_a_noop_so_steady_state_costs_no_write() {
        let base = Instant::now();
        let t = tracker_with(base, vec![listed("beep-node-a", "t0", &["10.0.0.1"])]);
        assert_eq!(
            pruned_ingress(
                &ingress(&["10.0.0.1"]),
                t.leases(),
                base + Duration::from_secs(39)
            ),
            None
        );
    }

    // Exactly LEASE_DURATION without a renewal is expired and one tick less is
    // not: pins the boundary so a healthy node missing one 10 s renew is never
    // dropped, while a dead one cannot linger past the documented bound.
    #[test]
    fn lease_expires_exactly_at_the_duration_boundary() {
        let base = Instant::now();
        let t = tracker_with(base, vec![listed("beep-node-a", "t0", &["10.0.0.1"])]);
        let existing = ingress(&["10.0.0.1"]);
        let just_before = base + LEASE_DURATION - Duration::from_millis(1);
        assert_eq!(pruned_ingress(&existing, t.leases(), just_before), None);
        assert_eq!(
            pruned_ingress(&existing, t.leases(), base + LEASE_DURATION),
            Some(vec![])
        );
    }

    // Liveness is "renewTime changed", never "renewTime is recent": a node
    // whose wall clock is hours off must still count as live while it keeps
    // renewing, or clock skew would drop healthy nodes from ingress.
    #[test]
    fn clock_skewed_node_stays_live_as_long_as_renew_time_keeps_changing() {
        let base = Instant::now();
        let mut t = tracker_with(
            base,
            vec![listed(
                "beep-node-a",
                "1999-01-01T00:00:00.000001Z",
                &["10.0.0.1"],
            )],
        );
        let later = base + Duration::from_secs(30);
        t.observe(
            vec![listed(
                "beep-node-a",
                "1999-01-01T00:00:10.000001Z",
                &["10.0.0.1"],
            )],
            later,
        );
        assert_eq!(
            pruned_ingress(
                &ingress(&["10.0.0.1"]),
                t.leases(),
                later + Duration::from_secs(39)
            ),
            None
        );
    }

    // A Lease that is deleted must be forgotten immediately rather than
    // lingering as live in this process's memory.
    #[test]
    fn deleted_lease_is_forgotten_so_its_node_is_pruned() {
        let base = Instant::now();
        let mut t = tracker_with(base, vec![listed("beep-node-a", "t0", &["10.0.0.1"])]);
        t.observe(vec![], base + Duration::from_secs(1));
        assert!(!t.is_live("beep-node-a", base + Duration::from_secs(1)));
        assert_eq!(
            pruned_ingress(
                &ingress(&["10.0.0.1"]),
                t.leases(),
                base + Duration::from_secs(1)
            ),
            Some(vec![])
        );
    }

    // Hostname-only entries are not written by beep; pruning them would
    // delete another component's status.
    #[test]
    fn entries_without_an_ip_are_never_pruned() {
        let base = Instant::now();
        let t = LeaseTracker::new(base);
        let existing = vec![json!({"hostname": "lb.example.com"})];
        assert_eq!(pruned_ingress(&existing, t.leases(), base), None);
    }

    // A node whose address changed publishes the new IP at once, but its
    // Lease annotation catches up only on the next renew. A single-pass pruner
    // in that window would drop the live node's new address.
    #[test]
    fn new_ip_published_before_lease_catches_up_survives_the_lagging_pass() {
        let base = Instant::now();
        let mut t = tracker_with(base, vec![listed("beep-node-a", "t0", &["10.0.0.1"])]);
        let existing = ingress(&["10.0.0.2"]);
        let now = base + Duration::from_secs(5);
        assert_eq!(
            pruned_ingress(&existing, t.leases(), now),
            Some(vec![]),
            "premise: one-pass pruning does drop the not-yet-annotated new IP"
        );

        let mut suspects = PruneSuspects::default();
        assert_eq!(
            confirmed_pruned_ingress(&existing, t.leases(), now, &mut suspects),
            None,
            "a live node's freshly published IP must not be pruned on first sighting"
        );
        suspects.end_pass();

        t.observe(
            vec![listed("beep-node-a", "t1", &["10.0.0.2"])],
            base + Duration::from_secs(10),
        );
        assert_eq!(
            confirmed_pruned_ingress(
                &existing,
                t.leases(),
                base + Duration::from_secs(10),
                &mut suspects
            ),
            None,
            "once the Lease carries the new IP it stays"
        );
    }

    // The grace must not turn into a leak: a dead node's IP still goes, one
    // pass later.
    #[test]
    fn ip_with_no_live_lease_on_two_consecutive_passes_is_pruned() {
        let base = Instant::now();
        let t = tracker_with(base, vec![listed("beep-node-a", "t0", &["10.0.0.1"])]);
        let existing = ingress(&["10.0.0.1", "10.0.0.9"]);
        let mut suspects = PruneSuspects::default();
        assert_eq!(
            confirmed_pruned_ingress(&existing, t.leases(), base, &mut suspects),
            None
        );
        suspects.end_pass();
        assert_eq!(
            confirmed_pruned_ingress(&existing, t.leases(), base, &mut suspects),
            Some(ingress(&["10.0.0.1"]))
        );
    }

    // A skipped pass (pruning disallowed) means the sighting is stale.
    #[test]
    fn reset_discards_a_stale_first_sighting() {
        let base = Instant::now();
        let t = LeaseTracker::new(base);
        let existing = ingress(&["10.0.0.9"]);
        let mut suspects = PruneSuspects::default();
        let _ = confirmed_pruned_ingress(&existing, t.leases(), base, &mut suspects);
        suspects.end_pass();
        suspects.reset();
        assert_eq!(
            confirmed_pruned_ingress(&existing, t.leases(), base, &mut suspects),
            None
        );
    }

    // A controller that just started has seen no renewals; pruning on that
    // view would evict every healthy peer. Only after a full duration of
    // observation may it judge a silent or missing Lease dead.
    #[test]
    fn fresh_process_does_not_prune_until_it_has_watched_a_full_lease_duration() {
        let base = Instant::now();
        let t = LeaseTracker::new(base);
        assert!(!t.warmed_up(base + LEASE_DURATION - Duration::from_millis(1)));
        assert!(t.warmed_up(base + LEASE_DURATION));
    }

    // Broken Lease RBAC makes our own create/update fail, so our Lease never
    // changes; pruning then would wipe every Service's ingress.
    #[test]
    fn broken_rbac_must_not_wipe_every_services_ingress() {
        let base = Instant::now();
        let mut t = LeaseTracker::new(base);
        t.observe(vec![listed("beep-node-b", "t0", &["10.0.0.2"])], base);
        let later = base + LEASE_DURATION + Duration::from_secs(1);
        t.observe(vec![listed("beep-node-b", "t1", &["10.0.0.2"])], later);
        assert!(t.warmed_up(later));
        assert!(
            !may_prune(&t, "beep-node-a", later),
            "own Lease absent: pruning would evict healthy peers"
        );
    }

    #[test]
    fn fresh_controller_must_not_prune_even_with_its_own_lease_present() {
        let base = Instant::now();
        let t = tracker_with(base, vec![listed("beep-node-a", "t0", &["10.0.0.1"])]);
        assert!(!may_prune(&t, "beep-node-a", base + Duration::from_secs(1)));
    }

    #[test]
    fn warmed_up_controller_with_renewing_own_lease_may_prune() {
        let base = Instant::now();
        let mut t = tracker_with(base, vec![listed("beep-node-a", "t0", &["10.0.0.1"])]);
        let later = base + LEASE_DURATION;
        t.observe(vec![listed("beep-node-a", "t1", &["10.0.0.1"])], later);
        assert!(may_prune(&t, "beep-node-a", later));
    }

    #[test]
    fn micro_time_matches_known_rfc3339_instants() {
        let at = |s: u64, us: u32| UNIX_EPOCH + Duration::new(s, us * 1000);
        assert_eq!(micro_time(at(0, 0)), "1970-01-01T00:00:00.000000Z");
        assert_eq!(
            micro_time(at(951_782_400, 5)),
            "2000-02-29T00:00:00.000005Z"
        );
        assert_eq!(
            micro_time(at(1_700_000_000, 123_456)),
            "2023-11-14T22:13:20.123456Z"
        );
    }

    #[test]
    fn lease_list_yields_name_renew_time_and_ips_and_skips_unrenewed() {
        let body = json!({"items": [
            {"metadata": {"name": "beep-node-a",
                          "annotations": {IPS_ANNOTATION: "10.0.0.1,fd00::1"}},
             "spec": {"renewTime": "t0"}},
            {"metadata": {"name": "beep-node-x"}, "spec": {}},
        ]})
        .to_string();
        assert_eq!(
            parse_lease_list(&body).unwrap(),
            vec![listed("beep-node-a", "t0", &["10.0.0.1", "fd00::1"])]
        );
    }

    // Simulates a peer pruning every `PRUNE_INTERVAL_MAX` (its slowest) at
    // every phase against a node whose last Lease write is at t=100 s, and
    // returns the worst time from that write to the entry leaving ingress.
    fn worst_prune_latency(graceful: bool) -> Duration {
        const LAST_WRITE: u64 = 100;
        let base = Instant::now();
        let mut worst = Duration::ZERO;
        for phase in 0..PRUNE_INTERVAL_MAX.as_secs() {
            let mut tracker = LeaseTracker::new(base);
            let mut suspects = PruneSuspects::default();
            let mut at = LAST_WRITE - 60 + phase;
            loop {
                let renewed = (at / LEASE_RENEW.as_secs() * LEASE_RENEW.as_secs()).min(LAST_WRITE);
                let ips: &[&str] = if graceful && renewed == LAST_WRITE {
                    &[]
                } else {
                    &["10.0.0.1"]
                };
                let now = base + Duration::from_secs(at);
                tracker.observe(
                    vec![listed("beep-node-a", &format!("r{renewed}"), ips)],
                    now,
                );
                let pruned = confirmed_pruned_ingress(
                    &ingress(&["10.0.0.1"]),
                    tracker.leases(),
                    now,
                    &mut suspects,
                );
                suspects.end_pass();
                if pruned.is_some() {
                    worst = worst.max(Duration::from_secs(at - LAST_WRITE));
                    break;
                }
                at += PRUNE_INTERVAL_MAX.as_secs();
                assert!(at < LAST_WRITE + 600, "entry was never pruned");
            }
        }
        worst
    }

    // Like `worst_prune_latency(true)` for a pruning controller that started
    // `uptime` s before the peer's Lease was emptied at t=100 s, observed by
    // `may_prune` exactly as the prune loop does. Passes run every
    // `PRUNE_INTERVAL_MAX`; sweeping the first pass over a full interval covers
    // every phase of that cadence against the empty write and the warm-up gate.
    fn worst_restarted_graceful_latency(uptime: u64) -> Duration {
        const LAST_WRITE: u64 = 100;
        let pass = PRUNE_INTERVAL_MAX.as_secs();
        let base = Instant::now();
        let start = LAST_WRITE - uptime;
        let mut worst = Duration::ZERO;
        for first in LEASE_RENEW.as_secs()..LEASE_RENEW.as_secs() + pass {
            let mut tracker = LeaseTracker::new(base + Duration::from_secs(start));
            let mut suspects = PruneSuspects::default();
            let mut at = start + first;
            loop {
                let renewed = (at / LEASE_RENEW.as_secs() * LEASE_RENEW.as_secs()).min(LAST_WRITE);
                let ips: &[&str] = if renewed == LAST_WRITE {
                    &[]
                } else {
                    &["10.0.0.1"]
                };
                let now = base + Duration::from_secs(at);
                tracker.observe(
                    vec![
                        listed("beep-node-a", &format!("r{renewed}"), ips),
                        listed("beep-node-b", &format!("own{at}"), &["10.0.0.2"]),
                    ],
                    now,
                );
                if may_prune(&tracker, "beep-node-b", now) {
                    let pruned = confirmed_pruned_ingress(
                        &ingress(&["10.0.0.1", "10.0.0.2"]),
                        tracker.leases(),
                        now,
                        &mut suspects,
                    );
                    suspects.end_pass();
                    if at >= LAST_WRITE && pruned.is_some() {
                        worst = worst.max(Duration::from_secs(at - LAST_WRITE));
                        break;
                    }
                } else {
                    suspects.reset();
                }
                at += pass;
                assert!(at < LAST_WRITE + 600, "entry was never pruned");
            }
        }
        worst
    }

    // A controller restarted shortly before a peer is removed cannot prune
    // until it has watched leases for `LEASE_DURATION`; if the documented
    // 30 s were promised unconditionally, a rolling restart followed by a node
    // removal would keep the dead address advertised for up to 70 s. Times are
    // whole seconds, so the true supremum is one second above the worst case
    // measured here.
    #[test]
    fn graceful_prune_after_a_controller_restart_waits_out_the_warm_up() {
        let pass = PRUNE_INTERVAL_MAX.as_secs();
        for uptime in 0..=LEASE_DURATION.as_secs() + 5 {
            let bound = max_prune_latency(true)
                .as_secs()
                .max(LEASE_DURATION.as_secs() + 2 * pass - uptime);
            let worst = worst_restarted_graceful_latency(uptime);
            assert_eq!(
                worst,
                Duration::from_secs(bound - 1),
                "controller up {uptime} s when the peer withdrew: worst prune latency is not \
                 max(30, 70 - uptime): the warm-up gate no longer holds restarted controllers \
                 back, or holds them longer than LEASE_DURATION"
            );
        }
    }

    // Clients keep being sent to a dead node's address until its entry
    // leaves ingress; the documented bound must hold for a node that dies
    // without a word, at the slowest peer prune cadence.
    #[test]
    fn silently_dead_node_leaves_ingress_within_the_documented_bound() {
        let worst = worst_prune_latency(false);
        assert!(
            worst <= max_prune_latency(false),
            "dead node's address lingered {worst:?}, past the documented bound"
        );
        // The last write is first observed up to one pass late, the Lease is
        // noticed expired on the pass after `LEASE_DURATION` elapses, and the
        // confirming pass follows: at least that many whole passes in the
        // worst phase. Without confirmation the worst phase is one pass less.
        let pass = PRUNE_INTERVAL_MAX.as_secs();
        let expiry_passes = LEASE_DURATION.as_secs().div_ceil(pass);
        let floor = Duration::from_secs((expiry_passes + 1) * pass);
        assert!(
            worst >= floor,
            "dead node's address left ingress after {worst:?}, before {floor:?}: the second \
             confirming pass is no longer required, so a Lease annotation lagging its \
             published address by one renew would prune a live node"
        );
    }

    // A node that last wrote its Lease at t=100 s and then goes silent, seen by
    // a peer whose prune loop started `start_offset` s after that write
    // (negative: before it). The first pass is 10..=14 s after the start and
    // consecutive passes are 10, 13 or 14 s apart in every order (13 x 3 = 39 s
    // is the longest run that stays under the 40 s expiry; the live
    // peer "c" renews throughout and must never lose its entry). Returns the
    // worst time from `max(write, start)` to the dead address leaving ingress.
    fn worst_silent_death_latency(start_offset: i64) -> u64 {
        const LAST_WRITE: u64 = 100;
        const PASSES: u32 = 7;
        let pass = PRUNE_INTERVAL_MAX.as_secs();
        let gaps = [LEASE_RENEW.as_secs(), pass - 2, pass - 1];
        let start = LAST_WRITE.checked_add_signed(start_offset).unwrap();
        let reference = LAST_WRITE.max(start);
        let base = Instant::now();
        let expected_ingress = ingress(&["10.0.0.2", "10.0.0.3"]);
        let mut worst = 0;
        for first in LEASE_RENEW.as_secs()..pass {
            for sequence in 0..gaps.len().pow(PASSES) {
                let mut tracker = LeaseTracker::new(base + Duration::from_secs(start));
                let mut suspects = PruneSuspects::default();
                let mut at = start + first;
                let mut digits = sequence;
                let mut pruned_at = None;
                for _ in 0..=PASSES {
                    let renewing = at / LEASE_RENEW.as_secs() * LEASE_RENEW.as_secs();
                    let now = base + Duration::from_secs(at);
                    tracker.observe(
                        vec![
                            listed(
                                "beep-node-a",
                                &format!("r{}", renewing.min(LAST_WRITE)),
                                &["10.0.0.1"],
                            ),
                            listed("beep-node-b", &format!("own{renewing}"), &["10.0.0.2"]),
                            listed("beep-node-c", &format!("c{renewing}"), &["10.0.0.3"]),
                        ],
                        now,
                    );
                    if may_prune(&tracker, "beep-node-b", now) {
                        let pruned = confirmed_pruned_ingress(
                            &ingress(&["10.0.0.1", "10.0.0.2", "10.0.0.3"]),
                            tracker.leases(),
                            now,
                            &mut suspects,
                        );
                        suspects.end_pass();
                        if let Some(kept) = pruned {
                            assert_eq!(
                                kept, expected_ingress,
                                "a pass pruned something other than the dead node's address"
                            );
                            pruned_at = Some(at);
                            break;
                        }
                    } else {
                        suspects.reset();
                    }
                    at += gaps[digits % gaps.len()];
                    digits /= gaps.len();
                }
                let pruned_at = pruned_at.expect("dead address was never pruned");
                worst = worst.max(pruned_at - reference);
            }
        }
        worst
    }

    // Clients keep hitting a dead node until a peer prunes it, whenever that
    // peer started. The pass that stamps the dead Lease's last `renewTime` (its
    // first pass for a peer that started after the death) is at most one pass
    // late, the Lease then needs `LEASE_DURATION`, a pass at most one interval
    // after that notices, and the next confirms. Times are whole seconds, so
    // each of the three pass-length terms is one second below its supremum and
    // so is the expiry term; the documented bound is the supremum.
    #[test]
    fn silent_death_prune_worst_case_is_exact_whenever_the_survivor_started() {
        let pass = PRUNE_INTERVAL_MAX.as_secs();
        let exact = LEASE_DURATION.as_secs() + 3 * pass - 4;
        assert_eq!(
            exact + 4,
            max_prune_latency(false).as_secs(),
            "documented silent-death bound is not the supremum of the simulated worst case"
        );
        for start_offset in -10..=15 {
            let worst = worst_silent_death_latency(start_offset);
            if start_offset >= 0 {
                assert_eq!(
                    worst, exact,
                    "survivor started {start_offset} s after the node died: worst prune latency \
                     from its own start is not LEASE_DURATION + 3 * pass: the Lease expiry rule, \
                     the confirming pass or the warm-up gate changed"
                );
            } else {
                assert!(
                    worst <= exact,
                    "survivor up {} s when the node died: dead address lingered {worst} s past \
                     the last renewal, longer than the documented bound",
                    -start_offset
                );
            }
        }
    }

    // A node told to stop withdraws its addresses; if peers still waited for
    // Lease expiry, a removed beep pod would stay advertised for ~40 s more.
    #[test]
    fn gracefully_stopped_node_leaves_ingress_without_waiting_for_lease_expiry() {
        let worst = worst_prune_latency(true);
        assert!(
            worst <= max_prune_latency(true),
            "withdrawn node's address lingered {worst:?}, past the documented bound"
        );
        assert!(
            worst < LEASE_DURATION,
            "a withdrawn address must not wait out the Lease duration"
        );
        assert!(
            worst >= PRUNE_INTERVAL_MAX,
            "withdrawn address left ingress after {worst:?}, within one pass: the second \
             confirming pass is no longer required"
        );
    }

    // A hung apiserver must not hold the controller past the kubelet's
    // SIGKILL: the withdraw is abandoned after WITHDRAW_TIMEOUT so exit is
    // bounded. The outer timeout turns "no inner bound" into an assertion
    // failure instead of a hung test.
    #[tokio::test(start_paused = true)]
    async fn hung_withdraw_is_abandoned_after_the_timeout_so_shutdown_is_bounded() {
        let start = tokio::time::Instant::now();
        let outcome = tokio::time::timeout(
            WITHDRAW_TIMEOUT * 4,
            bounded_withdraw(std::future::pending()),
        )
        .await;
        let result = outcome.expect("withdraw is unbounded: a hung apiserver would block exit");
        let err = result.expect_err("a hung withdraw must fail, not succeed");
        assert!(format!("{err:#}").contains("timed out"), "{err:#}");
        assert_eq!(start.elapsed(), WITHDRAW_TIMEOUT);
    }

    // The shutdown withdrawal is only effective if an empty address set
    // survives the Lease wire format and parses as "no addresses".
    #[test]
    fn withdrawn_lease_body_parses_back_to_no_addresses() {
        let body = json!({"items": [lease_body("ns", "a", &[], "t1")]}).to_string();
        let parsed = parse_lease_list(&body).unwrap();
        assert_eq!(parsed, vec![listed("beep-node-a", "t1", &[])]);
    }
}
