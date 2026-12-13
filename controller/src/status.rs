//! Ensures this node's own address(es) are present in a `type=LoadBalancer`
//! Service's `status.loadBalancer.ingress` -- the field every
//! `jig.WaitForLoadBalancer`-style e2e spec (and any real client) polls
//! before it will attempt a connection. Per beep's node-owned-address model
//! (`docs/design/ebpf-lb-dataplane.md`) there is no single floating front to
//! elect one writer for: every node running this DaemonSet independently
//! advertises its OWN address for every `LoadBalancer` Service it fronts, so
//! this is an N-writer field and the writer here must add-if-absent and
//! never clobber another node's already-published entry. It also prunes its
//! OWN stale entries (a family this node stopped fronting, e.g. a Service
//! edited to a narrower `spec.ipFamilies`) -- see `merged_ingress`.
//!
//! `ip` is the only field ever set on the entry this node writes.
//! `ipMode` is deliberately left unset -- it defaults to the Kubernetes `ipMode: VIP` semantics,
//! while explicit `Proxy` makes the upstream ESIPP e2e spec self-skip
//! (`test/e2e/network/loadbalancer.go:1054`, tracking
//! https://issues.k8s.io/123714).
//!
//! `status.loadBalancer.ingress` is `x-kubernetes-list-type: atomic` in this
//! cluster's OpenAPI schema (verified against a live k3s v1.36 apiserver:
//! `kubectl get --raw /openapi/v3/api/v1`) -- there is no per-item merge key,
//! so server-side apply can't add one node's entry without a field manager
//! owning (and therefore being able to wholesale replace) the entire list.
//! A get-modify-patch loop keyed on `metadata.resourceVersion`, retried on a
//! 409 Conflict from a racing writer, is the only clobber-free option left
//! against an atomic list.

use std::{net::IpAddr, time::Duration};

use anyhow::Context;
use hyper::Method;
use politeia::HyperApiClient;
use serde_json::{json, Value};

/// Computes the corrected `status.loadBalancer.ingress` list for THIS node,
/// or `None` if it is already correct (telling the caller to skip the PATCH
/// entirely -- re-writing an already-correct list would be a wasted round
/// trip at best, and under a concurrent write from another node, an
/// unconditional overwrite risks dropping that node's entry).
///
/// `own_ips` is every address this node's own Node object reports (underlay
/// and fronts, any family, from `WatchState::own_node_ips`) -- the anchor set
/// that decides which `existing` entries are "this node's own" versus
/// another node's, so a previously published underlay address that is no
/// longer a front is pruned.
/// `desired_ips` is the subset of `own_ips` that should be present right
/// now for the calling Service (`WatchState::ips_to_publish`'s own
/// `spec.ipFamilies` scoping). An `own_ips` entry present in `existing` but
/// missing from `desired_ips` is stale (this node stopped fronting that
/// family for this Service) and is dropped; a `desired_ips` entry missing
/// from `existing` is appended. Every entry whose `ip` is NOT in `own_ips`
/// belongs to another node and is never touched.
pub fn merged_ingress(
    existing: &[Value],
    own_ips: &[IpAddr],
    desired_ips: &[IpAddr],
) -> Option<Vec<Value>> {
    let is_own = |ip: &str| own_ips.iter().any(|o| o.to_string() == ip);
    let is_desired = |ip: &str| desired_ips.iter().any(|d| d.to_string() == ip);

    let mut merged: Vec<Value> = existing
        .iter()
        .filter(|entry| match entry["ip"].as_str() {
            Some(ip) => !is_own(ip) || is_desired(ip),
            None => true,
        })
        .cloned()
        .collect();
    let mut changed = merged.len() != existing.len();

    for ip in desired_ips {
        let ip = ip.to_string();
        if !merged
            .iter()
            .any(|entry| entry["ip"].as_str() == Some(ip.as_str()))
        {
            merged.push(json!({ "ip": ip }));
            changed = true;
        }
    }

    changed.then_some(merged)
}

/// Prefix of every `status.conditions` type this controller owns; entries of
/// that prefix absent from the wanted set are removed.
const CONDITION_PREFIX: &str = "beep.litehop.io/";

/// `status.conditions` type reporting that `timeoutSeconds` is ignored.
pub const AFFINITY_CONDITION_TYPE: &str = "beep.litehop.io/SessionAffinityTimeoutIgnored";

/// `status.conditions` type reporting Service spec content beep drops.
pub const UNSUPPORTED_CONDITION_TYPE: &str = "beep.litehop.io/UnsupportedSpecIgnored";

/// `status.conditions` type reporting Service ports beep does not front
/// because another Service owns them or they are reserved.
pub const PORT_CONDITION_TYPE: &str = "beep.litehop.io/PortNotFronted";

/// `status.conditions` type reporting `loadBalancerSourceRanges` entries that
/// are not CIDRs.
pub const SOURCE_RANGES_CONDITION_TYPE: &str = "beep.litehop.io/SourceRangesInvalid";

/// `status.conditions` type reporting a Service cut to its share of the
/// node-wide front maps.
pub const QUOTA_CONDITION_TYPE: &str = "beep.litehop.io/FrontQuotaExceeded";

/// One condition beep wants set on a Service. It also becomes a Warning Event
/// when it first appears or its message changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub type_: &'static str,
    pub reason: &'static str,
    pub message: String,
}

/// The apiserver's default `sessionAffinityConfig.clientIP.timeoutSeconds`,
/// filled into every ClientIP Service, so it carries no user intent.
const DEFAULT_CLIENT_IP_TIMEOUT_SECONDS: i64 = 10800;

/// Whether `obj` asks for a ClientIP `timeoutSeconds` beep cannot honour
/// (beep pins a client IP to an endpoint with no idle timer).
fn affinity_timeout_ignored(obj: &Value) -> Option<i64> {
    if obj["spec"]["sessionAffinity"].as_str() != Some("ClientIP") {
        return None;
    }
    obj["spec"]["sessionAffinityConfig"]["clientIP"]["timeoutSeconds"]
        .as_i64()
        .filter(|t| *t != DEFAULT_CLIENT_IP_TIMEOUT_SECONDS)
}

fn affinity_notice(obj: &Value) -> Option<Notice> {
    let timeout = affinity_timeout_ignored(obj)?;
    Some(Notice {
        type_: AFFINITY_CONDITION_TYPE,
        reason: "TimeoutSecondsNotSupported",
        message: format!(
            "beep pins a client IP to one endpoint with no idle timeout; \
             sessionAffinityConfig.clientIP.timeoutSeconds={timeout} is ignored"
        ),
    })
}

pub fn is_ours(c: &Value) -> bool {
    c["type"]
        .as_str()
        .is_some_and(|t| t.starts_with(CONDITION_PREFIX))
}

/// The corrected `status.conditions` list, or `None` if already correct.
/// The merge patch replaces the whole list, so every entry of another writer
/// is carried over in place. Owned conditions are present only while
/// `fronted` (this node fronts the Service): the affinity one when the
/// Service sets a non-default ClientIP `timeoutSeconds`, plus every `notices`
/// entry. `lastTransitionTime` moves only when an entry appears.
pub fn merged_conditions(
    obj: &Value,
    fronted: bool,
    notices: &[Notice],
    now: &str,
) -> Option<Vec<Value>> {
    let existing = obj["status"]["conditions"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let wanted: Vec<Notice> = if fronted {
        affinity_notice(obj)
            .into_iter()
            .chain(notices.iter().cloned())
            .collect()
    } else {
        Vec::new()
    };
    let entry = |n: &Notice| {
        let current = existing
            .iter()
            .find(|c| c["type"].as_str() == Some(n.type_));
        json!({
            "type": n.type_,
            "status": "True",
            "reason": n.reason,
            "message": n.message,
            "observedGeneration": obj["metadata"]["generation"],
            "lastTransitionTime": current
                .map_or(json!(now), |c| c["lastTransitionTime"].clone()),
        })
    };
    let mut merged: Vec<Value> = existing
        .iter()
        .filter_map(|c| {
            if !is_ours(c) {
                return Some(c.clone());
            }
            wanted
                .iter()
                .find(|n| c["type"].as_str() == Some(n.type_))
                .map(entry)
        })
        .collect();
    for n in &wanted {
        if !merged.iter().any(|c| c["type"].as_str() == Some(n.type_)) {
            merged.push(entry(n));
        }
    }
    (merged != existing).then_some(merged)
}

/// `(reason, message)` of every owned condition in `merged` that is new or
/// has a different message than in `existing`: what is worth an Event.
pub fn announced(existing: &[Value], merged: &[Value]) -> Vec<(String, String)> {
    merged
        .iter()
        .filter(|c| is_ours(c))
        .filter(|c| {
            !existing
                .iter()
                .any(|e| e["type"] == c["type"] && e["message"] == c["message"])
        })
        .filter_map(|c| {
            Some((
                c["reason"].as_str()?.to_owned(),
                c["message"].as_str()?.to_owned(),
            ))
        })
        .collect()
}

/// Bounds the get-modify-patch loop against a persistently contended Service
/// (e.g. every node in a large DaemonSet racing to add its own entry at
/// once) -- an unbounded retry would let one hot Service wedge this node's
/// reconcile loop indefinitely instead of surfacing the failure and moving
/// on to the next event.
const MAX_CONFLICT_RETRIES: u32 = 5;

/// Backoff between conflict retries: without it, every node racing to add
/// its own entry to the same hot Service would retry back-to-back, each
/// attempt just as likely to re-collide with the others' PATCH as the last.
/// Grows with each attempt so a persistently contended Service backs off
/// further, but stays small and capped -- this loop's total worst case is
/// already bounded by `MAX_CONFLICT_RETRIES`.
const CONFLICT_RETRY_BASE_DELAY: Duration = Duration::from_millis(10);
const CONFLICT_RETRY_MAX_DELAY: Duration = Duration::from_millis(100);

fn conflict_retry_delay(attempt: u32) -> Duration {
    (CONFLICT_RETRY_BASE_DELAY.saturating_mul(1 << attempt.min(8))).min(CONFLICT_RETRY_MAX_DELAY)
}

/// Idempotently ensures exactly `desired_ips` (of the `own_ips` anchor set)
/// are present in the named Service's `status.loadBalancer.ingress` --
/// `merged_ingress`'s doc comment. Safe to call repeatedly (every reconcile
/// tick re-asserts this node's own entries): a no-op GET when the list is
/// already correct costs one round trip and no write.
pub async fn ensure_node_ingress(
    client: &HyperApiClient,
    namespace: &str,
    name: &str,
    own_ips: &[IpAddr],
    desired_ips: &[IpAddr],
    seed: Option<Value>,
    conditions: ConditionSync<'_>,
) -> anyhow::Result<()> {
    update_ingress(
        client,
        namespace,
        name,
        seed,
        |existing| merged_ingress(existing, own_ips, desired_ips),
        Some(conditions),
    )
    .await
}

/// What `update_ingress` reconciles in `status.conditions`.
pub struct ConditionSync<'a> {
    /// Whether this node fronts the Service; `false` removes every owned condition.
    pub fronted: bool,
    pub notices: &'a [Notice],
    /// Reporting node of the Events.
    pub node: &'a str,
}

/// The Service no longer exists (GET returned 404); the field is the GET path.
#[derive(Debug)]
pub struct ServiceGone(pub String);

impl std::fmt::Display for ServiceGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GET {} returned HTTP 404", self.0)
    }
}

impl std::error::Error for ServiceGone {}

/// The merge-patch body for `/status`: only the parts that changed, so an
/// untouched `status.conditions` (merge patch replaces the whole list) is
/// never overwritten.
fn status_patch(
    resource_version: &str,
    ingress: Option<Vec<Value>>,
    conditions: Option<Vec<Value>>,
) -> Value {
    let mut status = serde_json::Map::new();
    if let Some(ingress) = ingress {
        status.insert("loadBalancer".into(), json!({"ingress": ingress}));
    }
    if let Some(conditions) = conditions {
        status.insert("conditions".into(), json!(conditions));
    }
    json!({
        "metadata": {"resourceVersion": resource_version},
        "status": status,
    })
}

/// The get-modify-patch loop shared by every writer of the atomic ingress
/// list: `compute` maps the live list to the corrected one, or `None` to skip
/// the ingress part of the PATCH. `conditions` also reconciles the owned
/// conditions (`merged_conditions`) in the same PATCH, and posts a Warning
/// Event for each one that appeared or changed; `None` leaves
/// `status.conditions` alone. No PATCH is sent when neither part changes.
///
/// `seed` is a Service object the caller already holds (a watch event's
/// object). The first attempt evaluates it instead of GETting: when it needs
/// no change nothing is requested, and when it does the PATCH carries its
/// `resourceVersion`, so a stale seed is rejected with 409 and the retry GETs.
pub async fn update_ingress(
    client: &HyperApiClient,
    namespace: &str,
    name: &str,
    seed: Option<Value>,
    compute: impl Fn(&[Value]) -> Option<Vec<Value>>,
    conditions: Option<ConditionSync<'_>>,
) -> anyhow::Result<()> {
    let get_path = format!("/api/v1/namespaces/{namespace}/services/{name}");
    let status_path = format!("{get_path}/status");
    let mut seed = seed.filter(|o| o["metadata"]["resourceVersion"].is_string());

    for attempt in 0..MAX_CONFLICT_RETRIES {
        let obj = match seed.take() {
            Some(obj) => obj,
            None => {
                let (status, body) = client
                    .request(Method::GET, &get_path, None)
                    .await
                    .with_context(|| format!("GET {get_path}"))?;
                if status == hyper::StatusCode::NOT_FOUND {
                    anyhow::bail!(ServiceGone(get_path));
                }
                if !status.is_success() {
                    anyhow::bail!("GET {get_path} returned HTTP {status}");
                }
                serde_json::from_str(&body).context("parse Service GET response")?
            }
        };
        let resource_version = obj["metadata"]["resourceVersion"]
            .as_str()
            .context("Service GET response missing metadata.resourceVersion")?;
        let existing = obj["status"]["loadBalancer"]["ingress"]
            .as_array()
            .cloned()
            .unwrap_or_default();

        let new_ingress = compute(&existing);
        let now = crate::lease::micro_time(std::time::SystemTime::now());
        let new_conditions = conditions
            .as_ref()
            .and_then(|c| merged_conditions(&obj, c.fronted, c.notices, &now));
        if new_ingress.is_none() && new_conditions.is_none() {
            return Ok(());
        }

        // Including `metadata.resourceVersion` in a JSON merge patch body
        // gives the apiserver's own optimistic-concurrency check on this
        // patch, same as a PUT: a resourceVersion that no longer matches the
        // live object (another node's PATCH landed first) is rejected with
        // 409 Conflict rather than silently applied over a stale read.
        let warnings = match (&conditions, &new_conditions) {
            (Some(c), Some(merged)) => {
                let existing = obj["status"]["conditions"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let uid = obj["metadata"]["uid"].as_str();
                announced(existing, merged)
                    .into_iter()
                    .map(|(reason, message)| {
                        crate::event::service_warning_event(
                            (namespace, name, uid),
                            c.node,
                            &reason,
                            &message,
                            &now,
                        )
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        let patch = status_patch(resource_version, new_ingress, new_conditions);
        let (status, resp_body) = client
            .request_with_content_type(
                Method::PATCH,
                &status_path,
                Some(patch.to_string()),
                "application/merge-patch+json",
            )
            .await
            .with_context(|| format!("PATCH {status_path}"))?;
        if status.is_success() {
            crate::event::post_service_warnings(client, warnings).await;
            return Ok(());
        }
        if status == hyper::StatusCode::CONFLICT {
            tokio::time::sleep(conflict_retry_delay(attempt)).await;
            continue;
        }
        anyhow::bail!("PATCH {status_path} returned HTTP {status}: {resp_body}");
    }
    anyhow::bail!("PATCH {status_path} exceeded {MAX_CONFLICT_RETRIES} conflict retries")
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    // Merge patch replaces `status.conditions` wholesale, so an ingress-only
    // update must not carry it or it would wipe other writers' conditions.
    #[test]
    fn ingress_only_patch_omits_conditions() {
        let patch = status_patch("7", Some(vec![json!({"ip": "10.0.0.5"})]), None);
        assert_eq!(patch["metadata"]["resourceVersion"], "7");
        assert!(patch["status"].get("conditions").is_none());
        assert_eq!(
            patch["status"]["loadBalancer"]["ingress"][0]["ip"],
            "10.0.0.5"
        );
    }

    // Both parts in one body keeps the update atomic under one resourceVersion.
    #[test]
    fn patch_carries_ingress_and_conditions_together() {
        let patch = status_patch(
            "7",
            Some(vec![json!({"ip": "10.0.0.5"})]),
            Some(vec![json!({"type": "T"})]),
        );
        assert_eq!(
            patch["status"]["loadBalancer"]["ingress"][0]["ip"],
            "10.0.0.5"
        );
        assert_eq!(patch["status"]["conditions"][0]["type"], "T");
    }

    // Without a backoff, N nodes racing to add their own entry to the same
    // Service would retry a 409 Conflict back-to-back -- each attempt lands
    // at the same instant as the others' PATCH, so the collision just
    // repeats until MAX_CONFLICT_RETRIES is exhausted instead of a later
    // attempt succeeding once the retries are staggered.
    #[test]
    fn conflict_retry_delay_grows_with_attempt() {
        assert!(
            conflict_retry_delay(0) > Duration::ZERO,
            "the very first retry must still wait, or a revert to no delay wouldn't be caught"
        );
        assert!(
            conflict_retry_delay(1) > conflict_retry_delay(0),
            "later attempts against a persistently hot Service must back off further than the \
             first retry"
        );
    }

    // MAX_CONFLICT_RETRIES already bounds the number of attempts; the delay
    // itself must also stay capped, or a hot Service could still make this
    // node's reconcile loop wait an unreasonably long time on one Service
    // before moving on to the next watch event.
    #[test]
    fn conflict_retry_delay_is_capped() {
        assert_eq!(
            conflict_retry_delay(MAX_CONFLICT_RETRIES),
            CONFLICT_RETRY_MAX_DELAY,
            "the delay must not grow past the cap even after several retries"
        );
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(last: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last))
    }

    // An empty ingress list must gain this node's entry, or no client (and
    // no jig.WaitForLoadBalancer-style e2e spec) can ever discover where to
    // connect, even though the dataplane is already programmed correctly.
    #[test]
    fn absent_entry_is_appended() {
        let node_ip = v4(10, 0, 0, 5);
        let merged = merged_ingress(&[], &[node_ip], &[node_ip])
            .expect("must produce a new list when this node's ip is absent");
        assert_eq!(merged, vec![json!({"ip": "10.0.0.5"})]);
    }

    // A v6 --node-ip must be publishable too -- an Ipv4Addr-typed node_ip
    // parameter made this impossible before, leaving a v6-only node's
    // Service ingress permanently empty and unpollable by a v6 client.
    #[test]
    fn v6_node_ip_is_appended() {
        let node_ip = v6(5);
        let merged = merged_ingress(&[], &[node_ip], &[node_ip])
            .expect("must produce a new list when this node's ip is absent");
        assert_eq!(merged, vec![json!({"ip": "2001:db8::5"})]);
    }

    // A dual-stack Service on a dual-stack node must publish BOTH of this
    // node's addresses in one call, or a client of whichever family isn't
    // published can never discover this node as an ingress for the
    // Service.
    #[test]
    fn dual_stack_service_on_a_dual_stack_node_gets_a_two_entry_ingress() {
        let own = [v4(10, 0, 0, 5), v6(5)];
        let merged =
            merged_ingress(&[], &own, &own).expect("both entries are absent from an empty list");
        assert_eq!(
            merged,
            vec![json!({"ip": "10.0.0.5"}), json!({"ip": "2001:db8::5"})],
            "a dual-stack node fronting a dual-stack Service must publish both its own \
             addresses, not just one"
        );
    }

    // Calling this repeatedly (every reconcile tick) once every desired
    // entry already exists must be a no-op, or a raced PATCH against a
    // concurrent writer (another node) could clobber an entry that landed
    // between our GET and PATCH for no reason.
    #[test]
    fn already_present_entries_are_a_noop() {
        let node_ip = v4(10, 0, 0, 5);
        let existing = vec![json!({"ip": "10.0.0.5"})];
        assert_eq!(
            merged_ingress(&existing, &[node_ip], &[node_ip]),
            None,
            "an already-correct list must not trigger a rewrite"
        );
    }

    // Two nodes in the same DaemonSet each add their own entry to the same
    // Service-level list; adding/pruning THIS node's own entries must never
    // touch another node's -- a clobber here would make that OTHER node's
    // address disappear from status, breaking any client that had cached
    // it.
    #[test]
    fn other_nodes_entries_are_preserved() {
        let own = v4(10, 0, 0, 5);
        let other_node = json!({"ip": "10.0.0.6"});
        let existing = vec![other_node.clone()];
        let merged = merged_ingress(&existing, &[own], &[own])
            .expect("this node's ip is absent, so a new list must be produced");
        assert_eq!(
            merged,
            vec![other_node, json!({"ip": "10.0.0.5"})],
            "the other node's entry must survive alongside this node's new one"
        );
    }

    // A Service edited from RequireDualStack to a narrower SingleStack
    // [IPv4] must stop claiming readiness on this node's v6 address --
    // without pruning, a v6 client would keep polling an ingress entry
    // this node no longer actually fronts traffic for.
    #[test]
    fn a_family_this_node_stopped_fronting_is_pruned_from_its_own_entries() {
        let own = [v4(10, 0, 0, 5), v6(5)];
        // Both families were published earlier; the Service is now
        // SingleStack IPv4, so desired_ips only lists the v4 address.
        let existing = vec![json!({"ip": "10.0.0.5"}), json!({"ip": "2001:db8::5"})];
        let merged = merged_ingress(&existing, &own, &[own[0]])
            .expect("the v6 entry is stale and must be dropped");
        assert_eq!(
            merged,
            vec![json!({"ip": "10.0.0.5"})],
            "the v6 entry must be pruned once this node no longer fronts that family for this \
             Service, or a v6 client keeps being told this node is ready when it isn't"
        );
    }

    // Pruning must only ever touch entries in `own_ips` -- another node's
    // entry sharing no address with this node must survive a prune
    // untouched, even though it's also not in `desired_ips`.
    #[test]
    fn pruning_a_stale_family_never_touches_another_nodes_entry() {
        let own = [v4(10, 0, 0, 5), v6(5)];
        let other_node = json!({"ip": "10.0.0.6"});
        let existing = vec![
            other_node.clone(),
            json!({"ip": "10.0.0.5"}),
            json!({"ip": "2001:db8::5"}),
        ];
        let merged = merged_ingress(&existing, &own, &[own[0]])
            .expect("the v6 entry is stale and must be dropped");
        assert_eq!(
            merged,
            vec![other_node, json!({"ip": "10.0.0.5"})],
            "another node's entry must survive a prune of this node's own stale family"
        );
    }

    // The clear for a Service that left LoadBalancer is a merge with no
    // desired addresses: each node withdraws only its own entries.
    #[test]
    fn clearing_withdraws_this_nodes_entries_and_keeps_other_nodes() {
        let own = [v4(10, 0, 0, 5), v6(5)];
        let other_node = json!({"ip": "10.0.0.6"});
        let existing = vec![
            other_node.clone(),
            json!({"ip": "10.0.0.5"}),
            json!({"ip": "2001:db8::5"}),
        ];
        let merged = merged_ingress(&existing, &own, &[]).expect("own entries must be dropped");
        assert_eq!(
            merged,
            vec![other_node],
            "a node clearing a non-LoadBalancer Service must not strip another node's entry"
        );
    }

    // A node that used to be published by its InternalIP and now fronts its
    // ExternalIP (the underlay/front split) must not leave the InternalIP
    // behind: clients would keep being sent to a private address that is no
    // longer a front, and no other node would ever remove it.
    #[test]
    fn internal_to_external_transition_drops_the_stale_internal_entry() {
        let internal = v4(10, 0, 0, 5);
        let external = v4(203, 0, 113, 5);
        let other_node = json!({"ip": "203.0.113.6"});
        let existing = vec![json!({"ip": "10.0.0.5"}), other_node.clone()];
        let merged = merged_ingress(&existing, &[internal, external], &[external])
            .expect("the stale InternalIP entry must be rewritten");
        assert_eq!(
            merged,
            vec![other_node, json!({"ip": "203.0.113.5"})],
            "only the ExternalIP of this node may remain, alongside the other node's entry"
        );
    }

    fn svc(affinity: &str, timeout: Option<i64>, conditions: Value) -> Value {
        let mut spec = json!({"sessionAffinity": affinity});
        if let Some(t) = timeout {
            spec["sessionAffinityConfig"] = json!({"clientIP": {"timeoutSeconds": t}});
        }
        json!({
            "metadata": {"generation": 3},
            "spec": spec,
            "status": {"conditions": conditions},
        })
    }

    fn ours(msg_timeout: i64, time: &str) -> Value {
        json!({
            "type": AFFINITY_CONDITION_TYPE,
            "status": "True",
            "reason": "TimeoutSecondsNotSupported",
            "message": format!(
                "beep pins a client IP to one endpoint with no idle timeout; \
                 sessionAffinityConfig.clientIP.timeoutSeconds={msg_timeout} is ignored"
            ),
            "observedGeneration": 3,
            "lastTransitionTime": time,
        })
    }

    // A user who sets timeoutSeconds expects idle release; without the
    // condition nothing on the Service tells them beep silently ignores it.
    #[test]
    fn non_default_client_ip_timeout_sets_the_condition() {
        let obj = svc("ClientIP", Some(60), json!([]));
        assert_eq!(
            merged_conditions(&obj, true, &[], "T1"),
            Some(vec![ours(60, "T1")])
        );
    }

    // The apiserver fills 10800 into every ClientIP Service, so flagging it
    // would put a false warning on every affinity Service.
    #[test]
    fn default_timeout_is_not_flagged() {
        let obj = svc("ClientIP", Some(10800), json!([]));
        assert_eq!(merged_conditions(&obj, true, &[], "T1"), None);
    }

    // A stale timeoutSeconds under sessionAffinity=None is not in effect, so
    // reporting it as ignored would mislead.
    #[test]
    fn timeout_without_client_ip_affinity_is_not_flagged() {
        let obj = svc("None", Some(60), json!([]));
        assert_eq!(merged_conditions(&obj, true, &[], "T1"), None);
    }

    // A Service edited back to the default (or off ClientIP) must lose the
    // warning, or users keep chasing a limitation that no longer applies.
    #[test]
    fn condition_is_cleared_when_no_longer_applicable() {
        let obj = svc("ClientIP", Some(10800), json!([ours(60, "T1")]));
        assert_eq!(merged_conditions(&obj, true, &[], "T2"), Some(vec![]));
    }

    // A Service that left LoadBalancer is no longer fronted by beep.
    #[test]
    fn condition_is_cleared_when_service_is_no_longer_fronted() {
        let obj = svc("ClientIP", Some(60), json!([ours(60, "T1")]));
        assert_eq!(merged_conditions(&obj, false, &[], "T2"), Some(vec![]));
    }

    // The merge patch replaces the whole list; dropping another writer's
    // condition would silently erase its status.
    #[test]
    fn other_writers_conditions_are_preserved() {
        let foreign = json!({"type": "LoadBalancerPortsError", "status": "True"});
        let obj = svc("ClientIP", Some(60), json!([foreign.clone()]));
        assert_eq!(
            merged_conditions(&obj, true, &[], "T1"),
            Some(vec![foreign.clone(), ours(60, "T1")])
        );
        let obj = svc(
            "ClientIP",
            Some(10800),
            json!([foreign.clone(), ours(60, "T1")]),
        );
        assert_eq!(
            merged_conditions(&obj, true, &[], "T2"),
            Some(vec![foreign])
        );
    }

    fn sctp_notice(msg: &str) -> Notice {
        Notice {
            type_: UNSUPPORTED_CONDITION_TYPE,
            reason: "UnsupportedSpec",
            message: msg.to_owned(),
        }
    }

    // A user whose SCTP port is silently not fronted needs the Service itself
    // to say so, and the Event is what `kubectl describe` shows.
    #[test]
    fn dropped_sctp_port_sets_a_condition_and_is_announced_once() {
        let obj = svc("None", None, json!([]));
        let notices = [sctp_notice("SCTP port 80 is not fronted")];
        let merged = merged_conditions(&obj, true, &notices, "T1").expect("condition added");
        assert_eq!(merged[0]["type"], UNSUPPORTED_CONDITION_TYPE);
        assert_eq!(
            announced(&[], &merged),
            vec![(
                "UnsupportedSpec".to_owned(),
                "SCTP port 80 is not fronted".to_owned()
            )]
        );
        let obj = svc("None", None, json!(merged.clone()));
        assert_eq!(merged_conditions(&obj, true, &notices, "T2"), None);
        assert!(
            announced(&merged, &merged).is_empty(),
            "an unchanged condition must not re-post an Event from every node on every tick"
        );
    }

    // Fixing the spec must remove the warning, or users keep chasing it.
    #[test]
    fn notice_is_cleared_when_the_unsupported_spec_is_gone() {
        let notices = [sctp_notice("x")];
        let with = merged_conditions(&svc("None", None, json!([])), true, &notices, "T1").unwrap();
        let obj = svc("None", None, json!(with));
        assert_eq!(merged_conditions(&obj, true, &[], "T2"), Some(vec![]));
    }

    // All K nodes reconcile the same Service; an already-correct condition
    // must not be re-patched, and a changed timeout must not reset the
    // transition time (it only moves when the condition appears).
    #[test]
    fn up_to_date_is_a_noop_and_message_change_keeps_transition_time() {
        let obj = svc("ClientIP", Some(60), json!([ours(60, "T1")]));
        assert_eq!(merged_conditions(&obj, true, &[], "T2"), None);
        let obj = svc("ClientIP", Some(120), json!([ours(60, "T1")]));
        assert_eq!(
            merged_conditions(&obj, true, &[], "T2"),
            Some(vec![ours(120, "T1")])
        );
    }

    // ipMode must never be set on the entry this controller writes: setting
    // it to Proxy makes the upstream ESIPP e2e spec self-skip
    // (https://issues.k8s.io/123714), silently defeating the very thing this
    // status write was meant to unblock.
    #[test]
    fn appended_entry_never_sets_ip_mode() {
        let node_ip = v4(10, 0, 0, 5);
        let merged = merged_ingress(&[], &[node_ip], &[node_ip]).unwrap();
        assert!(
            merged[0].get("ipMode").is_none(),
            "ipMode must be absent (defaults to VIP semantics), not just null or empty"
        );
    }
}
