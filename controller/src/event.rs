//! Best-effort Kubernetes Events.
//!
//! A failed map restore makes the controller exit non-zero, so the pod
//! crash-loops; its Events tell `kubectl describe node|pod` why. Posting is
//! never allowed to change the exit behaviour or hide the original error.
//!
//! Node-scoped conditions (`NodeCondition`) are edge-triggered: one Warning on
//! onset, a repeat every `REEMIT_INTERVAL` while it persists (Events expire
//! after an hour), one Normal on recovery. Events are create-only, so a
//! per-pass Event would be a new object per retry.

use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use beep::{
    front_swap::FailureKind,
    pin_migrate::{errno_name, restore_remediation, RestoreFailure},
};
use hyper::{Method, StatusCode};
use politeia::HyperApiClient;
use serde_json::{json, Value};
use tokio::{sync::mpsc, time::timeout};

use crate::{apply::FrontWritesFailed, lease::micro_time};

pub const REASON: &str = "MapRestoreFailed";
const COMPONENT: &str = "beep-controller";
/// Where the kubelet records Node events.
const NODE_EVENT_NAMESPACE: &str = "default";

/// This pod, from the downward API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodRef {
    pub name: String,
    pub namespace: String,
    pub uid: Option<String>,
}

pub fn restore_failed_message(failure: &RestoreFailure) -> String {
    format!(
        "restoring migrated entries into map {} failed ({} write failures, first: {}): {}. \
         The previous programs keep serving from the old maps until this is fixed.",
        failure.map,
        failure.count,
        failure.errno.map_or("non-syscall error", errno_name),
        restore_remediation(failure.errno)
    )
}

struct EventKind<'a> {
    name_prefix: &'a str,
    reason: &'a str,
    type_: &'a str,
}

const RESTORE_FAILED: EventKind<'static> = EventKind {
    name_prefix: "beep-map-restore-failed-",
    reason: REASON,
    type_: "Warning",
};

fn node_ref(node: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Node", "name": node, "uid": node})
}

fn event(
    namespace: &str,
    involved: Value,
    node: &str,
    message: &str,
    now: &str,
    kind: &EventKind,
) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {"generateName": kind.name_prefix, "namespace": namespace},
        "involvedObject": involved,
        "reason": kind.reason,
        "message": message,
        "type": kind.type_,
        "source": {"component": COMPONENT, "host": node},
        "reportingComponent": COMPONENT,
        "reportingInstance": node,
        "firstTimestamp": now,
        "lastTimestamp": now,
        "count": 1,
    })
}

/// `(namespace, Event)` pairs: one on the Node, one on the Pod if known.
/// `kubectl describe node` selects Events by `involvedObject.uid`, which the
/// kubelet sets to the node name.
pub fn restore_failed_events(
    node: &str,
    pod: Option<&PodRef>,
    message: &str,
    now: &str,
) -> Vec<(String, Value)> {
    let mut out = vec![(
        NODE_EVENT_NAMESPACE.to_owned(),
        event(
            NODE_EVENT_NAMESPACE,
            node_ref(node),
            node,
            message,
            now,
            &RESTORE_FAILED,
        ),
    )];
    if let Some(pod) = pod {
        let mut involved = json!({
            "apiVersion": "v1", "kind": "Pod", "name": pod.name, "namespace": pod.namespace,
        });
        if let Some(uid) = &pod.uid {
            involved["uid"] = json!(uid);
        }
        out.push((
            pod.namespace.clone(),
            event(
                &pod.namespace,
                involved,
                node,
                message,
                now,
                &RESTORE_FAILED,
            ),
        ));
    }
    out
}

/// A Warning on a Service, in the Service's own namespace.
pub fn service_warning_event(
    service: (&str, &str, Option<&str>),
    node: &str,
    reason: &str,
    message: &str,
    now: &str,
) -> (String, Value) {
    let (namespace, name, uid) = service;
    let mut involved = json!({
        "apiVersion": "v1", "kind": "Service", "name": name, "namespace": namespace,
    });
    if let Some(uid) = uid {
        involved["uid"] = json!(uid);
    }
    let kind = EventKind {
        name_prefix: "beep-service-",
        reason,
        type_: "Warning",
    };
    (
        namespace.to_owned(),
        event(namespace, involved, node, message, now, &kind),
    )
}

/// Posts Service Warnings; failures are logged and swallowed.
pub async fn post_service_warnings(client: &HyperApiClient, events: Vec<(String, Value)>) {
    post_all(events, POST_DEADLINE, |path, body| async move {
        client.request(Method::POST, &path, Some(body)).await
    })
    .await;
}

/// Posts the Events for `err` if it is a restore failure; any other error is
/// not this module's to report. Failures are logged and swallowed.
pub async fn report_restore_failure(
    client: &HyperApiClient,
    node: &str,
    pod: Option<&PodRef>,
    err: &anyhow::Error,
) {
    let Some(failure) = err.downcast_ref::<RestoreFailure>() else {
        return;
    };
    let message = restore_failed_message(failure);
    let now = micro_time(SystemTime::now());
    let events = restore_failed_events(node, pod, &message, &now);
    post_all(events, POST_DEADLINE, |path, body| async move {
        client.request(Method::POST, &path, Some(body)).await
    })
    .await;
}

/// A node-level fault that gets an Event. Each is a condition of this node's
/// own kernel maps, Lease or RBAC, so it is recorded on the Node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeCondition {
    FrontMapCapacity,
    FrontMapOutOfMemory,
    NodeAllowCapacity,
    LeaseUnavailable,
    WatchForbidden,
}

impl NodeCondition {
    pub fn reason(self) -> &'static str {
        match self {
            Self::FrontMapCapacity => "FrontMapCapacity",
            Self::FrontMapOutOfMemory => "FrontMapOutOfMemory",
            Self::NodeAllowCapacity => "NodeAllowCapacity",
            Self::LeaseUnavailable => "LeaseUnavailable",
            Self::WatchForbidden => "WatchForbidden",
        }
    }

    fn recovery_message(self, scope: &str) -> String {
        let what = match self {
            Self::FrontMapCapacity => "front map writes no longer hit the capacity limit",
            Self::FrontMapOutOfMemory => "front map writes no longer fail for lack of memory",
            Self::NodeAllowCapacity => "every node address now fits in NODE_ALLOW",
            Self::LeaseUnavailable => "the node Lease is being renewed again",
            Self::WatchForbidden => "the API watch is permitted again",
        };
        if scope.is_empty() {
            format!("recovered: {what}")
        } else {
            format!("recovered ({scope}): {what}")
        }
    }
}

/// How long a persisting Warning stays quiet before it is posted again, so a
/// long fault stays visible past the apiserver's one-hour Event TTL.
pub const REEMIT_INTERVAL: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, PartialEq, Eq)]
pub enum Transition {
    /// Onset, or `REEMIT_INTERVAL` since the last Warning.
    Warn,
    /// The condition cleared after a Warning was posted.
    Recovered,
}

/// Which conditions currently have a posted Warning, and when. `scope`
/// separates independent sources of one condition (each watched resource), so
/// one recovering cannot mask another still failing.
#[derive(Debug, Default)]
pub struct ConditionTracker {
    warned: BTreeMap<(NodeCondition, String), Instant>,
}

impl ConditionTracker {
    /// Records one observation and says what, if anything, to post. A steady
    /// state posts nothing until `REEMIT_INTERVAL`; recovery posts only when a
    /// Warning preceded it; a condition that returns after recovering is a new
    /// onset and posts immediately.
    pub fn observe(
        &mut self,
        condition: NodeCondition,
        scope: &str,
        failing: bool,
        now: Instant,
    ) -> Option<Transition> {
        let key = (condition, scope.to_owned());
        match (self.warned.get(&key).copied(), failing) {
            (None, true) => {
                self.warned.insert(key, now);
                Some(Transition::Warn)
            }
            (Some(last), true) if now.saturating_duration_since(last) >= REEMIT_INTERVAL => {
                self.warned.insert(key, now);
                Some(Transition::Warn)
            }
            (Some(_), true) | (None, false) => None,
            (Some(_), false) => {
                self.warned.remove(&key);
                Some(Transition::Recovered)
            }
        }
    }

    /// Forgets a Warning whose post was dropped, so the next failing
    /// observation posts it again instead of waiting `REEMIT_INTERVAL`.
    fn forget(&mut self, condition: NodeCondition, scope: &str) {
        self.warned.remove(&(condition, scope.to_owned()));
    }

    /// Re-arms a Warning whose recovery post was dropped, so the next clear
    /// observation posts the recovery again instead of leaving the Warning
    /// unresolved.
    fn restore(&mut self, condition: NodeCondition, scope: &str, now: Instant) {
        self.warned.insert((condition, scope.to_owned()), now);
    }
}

fn node_condition_event(
    node: &str,
    condition: NodeCondition,
    transition: &Transition,
    message: &str,
    now: &str,
) -> (String, Value) {
    let (reason, type_) = match transition {
        Transition::Warn => (condition.reason().to_owned(), "Warning"),
        Transition::Recovered => (format!("{}Resolved", condition.reason()), "Normal"),
    };
    let kind = EventKind {
        name_prefix: "beep-node-condition-",
        reason: &reason,
        type_,
    };
    (
        NODE_EVENT_NAMESPACE.to_owned(),
        event(
            NODE_EVENT_NAMESPACE,
            node_ref(node),
            node,
            message,
            now,
            &kind,
        ),
    )
}

/// Pending Events the poster has not yet sent. Beyond this the newest are
/// dropped (and logged): an Event is never worth stalling a reconcile for.
const QUEUE_CAPACITY: usize = 64;

/// Sync entry point for reconcile and watch callbacks: classifies with the
/// `ConditionTracker`, then queues for `run_event_poster`.
#[derive(Clone)]
pub struct NodeEvents {
    node: Arc<str>,
    tracker: Arc<Mutex<ConditionTracker>>,
    tx: mpsc::Sender<(String, Value)>,
}

impl NodeEvents {
    pub fn new(node: &str) -> (Self, mpsc::Receiver<(String, Value)>) {
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        let events = Self {
            node: node.into(),
            tracker: Arc::default(),
            tx,
        };
        (events, rx)
    }

    /// `detail` is `Some(message)` while the condition holds, `None` once it
    /// is known to have cleared.
    pub fn observe(&self, condition: NodeCondition, scope: &str, detail: Option<&str>) {
        let transition = self.tracker.lock().unwrap().observe(
            condition,
            scope,
            detail.is_some(),
            Instant::now(),
        );
        let Some(transition) = transition else {
            return;
        };
        let message = match (&transition, detail) {
            (Transition::Warn, Some(d)) => d.to_owned(),
            _ => condition.recovery_message(scope),
        };
        let posted = node_condition_event(
            &self.node,
            condition,
            &transition,
            &message,
            &micro_time(SystemTime::now()),
        );
        if self.tx.try_send(posted).is_err() {
            eprintln!(
                "controller: WARN Event queue full or closed; dropping {} Event",
                condition.reason()
            );
            let mut tracker = self.tracker.lock().unwrap();
            match transition {
                Transition::Warn => tracker.forget(condition, scope),
                Transition::Recovered => tracker.restore(condition, scope, Instant::now()),
            }
        }
    }

    pub fn observe_front_result(&self, result: &anyhow::Result<()>) {
        for (condition, detail) in front_map_observations(result) {
            self.observe(condition, "", detail.as_deref());
        }
    }

    /// Everything one `apply` tick reports: the front-map outcome and whether
    /// `NODE_ALLOW` had to refuse Node addresses.
    pub fn observe_apply(&self, result: &anyhow::Result<()>, node_allow_overflow: Option<&str>) {
        self.observe_front_result(result);
        self.observe(NodeCondition::NodeAllowCapacity, "", node_allow_overflow);
    }
}

/// Posts queued Events one at a time. Never returns; `Result` only so it
/// joins with the watches.
pub async fn run_event_poster(
    client: Arc<HyperApiClient>,
    mut rx: mpsc::Receiver<(String, Value)>,
) -> anyhow::Result<()> {
    while let Some(posted) = rx.recv().await {
        post_all(vec![posted], POST_DEADLINE, |path, body| {
            let client = Arc::clone(&client);
            async move { client.request(Method::POST, &path, Some(body)).await }
        })
        .await;
    }
    std::future::pending::<anyhow::Result<()>>().await
}

/// How many failing fronts an Event message names; the rest are a count.
const EVENT_FRONTS_LISTED: usize = 3;

/// What one reconcile pass says about the two front-map conditions. A pass
/// that succeeded clears both; a front-write failure sets the conditions its
/// kinds map to and clears the other; any other failure says nothing about
/// front writes.
pub fn front_map_observations(result: &anyhow::Result<()>) -> Vec<(NodeCondition, Option<String>)> {
    let failed = match result {
        Ok(()) => {
            return vec![
                (NodeCondition::FrontMapCapacity, None),
                (NodeCondition::FrontMapOutOfMemory, None),
            ]
        }
        Err(e) => match e.downcast_ref::<FrontWritesFailed>() {
            Some(failed) => failed,
            None => return Vec::new(),
        },
    };
    let detail = |matches: fn(FailureKind) -> bool, advice: &str| {
        let lines: Vec<&str> = failed
            .failures
            .iter()
            .filter(|(kind, _)| matches(*kind))
            .map(|(_, line)| line.as_str())
            .collect();
        (!lines.is_empty()).then(|| {
            let shown = lines.iter().take(EVENT_FRONTS_LISTED).copied();
            let more = lines.len().saturating_sub(EVENT_FRONTS_LISTED);
            let mut message = format!("{} front write(s) failed: ", lines.len());
            message.push_str(&shown.collect::<Vec<_>>().join("; "));
            if more > 0 {
                message.push_str(&format!("; and {more} more"));
            }
            message.push_str(advice);
            message
        })
    };
    vec![
        (
            NodeCondition::FrontMapCapacity,
            detail(|k| k == FailureKind::Capacity, &failed.advice),
        ),
        (
            NodeCondition::FrontMapOutOfMemory,
            detail(|k| k != FailureKind::Capacity, ""),
        ),
    ]
}

/// Consecutive failed Lease renewals before `LeaseUnavailable` is reported:
/// one transient apiserver blip is not an Event.
pub const LEASE_FAILURES_BEFORE_EVENT: u32 = 3;

/// Both POSTs together may not hold up the crash exit longer than this; the
/// client's own per-request timeout would otherwise stack once per Event.
const POST_DEADLINE: Duration = Duration::from_secs(10);

/// Posts every `(namespace, body)` through `post` within `deadline` overall.
/// Failures and a missed deadline are logged and swallowed.
async fn post_all<F, Fut>(events: Vec<(String, Value)>, deadline: Duration, mut post: F)
where
    F: FnMut(String, String) -> Fut,
    Fut: Future<Output = anyhow::Result<(StatusCode, String)>>,
{
    let all = async {
        for (namespace, body) in events {
            let path = format!("/api/v1/namespaces/{namespace}/events");
            match post(path.clone(), body.to_string()).await {
                Ok((status, _)) if status.is_success() => {
                    eprintln!("controller: posted Event in {namespace}");
                }
                Ok((status, resp)) => {
                    eprintln!(
                        "controller: WARN posting Event to {path} returned HTTP {status}: {resp}"
                    );
                }
                Err(e) => eprintln!("controller: WARN posting Event to {path}: {e:#}"),
            }
        }
    };
    if timeout(deadline, all).await.is_err() {
        eprintln!("controller: WARN posting Events exceeded {deadline:?}; giving up");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod() -> PodRef {
        PodRef {
            name: "beep-x".into(),
            namespace: "kube-system".into(),
            uid: Some("u-1".into()),
        }
    }

    #[test]
    fn events_target_node_in_default_and_pod_in_its_own_namespace() {
        // `kubectl describe node` only lists Events in `default` whose
        // involvedObject.uid is the node name; anything else is invisible.
        let events = restore_failed_events("n1", Some(&pod()), "msg", "T");
        assert_eq!(events.len(), 2);
        let (ns, node) = &events[0];
        assert_eq!(ns, "default");
        assert_eq!(node["metadata"]["namespace"], "default");
        assert_eq!(node["involvedObject"]["kind"], "Node");
        assert_eq!(node["involvedObject"]["name"], "n1");
        assert_eq!(node["involvedObject"]["uid"], "n1");
        assert_eq!(node["reason"], REASON);
        assert_eq!(node["type"], "Warning");
        let (ns, pod_ev) = &events[1];
        assert_eq!(ns, "kube-system");
        assert_eq!(pod_ev["metadata"]["namespace"], "kube-system");
        assert_eq!(pod_ev["involvedObject"]["kind"], "Pod");
        assert_eq!(pod_ev["involvedObject"]["name"], "beep-x");
        assert_eq!(pod_ev["involvedObject"]["namespace"], "kube-system");
        assert_eq!(pod_ev["involvedObject"]["uid"], "u-1");
    }

    #[tokio::test]
    async fn hung_apiserver_cannot_delay_the_crash_exit_past_the_deadline() {
        // Without the overall deadline, two hung POSTs stack their per-request
        // timeouts and the crash-looping pod exits ~60 s late.
        let events = restore_failed_events("n1", Some(&pod()), "msg", "T");
        let started = std::time::Instant::now();
        post_all(events, Duration::from_millis(50), |_, _| {
            std::future::pending::<anyhow::Result<(StatusCode, String)>>()
        })
        .await;
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_failed_node_post_does_not_stop_the_pod_post() {
        let events = restore_failed_events("n1", Some(&pod()), "msg", "T");
        let mut seen = Vec::new();
        post_all(events, Duration::from_secs(5), |path, _| {
            seen.push(path);
            async { Err(anyhow::anyhow!("boom")) }
        })
        .await;
        assert_eq!(
            seen,
            [
                "/api/v1/namespaces/default/events",
                "/api/v1/namespaces/kube-system/events"
            ]
        );
    }

    const C: NodeCondition = NodeCondition::FrontMapCapacity;

    // A reconcile that fails every 30 s must not create an Event object per
    // attempt: Events are create-only, so that would flood etcd for as long
    // as the fault lasts.
    #[test]
    fn onset_warns_once_and_steady_state_is_silent_until_the_reemit_interval() {
        let t0 = Instant::now();
        let mut t = ConditionTracker::default();
        assert_eq!(t.observe(C, "", true, t0), Some(Transition::Warn));
        for secs in [1, 30, 600, 1799] {
            assert_eq!(
                t.observe(C, "", true, t0 + Duration::from_secs(secs)),
                None,
                "a persisting fault must not post again at +{secs}s"
            );
        }
        assert_eq!(
            t.observe(C, "", true, t0 + REEMIT_INTERVAL),
            Some(Transition::Warn),
            "Events expire after an hour; a long fault must be re-posted to stay visible"
        );
        assert_eq!(
            t.observe(C, "", true, t0 + REEMIT_INTERVAL + Duration::from_secs(1)),
            None,
            "the re-emit timer restarts from the re-emit"
        );
    }

    // The recovery Event is the operator's only signal that the Warning in
    // `kubectl describe node` is no longer true.
    #[test]
    fn recovery_posts_normal_once_and_only_after_a_warning() {
        let t0 = Instant::now();
        let mut t = ConditionTracker::default();
        assert_eq!(
            t.observe(C, "", false, t0),
            None,
            "a healthy node must not emit recovery Events for faults it never had"
        );
        t.observe(C, "", true, t0);
        assert_eq!(t.observe(C, "", false, t0), Some(Transition::Recovered));
        assert_eq!(t.observe(C, "", false, t0), None);
    }

    // A fault that clears and returns is new information; waiting out the
    // re-emit interval would hide the second onset.
    #[test]
    fn flapping_posts_each_onset_and_each_recovery() {
        let t0 = Instant::now();
        let mut t = ConditionTracker::default();
        let seen: Vec<_> = [true, false, true, false]
            .into_iter()
            .map(|failing| t.observe(C, "", failing, t0))
            .collect();
        assert_eq!(
            seen,
            [
                Some(Transition::Warn),
                Some(Transition::Recovered),
                Some(Transition::Warn),
                Some(Transition::Recovered)
            ]
        );
    }

    // Three list-watches share WatchForbidden; one recovering must not
    // announce recovery while another is still forbidden.
    #[test]
    fn scopes_are_tracked_independently() {
        let t0 = Instant::now();
        let mut t = ConditionTracker::default();
        let w = NodeCondition::WatchForbidden;
        assert_eq!(
            t.observe(w, "/api/v1/nodes", true, t0),
            Some(Transition::Warn)
        );
        assert_eq!(
            t.observe(w, "/api/v1/services", true, t0),
            Some(Transition::Warn)
        );
        assert_eq!(
            t.observe(w, "/api/v1/nodes", false, t0),
            Some(Transition::Recovered)
        );
        assert_eq!(
            t.observe(w, "/api/v1/services", true, t0),
            None,
            "the services watch is still forbidden and already reported"
        );
    }

    // A successful apply that left Node addresses out of NODE_ALLOW still has
    // to reach `kubectl describe node`; the egress fragment drop stays
    // disarmed (fail-open) until the operator raises the capacity.
    #[tokio::test]
    async fn an_apply_tick_with_node_allow_overflow_posts_a_capacity_event() {
        let (events, mut rx) = NodeEvents::new("n1");
        events.observe_apply(&Ok(()), Some("NODE_ALLOW is full"));
        let (_, body) = rx.try_recv().expect("overflow must post an Event");
        assert_eq!(body["reason"], "NodeAllowCapacity");
        assert_eq!(body["message"], "NODE_ALLOW is full");
        events.observe_apply(&Ok(()), None);
        let (_, body) = rx.try_recv().expect("fitting again must post a recovery");
        assert_eq!(body["reason"], "NodeAllowCapacityResolved");
        assert_eq!(body["type"], "Normal");
    }

    // If the queue drops a Warning, the condition must be reported on the
    // next observation, not 30 minutes later.
    #[tokio::test]
    async fn a_dropped_warning_is_retried_on_the_next_observation() {
        let (events, mut rx) = NodeEvents::new("n1");
        for _ in 0..QUEUE_CAPACITY {
            events.observe(NodeCondition::LeaseUnavailable, "", Some("x"));
            events.observe(NodeCondition::LeaseUnavailable, "", None);
        }
        // The queue is now full; this Warning is dropped and forgotten.
        events.observe(C, "", Some("full"));
        while rx.try_recv().is_ok() {}
        events.observe(C, "", Some("again"));
        let (_, body) = rx
            .try_recv()
            .expect("the dropped Warning must be re-queued");
        assert_eq!(body["message"], "again");
    }

    // A dropped recovery must be retried, or the Warning stays unresolved in
    // `kubectl describe node` after the problem is fixed.
    #[tokio::test]
    async fn a_dropped_recovery_is_retried_on_the_next_clear_observation() {
        let (events, mut rx) = NodeEvents::new("n1");
        events.observe(C, "", Some("down"));
        for _ in 0..QUEUE_CAPACITY {
            events.observe(NodeCondition::LeaseUnavailable, "", Some("x"));
            events.observe(NodeCondition::LeaseUnavailable, "", None);
        }
        // The queue is full; this recovery is dropped.
        events.observe(C, "", None);
        while rx.try_recv().is_ok() {}
        events.observe(C, "", None);
        let (_, body) = rx
            .try_recv()
            .expect("the dropped recovery must be re-queued");
        assert_eq!(body["type"], "Normal");
        assert_eq!(body["reason"], format!("{}Resolved", C.reason()));
    }

    #[test]
    fn node_condition_events_are_node_scoped_warning_then_normal() {
        // `kubectl describe node` lists Events in `default` by involvedObject.uid.
        let (ns, warn) = node_condition_event("n1", C, &Transition::Warn, "m", "T");
        assert_eq!(ns, "default");
        assert_eq!(warn["involvedObject"]["kind"], "Node");
        assert_eq!(warn["involvedObject"]["uid"], "n1");
        assert_eq!(warn["reason"], "FrontMapCapacity");
        assert_eq!(warn["type"], "Warning");
        let (_, ok) = node_condition_event("n1", C, &Transition::Recovered, "m", "T");
        assert_eq!(ok["type"], "Normal");
        assert_eq!(ok["reason"], "FrontMapCapacityResolved");
    }

    fn front_error(kinds: &[FailureKind]) -> anyhow::Result<()> {
        Err(anyhow::Error::new(FrontWritesFailed {
            failures: kinds
                .iter()
                .enumerate()
                .map(|(i, k)| (*k, format!("front {i} failed")))
                .collect(),
            advice: "; raise --front-map-entries".into(),
        })
        .context("applying"))
    }

    // E2BIG needs a cap change, ENOMEM a memory change; routing both to one
    // reason sends the operator after the wrong knob.
    #[test]
    fn capacity_and_memory_failures_map_to_their_own_reasons() {
        let obs = front_map_observations(&front_error(&[
            FailureKind::Capacity,
            FailureKind::OutOfMemory,
            FailureKind::Other,
        ]));
        let get = |c| obs.iter().find(|(k, _)| *k == c).unwrap().1.clone();
        let cap = get(NodeCondition::FrontMapCapacity).unwrap();
        assert!(cap.contains("front 0") && !cap.contains("front 1"), "{cap}");
        assert!(cap.contains("--front-map-entries"), "{cap}");
        let oom = get(NodeCondition::FrontMapOutOfMemory).unwrap();
        assert!(oom.contains("front 1") && oom.contains("front 2"), "{oom}");
        assert!(!oom.contains("--front-map-entries"), "{oom}");
    }

    #[test]
    fn a_memory_only_failure_clears_the_capacity_condition() {
        let obs = front_map_observations(&front_error(&[FailureKind::OutOfMemory]));
        assert!(obs.contains(&(NodeCondition::FrontMapCapacity, None)));
    }

    // A pass that failed elsewhere (NODE_ALLOW) says nothing about front
    // writes; announcing recovery from it would be false.
    #[test]
    fn unrelated_failures_leave_front_conditions_untouched() {
        assert!(front_map_observations(&Err(anyhow::anyhow!("applying NODE_ALLOW"))).is_empty());
    }

    #[test]
    fn a_clean_pass_clears_both_front_conditions() {
        assert_eq!(front_map_observations(&Ok(())).len(), 2);
        assert!(front_map_observations(&Ok(()))
            .iter()
            .all(|(_, d)| d.is_none()));
    }

    // One Event per node per reason, not one per failing front: with
    // hundreds of fronts the message would otherwise exceed the API limit.
    #[test]
    fn the_message_lists_a_few_fronts_and_counts_the_rest() {
        let obs = front_map_observations(&front_error(&[FailureKind::Capacity; 10]));
        let msg = obs[0].1.clone().unwrap();
        assert!(msg.contains("10 front write(s)"), "{msg}");
        assert!(msg.contains("front 2") && !msg.contains("front 3"), "{msg}");
        assert!(msg.contains("and 7 more"), "{msg}");
    }

    #[test]
    fn without_pod_identity_only_the_node_gets_an_event() {
        let events = restore_failed_events("n1", None, "msg", "T");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].1["involvedObject"]["kind"], "Node");
    }

    #[test]
    fn message_names_map_errno_and_remediation() {
        let failure = RestoreFailure {
            map: "FRONT_META".into(),
            errno: Some(libc::ENOMEM),
            count: 3,
            first: vec![],
        };
        let m = restore_failed_message(&failure);
        assert!(m.contains("FRONT_META"), "{m}");
        assert!(m.contains("ENOMEM"), "{m}");
        assert!(m.contains("raise the pod memory limit"), "{m}");
        assert!(m.contains("keep serving"), "{m}");
    }
}
