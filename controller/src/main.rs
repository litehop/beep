//! beep-controller: the per-node ServiceLB DaemonSet binary
//! (`docs/design/ebpf-lb-dataplane.md`'s "Userspace control plane" section).
//! Loads, attaches, and pins the three tc-bpf classifiers via the `beep`
//! lib (the same load/attach/pin invariants the standalone loader uses),
//! sets `CONFIG`, then watches `Service`(type=LoadBalancer)/`EndpointSlice`/
//! `Node` and programs `FRONT_META`/`FRONT_ENDPOINTS`/`POD_TARGETS` on every
//! change. No persistent proxy loop -- the kernel forwards packets; this
//! process idles between watch events.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Context;
use aya::programs::TcAttachType;
use beep::{
    attach_and_pin, disable_rp_filter, ensure_geneve_iface, ensure_pin_dir, front_map_max_entries,
    load_ebpf, parse_iface_name, populate_config, populate_uplink_config, CLOSED_TCP_TIMEOUT,
    DEFAULT_ENDPOINTS_PER_FRONT, DEFAULT_MAX_FRONTS, DEFAULT_NODE_ALLOW_MAX_ENTRIES,
    DEFAULT_POD_TARGETS_MAX_ENTRIES,
};
use beep_controller::{
    apply::{PinCheck, PinnedMaps},
    event::{report_restore_failure, run_event_poster, NodeCondition, NodeEvents, PodRef},
    lease::{
        confirmed_pruned_ingress, lease_name, list_leases, may_prune, run_lease_loop,
        services_to_prune, withdraw_lease, LeaseTracker, PruneSuspects, LEASE_RENEW,
        PRUNE_JITTER_MAX,
    },
    reconcile::{DesiredEntries, IpCidr, Ipv4Cidr, Ipv6Cidr, NodeContext, PodCidrs},
    seed::{converge_seed, load_or_create_seed, read_config_parity, write_config_parity},
    status::{ensure_node_ingress, update_ingress, ConditionSync, Notice, ServiceGone},
    watch::{
        deleted_service_key, run_list_watch, stale_ingress_key, stale_ingress_keys, FrontQuota,
        PortOwners, ServiceKey, WatchState,
    },
};
use clap::Parser;
use politeia::{
    build_tls_connector, in_cluster_client, parse_kubeconfig, HyperApiClient, IN_CLUSTER_CA_PATH,
    IN_CLUSTER_TOKEN_PATH,
};
use serde_json::Value;

// Heap-profiling build only: routes every allocation through dhat so a
// SIGINT-triggered flush (see `main`) can attribute idle RSS to call sites.
// Not present in the default build -- the shipped binary keeps the system
// allocator.
#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const SEED_POLL: Duration = Duration::from_secs(30);

const DEFAULT_FWD_PENDING_MAX_ENTRIES: u32 = 2048;
const DEFAULT_REV_PENDING_MAX_ENTRIES: u32 = 2048;
const DEFAULT_FLOW_TABLE_MAX_ENTRIES: u32 = 16384;

#[derive(Parser, Debug)]
#[command(
    name = "beep-controller",
    about = "beep ServiceLB DaemonSet: watch Kubernetes, program the dataplane"
)]
struct Args {
    /// The CLIENT-FACING uplink interface(s) (e.g. eth0) -- NOT the Geneve
    /// tunnel device. Repeatable: a node admits client traffic on any
    /// configured uplink and symmetrically returns on the same one
    /// (`docs/decisions/servicelb-multi-symmetric-uplink.md`).
    /// `uplink_egress_return` only fires on the device it's attached to, and
    /// a backend node routes the client reply out its client-facing NIC, not
    /// the tunnel -- attaching this to the tunnel device would leak a raw
    /// backend-sourced reply out the real uplink unencapsulated.
    #[arg(long = "uplink-iface", required_unless_present = "node_prep", value_parser = parse_iface_name)]
    uplink_ifaces: Vec<String>,

    /// Geneve tunnel interface (hook: geneve ingress, both directions).
    #[arg(long, default_value = "geneve0", value_parser = parse_iface_name)]
    geneve_iface: String,

    /// Directory on a bpffs mount where programs/links/maps are pinned.
    #[arg(long, default_value = "/sys/fs/bpf/beep")]
    pin_dir: PathBuf,

    /// Runs ONLY node self-prep -- create `geneve0`, then write
    /// `rp_filter=0` on `all` and `geneve0` -- and exits. This is the
    /// entrypoint the privileged initContainer runs: containerd's default
    /// readonlyPaths mask `/proc/sys` off for the non-privileged main
    /// container, so that write has to happen somewhere privileged before
    /// the main container starts
    /// (`docs/decisions/servicelb-rp-filter-init-container.md`). Makes
    /// `pod_cidr`/`node_ip`/`kubeconfig` below optional, since this mode
    /// never reaches the code that needs them.
    #[arg(long)]
    node_prep: bool,

    /// Cluster pod CIDR (e.g. `10.244.0.0/16` or `fd00:10:244::/56`) --
    /// scopes `POD_TARGETS` membership to endpoints whose pod_ip actually
    /// falls inside it (`reconcile::NodeContext`'s doc comment). Repeat once
    /// per family on a dual-stack cluster; two of the same family is an error.
    #[arg(long = "pod-cidr", value_parser = parse_ip_cidr, required_unless_present = "node_prep")]
    pod_cidr: Vec<IpCidr>,

    /// This node's own address: the LB front IP every `type=LoadBalancer`
    /// Service resolves to on this node (the node-owned-address model,
    /// `ebpf-lb-dataplane.md`), and the value `POD_TARGETS` scopes local
    /// backend membership against.
    #[arg(long = "node-ip", required_unless_present = "node_prep")]
    node_ip: Option<IpAddr>,

    /// Path to an X.509 client-cert kubeconfig for this DaemonSet's watch.
    /// Omit to authenticate with the pod's own ServiceAccount token and
    /// cluster CA (`select_client_source`).
    #[arg(long)]
    kubeconfig: Option<String>,

    /// Namespace holding the `servicelb-flow-hash-seed` Secret: the cluster-wide
    /// key for backend selection, created by the first controller to start
    /// and read by the rest. Must be the namespace `deploy/base/rbac.yaml` grants
    /// Secret access in.
    #[arg(long, default_value = "kube-system")]
    seed_namespace: String,

    /// This node's Kubernetes name: names its liveness Lease
    /// (`beep-node-<name>`), which other controllers use to decide whether
    /// this node may stay in `status.loadBalancer.ingress`.
    #[arg(long, env = "NODE_NAME", required_unless_present = "node_prep")]
    node_name: Option<String>,

    /// This pod's name and namespace (downward API): with both set, a failed
    /// map restore also posts its Event on the pod.
    #[arg(long, env = "POD_NAME")]
    pod_name: Option<String>,

    #[arg(long, env = "POD_NAMESPACE")]
    pod_namespace: Option<String>,

    #[arg(long, env = "POD_UID")]
    pod_uid: Option<String>,

    /// Ports no Service may front on a node address: a front shadows the
    /// host's own listener on that port. A Service port in this list gets a
    /// condition and an Event instead. Pass `0` to disable. Must be the same
    /// on every node.
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "22,2379,6081,6443,8472,10250,51820"
    )]
    reserved_ports: Vec<u16>,

    /// Namespace for the per-node Leases; must be the namespace
    /// `deploy/base/rbac.yaml` grants Lease access in.
    #[arg(long, default_value = "beep-leases")]
    lease_namespace: String,

    /// Created once the first Service, EndpointSlice and Node LISTs have all
    /// completed; the DaemonSet's exec readinessProbe tests for it. Never
    /// removed while the process runs.
    #[arg(long, default_value = "/tmp/beep-ready")]
    ready_file: PathBuf,

    /// `FWD_PENDING` max_entries (see `beep-ebpf`'s doc comment); a
    /// load-time DaemonSet config knob, not baked into the eBPF object.
    #[arg(long, default_value_t = DEFAULT_FWD_PENDING_MAX_ENTRIES)]
    fwd_pending_max_entries: u32,

    /// `REV_PENDING` max_entries (see `beep-ebpf`'s doc comment).
    #[arg(long, default_value_t = DEFAULT_REV_PENDING_MAX_ENTRIES)]
    rev_pending_max_entries: u32,

    /// `FLOW_TABLE` max_entries (see `beep-ebpf`'s doc comment).
    #[arg(
        long,
        env = "BEEP_FLOW_TABLE_MAX_ENTRIES",
        default_value_t = DEFAULT_FLOW_TABLE_MAX_ENTRIES
    )]
    flow_table_max_entries: u32,

    /// Most fronts (front address x Service port x protocol) the node can
    /// hold. Sizes `FRONT_META` (max_fronts rows) and, with
    /// `--endpoints-per-front`, `FRONT_ENDPOINTS` (max_fronts x
    /// endpoints_per_front x 2 rows; the 2 is swap headroom). Both maps are
    /// allocated on use, so unused capacity costs only ~16 B per slot.
    #[arg(long, env = "BEEP_MAX_FRONTS", default_value_t = DEFAULT_MAX_FRONTS)]
    max_fronts: u32,

    /// Endpoints each front is sized for; see `--max-fronts` for the
    /// `FRONT_ENDPOINTS` row formula.
    #[arg(
        long,
        env = "BEEP_ENDPOINTS_PER_FRONT",
        default_value_t = DEFAULT_ENDPOINTS_PER_FRONT
    )]
    endpoints_per_front: u32,

    /// `NODE_ALLOW` max_entries: one entry per node underlay address, so a
    /// dual-stack node costs two (see `beep-ebpf`'s doc comment).
    #[arg(long, default_value_t = DEFAULT_NODE_ALLOW_MAX_ENTRIES)]
    node_allow_max_entries: u32,

    /// `POD_TARGETS` max_entries: one entry per local backend pod IP, so a
    /// dual-stack pod costs two (see `beep-ebpf`'s doc comment).
    #[arg(long, default_value_t = DEFAULT_POD_TARGETS_MAX_ENTRIES)]
    pod_targets_max_entries: u32,

    /// Idle-flow sweep interval for UDP conntrack rows, in seconds: a UDP row
    /// no packet matched for 1-2 intervals is deleted. Never set it below the
    /// longest quiet gap a UDP flow must survive.
    #[arg(
        long,
        env = "BEEP_UDP_IDLE_SWEEP_SECS",
        default_value_t = DEFAULT_UDP_IDLE_SWEEP_SECS,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    udp_idle_sweep_secs: u64,

    /// Idle-flow sweep interval for TCP conntrack rows, in seconds. TCP rows
    /// are marked closed on close (RST, or FIN both ways) and then go with the
    /// UDP sweep; this is the backstop for connections that vanish without
    /// either.
    #[arg(
        long,
        env = "BEEP_TCP_IDLE_SWEEP_SECS",
        default_value_t = DEFAULT_TCP_IDLE_SWEEP_SECS,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    tcp_idle_sweep_secs: u64,
}

const DEFAULT_UDP_IDLE_SWEEP_SECS: u64 = 120;
const DEFAULT_TCP_IDLE_SWEEP_SECS: u64 = 12 * 60 * 60;

fn parse_ipv4_cidr(s: &str) -> Result<Ipv4Cidr, String> {
    let (network, prefix_len) = s
        .split_once('/')
        .ok_or_else(|| format!("expected network_ip/prefix_len, got `{s}`"))?;
    let network: Ipv4Addr = network
        .parse()
        .map_err(|e| format!("pod_cidr network `{network}`: {e}"))?;
    let prefix_len: u8 = prefix_len
        .parse()
        .map_err(|e| format!("pod_cidr prefix_len `{prefix_len}`: {e}"))?;
    if prefix_len > 32 {
        return Err(format!("pod_cidr prefix_len `{prefix_len}` must be 0..=32"));
    }
    Ok(Ipv4Cidr::new(network, prefix_len))
}

/// `--pod-cidr`'s dual-stack parser, same family dispatch as the loader's
/// own `parse_ip_cidr` (`src/main.rs`): the network address's own family,
/// not a separate flag, picks `IpCidr::V4`/`V6`, so an operator configures
/// exactly one CIDR for whichever pod network family this cluster actually
/// runs.
fn parse_ip_cidr(s: &str) -> Result<IpCidr, String> {
    let (network, prefix_len) = s
        .split_once('/')
        .ok_or_else(|| format!("expected network_ip/prefix_len, got `{s}`"))?;
    if network.parse::<Ipv6Addr>().is_ok() {
        let network: Ipv6Addr = network
            .parse()
            .map_err(|e| format!("pod_cidr network `{network}`: {e}"))?;
        let prefix_len: u8 = prefix_len
            .parse()
            .map_err(|e| format!("pod_cidr prefix_len `{prefix_len}`: {e}"))?;
        if prefix_len > 128 {
            return Err(format!(
                "pod_cidr prefix_len `{prefix_len}` must be 0..=128"
            ));
        }
        Ok(IpCidr::V6(Ipv6Cidr::new(network, prefix_len)))
    } else {
        parse_ipv4_cidr(s).map(IpCidr::V4)
    }
}

/// First retry delay after a failed apply. A failed eviction sweep leaves
/// flows pinned to a departed pod, so the first retry is quick.
const RETRY_INITIAL: Duration = Duration::from_secs(1);
/// Cap on the doubling delay: a persistent failure (e.g. a full map) costs one
/// cheap map read-back per 30s, while a transient one still heals within 30s.
const RETRY_MAX: Duration = Duration::from_secs(30);
/// How often the retry task checks whether a retry is due.
const RETRY_POLL: Duration = Duration::from_secs(1);

/// Bounded exponential backoff for re-running a failed reconcile without
/// waiting for a watch event (a quiet cluster may never send one).
#[derive(Default)]
struct RetryBackoff {
    failures: u32,
    retry_at: Option<Instant>,
}

impl RetryBackoff {
    /// A failure while a retry is still pending (a watch event mid-backoff)
    /// keeps the armed deadline and the delay, so an event storm cannot
    /// postpone the retry or inflate the backoff; only a failed attempt at or
    /// past the deadline grows it.
    fn record(&mut self, ok: bool, now: Instant) {
        if ok {
            *self = Self::default();
            return;
        }
        if self.retry_at.is_some_and(|at| now < at) {
            return;
        }
        let delay = RETRY_INITIAL
            .saturating_mul(1u32.checked_shl(self.failures).unwrap_or(u32::MAX))
            .min(RETRY_MAX);
        self.failures = self.failures.saturating_add(1);
        self.retry_at = Some(now + delay);
    }

    fn due(&self, now: Instant) -> bool {
        self.retry_at.is_some_and(|at| now >= at)
    }
}

/// Runs `apply` and records its outcome in `retry`.
fn reconcile_once(
    apply: impl FnOnce() -> anyhow::Result<()>,
    retry: &Mutex<RetryBackoff>,
    now: Instant,
) {
    let result = apply();
    if let Err(e) = &result {
        eprintln!("controller: applying reconciled maps failed (will retry): {e:#}");
    }
    retry.lock().unwrap().record(result.is_ok(), now);
}

/// Runs `run` only when a retry is due; returns whether it ran.
fn retry_tick(retry: &Mutex<RetryBackoff>, now: Instant, run: impl FnOnce()) -> bool {
    let due = retry.lock().unwrap().due(now);
    if due {
        run();
    }
    due
}

/// The desired state the maps were last successfully programmed to; `None`
/// before the first apply and after a failed one.
type LastApplied = Mutex<Option<DesiredEntries>>;

/// Whether `desired` needs an apply. An apply of a state identical to the last
/// successful one reads back every map and writes nothing, so a watch event
/// that changed nothing the dataplane sees (a Service status echo, an
/// unrelated EndpointSlice) skips it. `force` is for ticks that apply for a
/// reason other than a changed state, such as a swapped front's previous
/// generation outliving its grace.
fn needs_apply(last: Option<&DesiredEntries>, desired: &DesiredEntries, force: bool) -> bool {
    force || last != Some(desired)
}

/// Whether the pin check demands a full apply. A re-pin also forgets the last
/// applied state: it describes the old, detached maps, not the new ones.
fn pin_check_forces_apply(check: PinCheck, last_applied: &LastApplied) -> bool {
    match check {
        PinCheck::Steady => false,
        PinCheck::ResyncDue => true,
        PinCheck::Repinned(_) => {
            *last_applied.lock().unwrap() = None;
            true
        }
    }
}

fn pins_force_apply(maps: &Mutex<PinnedMaps>, last_applied: &LastApplied) -> bool {
    let check = maps.lock().unwrap().check_pins(Instant::now());
    pin_check_forces_apply(check, last_applied)
}

fn apply_reconcile(
    state: &Mutex<WatchState>,
    maps: &Mutex<PinnedMaps>,
    retry: &Mutex<RetryBackoff>,
    last_applied: &LastApplied,
    node: &NodeContext,
    events: &NodeEvents,
    force: bool,
) {
    let force = pins_force_apply(maps, last_applied) || force;
    let desired = state.lock().unwrap().desired(node);
    if !needs_apply(last_applied.lock().unwrap().as_ref(), &desired, force) {
        return;
    }
    warn_on_rejected_endpoints(&desired, node);
    let mut applied = false;
    reconcile_once(
        || {
            let (result, node_allow_overflow) = {
                let mut maps = maps.lock().unwrap();
                let result = maps.apply(&desired);
                (result, maps.node_allow_overflow().map(str::to_owned))
            };
            events.observe_front_result(&result);
            events.observe(
                NodeCondition::NodeAllowCapacity,
                "",
                node_allow_overflow.as_deref(),
            );
            applied = result.is_ok();
            result
        },
        retry,
        Instant::now(),
    );
    *last_applied.lock().unwrap() = applied.then_some(desired);
}

/// How long a watch event waits for more before the reconcile runs: a rollout
/// delivers dozens of EndpointSlice updates within milliseconds, and one
/// reconcile after them replaces one per event.
const RECONCILE_DEBOUNCE: Duration = Duration::from_millis(75);

/// Coalesces reconcile requests from the watch handlers into batches.
#[derive(Default)]
struct ReconcileTrigger {
    wake: tokio::sync::Notify,
    dirty: std::sync::atomic::AtomicBool,
}

impl ReconcileTrigger {
    fn request(&self) {
        self.dirty.store(true, std::sync::atomic::Ordering::SeqCst);
        self.wake.notify_one();
    }

    /// Resolves once per batch of requests: after the first one, waits
    /// `RECONCILE_DEBOUNCE` for the rest. State changes made before it
    /// resolves are covered by the reconcile it triggers; a request made
    /// during the wait does not cause a second one.
    async fn next_batch(&self) {
        loop {
            self.wake.notified().await;
            tokio::time::sleep(RECONCILE_DEBOUNCE).await;
            if self.dirty.swap(false, std::sync::atomic::Ordering::SeqCst) {
                return;
            }
        }
    }
}

/// Everything the reconcile loop reads or writes besides its trigger.
struct ReconcileContext {
    client: Arc<HyperApiClient>,
    pending: Arc<Mutex<PublishRetry>>,
    state: Arc<Mutex<WatchState>>,
    maps: Arc<Mutex<PinnedMaps>>,
    retry: Arc<Mutex<RetryBackoff>>,
    last_applied: Arc<LastApplied>,
    node: NodeContext,
    events: NodeEvents,
}

/// Reconciles once per batch of watch events. Never returns.
async fn run_reconcile_loop(
    trigger: Arc<ReconcileTrigger>,
    cx: ReconcileContext,
) -> anyhow::Result<()> {
    loop {
        trigger.next_batch().await;
        apply_reconcile(
            &cx.state,
            &cx.maps,
            &cx.retry,
            &cx.last_applied,
            &cx.node,
            &cx.events,
            false,
        );
        publish_quota_changes(&cx.client, &cx.pending, &cx.state, &cx.node);
    }
}

/// Re-runs the full reconcile whenever `retry` says a failed apply is due, and
/// once a swapped front's previous generation has outlived its grace (a quiet
/// cluster sends no event that would delete it).
/// Never returns; `Result` only so it joins with the watches.
async fn run_retry_loop(
    state: Arc<Mutex<WatchState>>,
    maps: Arc<Mutex<PinnedMaps>>,
    retry: Arc<Mutex<RetryBackoff>>,
    last_applied: Arc<LastApplied>,
    node: NodeContext,
    events: NodeEvents,
) -> anyhow::Result<()> {
    loop {
        tokio::time::sleep(RETRY_POLL).await;
        let ran = retry_tick(&retry, Instant::now(), || {
            apply_reconcile(&state, &maps, &retry, &last_applied, &node, &events, true)
        });
        follow_up_tick(
            ran,
            || {
                maps.lock()
                    .unwrap()
                    .previous_generations_due(Instant::now())
            },
            || apply_reconcile(&state, &maps, &retry, &last_applied, &node, &events, true),
        );
        if pins_force_apply(&maps, &last_applied) {
            apply_reconcile(&state, &maps, &retry, &last_applied, &node, &events, true);
        }
    }
}

/// Runs `reconcile` when a swapped front's previous generation has outlived
/// its grace, unless a retry already reconciled on this tick (that pass has
/// already deleted whatever was due). `grace_expired` is only asked when no
/// retry ran.
fn follow_up_tick(ran: bool, grace_expired: impl FnOnce() -> bool, reconcile: impl FnOnce()) {
    if !ran && grace_expired() {
        reconcile();
    }
}

/// Re-reads the seed Secret every `SEED_POLL` and converges CONFIG on it, so a
/// rotation or deletion cannot leave this node hashing with a seed the rest
/// of the cluster (or a restarting node) no longer uses. A failed pass keeps
/// the current seed and is retried on the next tick.
async fn run_seed_loop(
    client: Arc<HyperApiClient>,
    namespace: String,
    pin_dir: PathBuf,
    mut current: u64,
) -> anyhow::Result<()> {
    loop {
        tokio::time::sleep(SEED_POLL).await;
        current = converge_seed(&client, &namespace, &pin_dir, current).await;
    }
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Index of the wall-clock interval `unix_secs` falls in. A sweep is due when
/// this exceeds the index of the last one.
fn sweep_bucket(unix_secs: u64, interval_secs: u64) -> u64 {
    unix_secs / interval_secs
}

/// Logs the `FLOW_TABLE` refusal counter and occupancy (`scanned` rows of the
/// pinned table's `max_entries`): always when `always`, and as a WARN whenever
/// promotions were refused since the last call or the table is at least 90 %
/// full. A full table silently looks like a client-side connect failure.
fn log_flow_table_pressure(
    maps: &Mutex<PinnedMaps>,
    scanned: usize,
    before: &mut FlowTableMark,
    always: bool,
) {
    let pressure = maps.lock().unwrap().flow_table_pressure();
    let (refused, new_flows, max) = match pressure {
        Ok(p) => p,
        Err(e) => {
            eprintln!("controller: WARN reading the flow-table counters failed: {e:#}");
            return;
        }
    };
    let warn = beep_common::table_pressure_warn(refused, before.refused, scanned, max);
    if warn || always {
        let rate = beep_common::new_flows_rate(
            new_flows,
            before.new_flows,
            before.at.elapsed().as_secs_f64(),
        )
        .map_or(String::new(), |r| format!(" ({r:.2}/s)"));
        eprintln!(
            "controller: {}flow table: refused={refused} (+{}) new_flows={new_flows}{rate} \
             occupancy={scanned}/{max}",
            if warn { "WARN " } else { "" },
            refused.saturating_sub(before.refused),
        );
        *before = FlowTableMark {
            refused,
            new_flows: Some(new_flows),
            at: Instant::now(),
        };
    } else {
        before.refused = refused;
        if before.new_flows.is_none() {
            before.new_flows = Some(new_flows);
            before.at = Instant::now();
        }
    }
}

/// The counters and time of the last `log_flow_table_pressure` line. The
/// new-flow baseline is seeded by the first read (`None` until then) and moves
/// only when a line is logged, so its rate always spans the interval between
/// two samples.
struct FlowTableMark {
    refused: u64,
    new_flows: Option<u64>,
    at: Instant,
}

/// Idle-GC of `FLOW_TABLE`: per protocol class, every interval delete the rows
/// whose parity bit differs from the class's global parity (rows no packet
/// matched since the previous flip), then flip that parity in `CONFIG`. A
/// failed pass leaves the parity alone and is retried next interval. The
/// parity is read back from `CONFIG` and the sweeps run on wall-clock interval
/// boundaries (`sweep_bucket`), so neither depends on the process's uptime: a
/// controller restarted more often than the TCP interval still sweeps.
async fn run_idle_sweep_loop(
    maps: Arc<Mutex<PinnedMaps>>,
    pin_dir: PathBuf,
    udp_interval: Duration,
    tcp_interval: Duration,
) -> anyhow::Result<()> {
    let start = unix_secs();
    let mut classes = Vec::new();
    for (proto, name, interval) in [
        (beep_common::IPPROTO_UDP, "udp", udp_interval),
        (beep_common::IPPROTO_TCP, "tcp", tcp_interval),
    ] {
        let secs = interval.as_secs().max(1);
        let parity = read_config_parity(&pin_dir, proto)
            .with_context(|| format!("reading the pinned {name} idle-sweep parity"))?;
        classes.push((proto, name, secs, sweep_bucket(start, secs), parity));
    }
    let closed_secs = CLOSED_TCP_TIMEOUT.as_secs().max(1);
    let mut closed_bucket = sweep_bucket(start, closed_secs);
    let mut closed_seen = HashSet::new();
    let mut flow_mark = FlowTableMark {
        refused: 0,
        new_flows: None,
        at: Instant::now(),
    };
    loop {
        let next = classes
            .iter()
            .map(|(_, _, secs, bucket, _)| (bucket + 1) * secs)
            .chain([(closed_bucket + 1) * closed_secs])
            .min()
            .expect("two classes");
        tokio::time::sleep(Duration::from_secs(next.saturating_sub(unix_secs()).max(1))).await;
        let now = unix_secs();
        for (proto, name, secs, bucket, parity) in classes.iter_mut() {
            if sweep_bucket(now, *secs) <= *bucket {
                continue;
            }
            *bucket = sweep_bucket(now, *secs);
            let started = Instant::now();
            let gc = beep_common::GcParity {
                udp: if *proto == beep_common::IPPROTO_UDP {
                    *parity
                } else {
                    false
                },
                tcp: if *proto == beep_common::IPPROTO_TCP {
                    *parity
                } else {
                    false
                },
            };
            let swept = maps.lock().unwrap().sweep_idle_flows(*proto, gc);
            match swept {
                Ok((scanned, deleted)) => {
                    match write_config_parity(&pin_dir, *proto, !*parity) {
                        Ok(()) => *parity = !*parity,
                        Err(e) => eprintln!(
                            "controller: WARN flipping {name} idle-sweep parity failed: {e:#}"
                        ),
                    }
                    eprintln!(
                        "controller: idle sweep {name}: scanned {scanned} flow rows, deleted \
                         {deleted}, took {:?}",
                        started.elapsed()
                    );
                    log_flow_table_pressure(&maps, scanned, &mut flow_mark, true);
                }
                Err(e) => eprintln!("controller: WARN {name} idle sweep failed: {e:#}"),
            }
        }
        if sweep_bucket(now, closed_secs) > closed_bucket {
            closed_bucket = sweep_bucket(now, closed_secs);
            let started = Instant::now();
            let swept = maps.lock().unwrap().sweep_closed_flows(&mut closed_seen);
            match swept {
                Ok((scanned, deleted)) => {
                    if deleted > 0 {
                        eprintln!(
                            "controller: closed-row sweep: scanned {scanned} flow rows, \
                             deleted {deleted}, took {:?}",
                            started.elapsed()
                        );
                    }
                    log_flow_table_pressure(&maps, scanned, &mut flow_mark, false);
                }
                Err(e) => eprintln!("controller: WARN closed-row sweep failed: {e:#}"),
            }
        }
    }
}

/// Removes ingress entries of nodes with no live Lease from every tracked
/// Service. Skipped until this process has observed leases for a full
/// duration and sees its own Lease renewing: if the Lease path is broken
/// (e.g. RBAC) every node would otherwise look dead.
async fn run_prune_loop(
    client: Arc<HyperApiClient>,
    state: Arc<Mutex<WatchState>>,
    namespace: String,
    node_name: String,
) -> anyhow::Result<()> {
    let own_lease = lease_name(&node_name);
    let mut tracker = LeaseTracker::new(Instant::now());
    let suspects = Mutex::new(PruneSuspects::default());
    loop {
        let jitter_ms = beep::random_seed().unwrap_or(0) % PRUNE_JITTER_MAX.as_millis() as u64;
        tokio::time::sleep(LEASE_RENEW + Duration::from_millis(jitter_ms)).await;
        match list_leases(&client, &namespace).await {
            Ok(listed) => tracker.observe(listed, Instant::now()),
            Err(e) => {
                eprintln!("controller: WARN listing node Leases failed: {e:#}");
                continue;
            }
        }
        let now = Instant::now();
        if !may_prune(&tracker, &own_lease, now) {
            suspects.lock().unwrap().reset();
            continue;
        }
        let published = state.lock().unwrap().published_ingress_ips();
        for key in services_to_prune(published, tracker.leases(), now) {
            let result = update_ingress(
                &client,
                &key.namespace,
                &key.name,
                None,
                |existing| {
                    confirmed_pruned_ingress(
                        existing,
                        tracker.leases(),
                        now,
                        &mut suspects.lock().unwrap(),
                    )
                },
                None,
            )
            .await;
            if let Err(e) = result {
                eprintln!(
                    "controller: WARN pruning dead nodes from {}/{} failed: {e:#}",
                    key.namespace, key.name
                );
            }
        }
        suspects.lock().unwrap().end_pass();
    }
}

/// A rejected endpoint is nearly always a misconfigured `--pod-cidr` (every
/// endpoint on every node gets rejected the same way), not a one-off bad
/// actor -- see `RejectedEndpoint`'s doc comment. Without this, that
/// misconfiguration empties `POD_TARGETS` and drops every forward packet at
/// decap admission with nothing in any log naming why.
fn warn_on_rejected_endpoints(desired: &DesiredEntries, node: &NodeContext) {
    if desired.rejected.is_empty() {
        return;
    }
    let pod_ips: Vec<String> = desired
        .rejected
        .iter()
        .map(|r| r.pod_ip.to_string())
        .collect();
    eprintln!(
        "controller: WARN {} endpoint(s) rejected from POD_TARGETS: pod_ip [{}] outside \
         configured pod_cidr {} -- double check --pod-cidr matches this cluster's real pod \
         network (deploy/README.md's pod-cidr gotcha)",
        desired.rejected.len(),
        pod_ips.join(", "),
        node.pod_cidr
    );
}

/// Whether a Node event actually changed the set of addresses THIS node's
/// own Node object reports -- `on_node`'s decision on whether to republish
/// `status.loadBalancer.ingress` for every tracked Service. A Node event
/// that leaves this node's own addresses unchanged (a label-only update,
/// or the same address redelivered) must not trigger a redundant status
/// write for every Service just because *some* Node event fired.
fn own_node_ips_changed(before: &[IpAddr], after: &[IpAddr]) -> bool {
    let before: HashSet<&IpAddr> = before.iter().collect();
    let after: HashSet<&IpAddr> = after.iter().collect();
    before != after
}

/// Re-asserts this node's own address(es) in `status.loadBalancer.ingress`
/// for the ONE Service `key` that just changed -- not every tracked
/// Service -- since a Service watch event only ever means that Service's
/// own status could be stale. `own_ips`/`desired_ips` are
/// `WatchState::own_node_ips`/`ips_to_publish`'s outputs: a single
/// `ensure_node_ingress` call both publishes every family `key` currently
/// fronts on this node and prunes any of this node's own entries for a
/// family it stopped fronting (`status::merged_ingress`'s doc comment).
/// `tokio::spawn`s rather than awaiting inline in the (synchronous)
/// watch-event callback: `run_list_watch`'s `on_event` is a plain `FnMut`,
/// not an async fn, so a network round trip here can't be awaited inline
/// without blocking the single `current_thread` runtime this process's
/// other two list-watches also depend on.
#[allow(clippy::too_many_arguments)]
fn publish_ingress(
    client: &Arc<HyperApiClient>,
    pending: &Arc<Mutex<PublishRetry>>,
    key: ServiceKey,
    own_ips: Vec<IpAddr>,
    desired_ips: Vec<IpAddr>,
    conditions: (Vec<Notice>, String),
    clear: bool,
    seed: Option<Value>,
) {
    let client = Arc::clone(client);
    let pending = Arc::clone(pending);
    tokio::spawn(async move {
        let (notices, node_name) = conditions;
        let result = ensure_node_ingress(
            &client,
            &key.namespace,
            &key.name,
            &own_ips,
            &desired_ips,
            seed,
            ConditionSync {
                fronted: !clear,
                notices: &notices,
                node: &node_name,
            },
        )
        .await;
        if let Err(e) = &result {
            eprintln!(
                "controller: publishing status.loadBalancer.ingress for {}/{} failed (will retry): {e:#}",
                key.namespace, key.name
            );
        }
        pending
            .lock()
            .unwrap()
            .record(&key, attempt_done(clear, &result), clear, Instant::now());
    });
}

/// Whether a publish/clear attempt needs no retry. A clear of a deleted
/// Service has nothing left to clear; retrying it would 404 forever.
fn attempt_done(clear: bool, result: &anyhow::Result<()>) -> bool {
    match result {
        Ok(()) => true,
        Err(e) => clear && e.downcast_ref::<ServiceGone>().is_some(),
    }
}

/// Publishes `key`'s ingress from the current state. `seed` is the Service
/// object the triggering watch event carried, if any.
fn publish_ingress_for(
    client: &Arc<HyperApiClient>,
    pending: &Arc<Mutex<PublishRetry>>,
    state: &Mutex<WatchState>,
    node: &NodeContext,
    key: ServiceKey,
    seed: Option<Value>,
) {
    let (own_ips, desired_ips, conditions) = {
        let state = state.lock().unwrap();
        if !state.ingress_decidable() {
            return;
        }
        (
            state.own_node_ips(node.node_ip),
            state.ips_to_publish(&key, node.node_ip),
            (state.notices(&key), state.node_name.clone()),
        )
    };
    publish_ingress(
        client,
        pending,
        key,
        own_ips,
        desired_ips,
        conditions,
        false,
        seed,
    );
}

/// Withdraws this node's own entries from `key`'s ingress: a Service that left
/// `type=LoadBalancer` is no longer fronted. Other nodes' entries are theirs to
/// withdraw (`status::merged_ingress` with no desired addresses).
fn clear_ingress_for(
    client: &Arc<HyperApiClient>,
    pending: &Arc<Mutex<PublishRetry>>,
    state: &Mutex<WatchState>,
    node: &NodeContext,
    key: ServiceKey,
) {
    let Some(own_ips) = ingress_clear_ips(&state.lock().unwrap(), node.node_ip) else {
        pending.lock().unwrap().defer_clear(&key);
        return;
    };
    publish_ingress(
        client,
        pending,
        key,
        own_ips,
        Vec::new(),
        (Vec::new(), String::new()),
        true,
        None,
    );
}

/// The addresses a clear must withdraw, or `None` while they are not yet
/// known: before the Node LIST completes `own_node_ips` holds only
/// `--node-ip`'s family, so an early clear would leave this node's other-family
/// entry behind.
fn ingress_clear_ips(state: &WatchState, node_ip: IpAddr) -> Option<Vec<IpAddr>> {
    state
        .ingress_decidable()
        .then(|| state.own_node_ips(node_ip))
}

/// What to do with one Service's published ingress.
#[derive(Debug, PartialEq, Eq)]
enum IngressWork {
    /// Re-assert this node's entries for the families it fronts.
    Publish,
    /// Withdraw this node's entries: the Service left `type=LoadBalancer`.
    Clear,
    /// Nothing to publish or clear: stop retrying.
    Forget,
}

/// The work a Service watch event calls for. A delete forgets any pending
/// retry; a non-LB Service still carrying ingress is cleared.
fn service_event_work(
    changed: Option<ServiceKey>,
    event: &Value,
) -> Vec<(IngressWork, ServiceKey)> {
    changed
        .map(|key| (IngressWork::Publish, key))
        .into_iter()
        .chain(stale_ingress_key(event).map(|key| (IngressWork::Clear, key)))
        .chain(deleted_service_key(event).map(|key| (IngressWork::Forget, key)))
        .collect()
}

/// The other Services whose port ownership an event changed (a loser promoted
/// when the older Service went away, or demoted by a newly created one), whose
/// ingress and conditions need re-asserting. `changed` is already republished.
fn ports_affected(
    state: &Mutex<WatchState>,
    owners_before: &PortOwners,
    changed: Option<&ServiceKey>,
) -> Vec<ServiceKey> {
    let mut keys = state
        .lock()
        .unwrap()
        .services_with_changed_ports(owners_before);
    keys.retain(|key| Some(key) != changed);
    keys
}

/// `service_event_work` over a complete Service LIST.
fn services_relist_work(keys: Vec<ServiceKey>, items: &[Value]) -> Vec<(IngressWork, ServiceKey)> {
    keys.into_iter()
        .map(|key| (IngressWork::Publish, key))
        .chain(
            stale_ingress_keys(items)
                .into_iter()
                .map(|key| (IngressWork::Clear, key)),
        )
        .collect()
}

/// What a retry of a failed publish (`clear == false`) or clear
/// (`clear == true`) should do now. A Service that is tracked again is
/// published whatever failed; an untracked one still has a stale ingress to
/// clear if a clear failed, and nothing to do if a publish failed.
fn retry_work(tracked: bool, clear: bool) -> IngressWork {
    match (tracked, clear) {
        (true, _) => IngressWork::Publish,
        (false, true) => IngressWork::Clear,
        (false, false) => IngressWork::Forget,
    }
}

fn run_ingress_work(
    client: &Arc<HyperApiClient>,
    pending: &Arc<Mutex<PublishRetry>>,
    state: &Mutex<WatchState>,
    node: &NodeContext,
    work: IngressWork,
    key: ServiceKey,
    seed: Option<Value>,
) {
    match work {
        IngressWork::Publish => publish_ingress_for(client, pending, state, node, key, seed),
        IngressWork::Clear => clear_ingress_for(client, pending, state, node, key),
        IngressWork::Forget => pending
            .lock()
            .unwrap()
            .record(&key, true, false, Instant::now()),
    }
}

/// Why a Service is tracked for retry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    /// A publish (`clear == false`) or clear (`clear == true`) that failed;
    /// the retry loop re-issues it on the shared `RetryBackoff`.
    Failed { clear: bool },
    /// A clear postponed until the Node LIST completes. Nothing failed, so it
    /// neither arms nor escalates the backoff; `after_list` replays it.
    DeferredClear,
}

/// Services whose ingress publish or clear failed, retried with `RetryBackoff`
/// delays until it succeeds: without it a node that just lost its last
/// `externalTrafficPolicy: Local` pod, or a Service that left `LoadBalancer`,
/// stays advertised until the next event. Clears deferred until the LISTs
/// complete are held separately and never count as failures.
#[derive(Default)]
struct PublishRetry {
    keys: HashMap<ServiceKey, Pending>,
    backoff: RetryBackoff,
}

impl PublishRetry {
    fn record(&mut self, key: &ServiceKey, ok: bool, clear: bool, now: Instant) {
        if ok {
            self.keys.remove(key);
            self.reset_if_no_failures();
        } else {
            self.keys.insert(key.clone(), Pending::Failed { clear });
            self.backoff.record(false, now);
        }
    }

    fn defer_clear(&mut self, key: &ServiceKey) {
        self.keys.insert(key.clone(), Pending::DeferredClear);
        self.reset_if_no_failures();
    }

    fn reset_if_no_failures(&mut self) {
        if !self
            .keys
            .values()
            .any(|p| matches!(p, Pending::Failed { .. }))
        {
            self.backoff = RetryBackoff::default();
        }
    }

    /// The failed keys to retry now, each with whether it was a clear. Disarms
    /// the deadline so the next poll does not retry while these are in flight;
    /// a failure re-arms it.
    fn take_due(&mut self, now: Instant) -> Vec<(ServiceKey, bool)> {
        if !self.backoff.due(now) {
            return Vec::new();
        }
        self.backoff.retry_at = None;
        self.keys
            .iter()
            .filter_map(|(k, p)| match p {
                Pending::Failed { clear } => Some((k.clone(), *clear)),
                Pending::DeferredClear => None,
            })
            .collect()
    }

    /// Keys with an outstanding clear, including clears deferred until the
    /// LISTs complete.
    fn pending_clears(&self) -> Vec<ServiceKey> {
        self.keys
            .iter()
            .filter(|(_, p)| matches!(p, Pending::Failed { clear: true } | Pending::DeferredClear))
            .map(|(k, _)| k.clone())
            .collect()
    }
}

/// Retries failed ingress publishes and clears when due. Never returns.
async fn run_publish_retry_loop(
    client: Arc<HyperApiClient>,
    pending: Arc<Mutex<PublishRetry>>,
    state: Arc<Mutex<WatchState>>,
    node: NodeContext,
) -> anyhow::Result<()> {
    loop {
        tokio::time::sleep(RETRY_POLL).await;
        let due = pending.lock().unwrap().take_due(Instant::now());
        if due.is_empty() {
            continue;
        }
        let tracked: HashSet<ServiceKey> =
            state.lock().unwrap().service_keys().into_iter().collect();
        for (key, clear) in due {
            let work = retry_work(tracked.contains(&key), clear);
            run_ingress_work(&client, &pending, &state, &node, work, key, None);
        }
    }
}

/// Re-publishes every tracked Service's ingress when this node's own address
/// set differs from `before` (e.g. its second family just resolved): a
/// Service added before that resolution never gets another chance to
/// publish the newly-resolved family. Services whose ingress depends on local
/// pods (`externalTrafficPolicy: Local`) are re-published on every Node event:
/// resolving this node's own Node entry changes what "local" means without
/// necessarily changing its address set.
fn republish_if_own_ips_changed(
    client: &Arc<HyperApiClient>,
    pending: &Arc<Mutex<PublishRetry>>,
    state: &Mutex<WatchState>,
    node: &NodeContext,
    before: &[IpAddr],
) {
    let after = state.lock().unwrap().own_node_ips(node.node_ip);
    // Bound to a `let` rather than locked inline in the `for` head: a
    // `for`-loop scrutinee's temporaries live for the whole loop, so an
    // inline lock would be held across every iteration and deadlock on the
    // lock inside `publish_ingress_for`.
    let keys = if own_node_ips_changed(before, &after) {
        state.lock().unwrap().service_keys()
    } else {
        state.lock().unwrap().local_policy_service_keys()
    };
    for key in keys {
        publish_ingress_for(client, pending, state, node, key, None);
    }
}

/// Re-publishes the Services whose over-quota condition appeared, changed or
/// cleared in the last reconcile.
fn publish_quota_changes(
    client: &Arc<HyperApiClient>,
    pending: &Arc<Mutex<PublishRetry>>,
    state: &Mutex<WatchState>,
    node: &NodeContext,
) {
    let keys = state.lock().unwrap().take_quota_changed();
    for key in keys {
        publish_ingress_for(client, pending, state, node, key, None);
    }
}

/// Creates the readiness marker once every initial LIST has completed.
/// Returns whether the node is ready.
fn sync_ready_marker(state: &Mutex<WatchState>, path: &Path) -> std::io::Result<bool> {
    if !state.lock().unwrap().ingress_decidable() {
        return Ok(false);
    }
    std::fs::write(path, b"")?;
    Ok(true)
}

/// Run after each LIST: when it completed the last outstanding one, the
/// node becomes ready and every Service's ingress, withheld until now, is
/// published.
fn after_list(
    client: &Arc<HyperApiClient>,
    pending: &Arc<Mutex<PublishRetry>>,
    state: &Mutex<WatchState>,
    node: &NodeContext,
    ready_file: &Path,
    was_ready: bool,
) {
    if let Err(e) = sync_ready_marker(state, ready_file) {
        eprintln!(
            "controller: WARN writing readiness marker {} failed: {e:#}",
            ready_file.display()
        );
    }
    if !was_ready && state.lock().unwrap().ingress_decidable() {
        let keys = state.lock().unwrap().service_keys();
        for key in &keys {
            publish_ingress_for(client, pending, state, node, key.clone(), None);
        }
        let clears = pending.lock().unwrap().pending_clears();
        for key in clears.into_iter().filter(|k| !keys.contains(k)) {
            clear_ingress_for(client, pending, state, node, key);
        }
    }
}

/// Runs the three list-watches (Service/EndpointSlice/Node) concurrently on
/// this task, forever -- there is no persistent proxy loop to hand control
/// back to (`ebpf-lb-dataplane.md`'s "Userspace control plane" section). In
/// practice this never returns; it's declared `Result` rather than `!` for
/// the same reason `run_list_watch` is (see that function's doc comment).
async fn run_controller_loop(
    client: Arc<HyperApiClient>,
    state: Arc<Mutex<WatchState>>,
    maps: Arc<Mutex<PinnedMaps>>,
    node: NodeContext,
    ready_file: PathBuf,
    events: NodeEvents,
) -> anyhow::Result<()> {
    let retry = Arc::new(Mutex::new(RetryBackoff::default()));
    let pending = Arc::new(Mutex::new(PublishRetry::default()));
    let last_applied = Arc::new(LastApplied::default());
    let trigger = Arc::new(ReconcileTrigger::default());
    let on_service = {
        let state = Arc::clone(&state);
        let trigger = Arc::clone(&trigger);
        let client = Arc::clone(&client);
        let pending = Arc::clone(&pending);
        move |event: Value| {
            let owners_before = state.lock().unwrap().port_owners();
            let changed = state.lock().unwrap().apply_service_event(&event);
            let promoted = ports_affected(&state, &owners_before, changed.as_ref());
            trigger.request();
            let changed_key = changed.clone();
            let work = service_event_work(changed, &event)
                .into_iter()
                .chain(promoted.into_iter().map(|key| (IngressWork::Publish, key)));
            for (work, key) in work {
                let seed = (work == IngressWork::Publish && Some(&key) == changed_key.as_ref())
                    .then(|| event["object"].clone());
                run_ingress_work(&client, &pending, &state, &node, work, key, seed);
            }
        }
    };
    let on_services_relist = {
        let state = Arc::clone(&state);
        let maps = Arc::clone(&maps);
        let retry = Arc::clone(&retry);
        let last_applied = Arc::clone(&last_applied);
        let events = events.clone();
        let client = Arc::clone(&client);
        let pending = Arc::clone(&pending);
        let ready_file = ready_file.clone();
        move |items: Vec<Value>| {
            let was_ready = state.lock().unwrap().ingress_decidable();
            let keys = state.lock().unwrap().replace_services(&items)?;
            apply_reconcile(&state, &maps, &retry, &last_applied, &node, &events, false);
            publish_quota_changes(&client, &pending, &state, &node);
            for (work, key) in services_relist_work(keys, &items) {
                run_ingress_work(&client, &pending, &state, &node, work, key, None);
            }
            after_list(&client, &pending, &state, &node, &ready_file, was_ready);
            Ok(())
        }
    };
    let on_endpoint_slice = {
        let state = Arc::clone(&state);
        let trigger = Arc::clone(&trigger);
        let client = Arc::clone(&client);
        let pending = Arc::clone(&pending);
        move |event: Value| {
            let local_policy_key = state.lock().unwrap().apply_endpoint_slice_event(&event);
            trigger.request();
            if let Some(key) = local_policy_key {
                publish_ingress_for(&client, &pending, &state, &node, key, None);
            }
        }
    };
    let on_endpoint_slices_relist = {
        let state = Arc::clone(&state);
        let maps = Arc::clone(&maps);
        let retry = Arc::clone(&retry);
        let last_applied = Arc::clone(&last_applied);
        let events = events.clone();
        let client = Arc::clone(&client);
        let pending = Arc::clone(&pending);
        let ready_file = ready_file.clone();
        move |items: Vec<Value>| {
            let was_ready = state.lock().unwrap().ingress_decidable();
            state.lock().unwrap().replace_endpoint_slices(&items)?;
            apply_reconcile(&state, &maps, &retry, &last_applied, &node, &events, false);
            publish_quota_changes(&client, &pending, &state, &node);
            let keys = state.lock().unwrap().local_policy_service_keys();
            for key in keys {
                publish_ingress_for(&client, &pending, &state, &node, key, None);
            }
            after_list(&client, &pending, &state, &node, &ready_file, was_ready);
            Ok(())
        }
    };
    let on_node = {
        let state = Arc::clone(&state);
        let trigger = Arc::clone(&trigger);
        let client = Arc::clone(&client);
        let pending = Arc::clone(&pending);
        move |event: Value| {
            let before = state.lock().unwrap().own_node_ips(node.node_ip);
            state.lock().unwrap().apply_node_event(&event);
            trigger.request();
            republish_if_own_ips_changed(&client, &pending, &state, &node, &before);
        }
    };
    // Every Node LIST replaces the node set and marks it known
    // (`nodes_listed`), then reconciles immediately so a genuinely node-less
    // cluster's correct (destructive) diff runs right away instead of
    // waiting on the next event (`WatchState::desired`'s doc comment).
    let on_nodes_relist = {
        let state = Arc::clone(&state);
        let maps = Arc::clone(&maps);
        let retry = Arc::clone(&retry);
        let last_applied = Arc::clone(&last_applied);
        let events = events.clone();
        let client = Arc::clone(&client);
        let pending = Arc::clone(&pending);
        let ready_file = ready_file.clone();
        move |items: Vec<Value>| {
            let was_ready = state.lock().unwrap().ingress_decidable();
            let before = state.lock().unwrap().own_node_ips(node.node_ip);
            state.lock().unwrap().replace_nodes(&items, node.node_ip)?;
            apply_reconcile(&state, &maps, &retry, &last_applied, &node, &events, false);
            publish_quota_changes(&client, &pending, &state, &node);
            republish_if_own_ips_changed(&client, &pending, &state, &node, &before);
            after_list(&client, &pending, &state, &node, &ready_file, was_ready);
            Ok(())
        }
    };

    // None of the branches actually complete in practice, so which
    // error (if any) wins here never matters at runtime -- `and` just gives
    // the whole function a single `Result` to return.
    let (services, endpoint_slices, nodes, reconciler, retrier, publish_retrier) = tokio::join!(
        run_list_watch(
            &client,
            "/api/v1/services",
            on_service,
            on_services_relist,
            &events
        ),
        run_list_watch(
            &client,
            "/apis/discovery.k8s.io/v1/endpointslices",
            on_endpoint_slice,
            on_endpoint_slices_relist,
            &events,
        ),
        run_list_watch(&client, "/api/v1/nodes", on_node, on_nodes_relist, &events),
        run_reconcile_loop(
            trigger,
            ReconcileContext {
                client: Arc::clone(&client),
                pending: Arc::clone(&pending),
                state: Arc::clone(&state),
                maps: Arc::clone(&maps),
                retry: Arc::clone(&retry),
                last_applied: Arc::clone(&last_applied),
                node,
                events: events.clone(),
            },
        ),
        run_retry_loop(
            Arc::clone(&state),
            maps,
            retry,
            last_applied,
            node,
            events.clone()
        ),
        run_publish_retry_loop(Arc::clone(&client), pending, state, node),
    );
    services
        .and(endpoint_slices)
        .and(nodes)
        .and(reconciler)
        .and(retrier)
        .and(publish_retrier)
}

#[derive(Debug, PartialEq, Eq)]
enum ClientSource<'a> {
    Kubeconfig(&'a str),
    InCluster,
}

/// An explicit `--kubeconfig` always wins; otherwise the pod's own
/// ServiceAccount is used, and only if every piece of it is present.
fn select_client_source(
    kubeconfig: Option<&str>,
    token_exists: bool,
    ca_exists: bool,
    service_env_set: bool,
) -> anyhow::Result<ClientSource<'_>> {
    if let Some(path) = kubeconfig {
        return Ok(ClientSource::Kubeconfig(path));
    }
    let mut missing = Vec::new();
    if !token_exists {
        missing.push(IN_CLUSTER_TOKEN_PATH);
    }
    if !ca_exists {
        missing.push(IN_CLUSTER_CA_PATH);
    }
    if !service_env_set {
        missing.push("KUBERNETES_SERVICE_HOST/KUBERNETES_SERVICE_PORT");
    }
    if missing.is_empty() {
        Ok(ClientSource::InCluster)
    } else {
        anyhow::bail!(
            "no --kubeconfig given and in-cluster ServiceAccount credentials are unusable (missing: {}); \
             pass --kubeconfig or run in a pod with automountServiceAccountToken",
            missing.join(", ")
        )
    }
}

// current_thread, not the default multi-thread runtime: this process's
// concurrency is 3 cooperatively-interleaved list-watches (`tokio::join!`
// in `run_controller_loop`), never CPU-parallel work -- a DaemonSet's own
// steady-state RSS/thread-count footprint stays lower without a thread pool
// it would never use.
#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    // Held for `main`'s whole body; its `Drop` (on return, below) writes
    // dhat-heap.json. `run_controller_loop` never returns on its own, so a
    // dhat-heap build races it against Ctrl-C instead of awaiting it
    // directly -- that's the only way to reach this `Drop` at all.
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();

    let args = Args::parse();

    if args.node_prep {
        ensure_geneve_iface(&args.geneve_iface).context("ensuring geneve tunnel device exists")?;
        disable_rp_filter(&args.geneve_iface).context("disabling reverse-path filter")?;
        return Ok(());
    }

    // Pin dir must exist before `load_ebpf`: a fresh pin path's
    // `create_pinned_by_name` calls `bpf_obj_pin` on a miss, which fails if
    // its parent directory isn't there yet.
    // SAFETY: geteuid takes no arguments and cannot fail.
    ensure_pin_dir(&args.pin_dir, unsafe { libc::geteuid() })?;

    let (front_meta_max_entries, front_endpoints_max_entries) =
        front_map_max_entries(args.max_fronts, args.endpoints_per_front)?;
    let source = select_client_source(
        args.kubeconfig.as_deref(),
        Path::new(IN_CLUSTER_TOKEN_PATH).is_file(),
        Path::new(IN_CLUSTER_CA_PATH).is_file(),
        std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()
            && std::env::var_os("KUBERNETES_SERVICE_PORT").is_some(),
    )?;
    let client = Arc::new(match source {
        ClientSource::Kubeconfig(path) => {
            let creds = parse_kubeconfig(path).context("parsing kubeconfig")?;
            let connector =
                build_tls_connector(&creds).context("building TLS connector from kubeconfig")?;
            HyperApiClient::new(creds.server, connector.into(), None)
        }
        ClientSource::InCluster => {
            in_cluster_client().context("building in-cluster ServiceAccount client")?
        }
    });

    let mut ebpf =
        match load_ebpf(
            &args.pin_dir,
            args.fwd_pending_max_entries,
            args.rev_pending_max_entries,
            args.flow_table_max_entries,
            front_meta_max_entries,
            front_endpoints_max_entries,
            args.node_allow_max_entries,
            args.pod_targets_max_entries,
        ) {
            Ok(ebpf) => ebpf,
            Err(e) => {
                let node_name = args.node_name.as_deref().expect(
                    "clap requires --node-name unless --node-prep, which already returned above",
                );
                let pod = args.pod_name.clone().zip(args.pod_namespace.clone()).map(
                    |(name, namespace)| PodRef {
                        name,
                        namespace,
                        uid: args.pod_uid.clone(),
                    },
                );
                report_restore_failure(&client, node_name, pod.as_ref(), &e).await;
                return Err(e.context("loading beep-ebpf"));
            }
        };

    // The privileged initContainer's `--node-prep` run already created
    // `geneve0` and disabled its RPF exception before this container
    // started (`docs/decisions/servicelb-rp-filter-init-container.md`).
    // Re-running the idempotent iface check here is a no-op in that case,
    // and a clear error instead of a silent skip if it somehow didn't run.
    ensure_geneve_iface(&args.geneve_iface).context("ensuring geneve tunnel device exists")?;

    // Before attach: a classifier must never run with a seed other nodes
    // don't share. Failing here (apiserver down, RBAC missing) restarts the
    // pod rather than serving with a private seed.
    let flow_hash_seed = load_or_create_seed(&client, &args.seed_namespace)
        .await
        .context("loading cluster flow-hash seed")?;
    let pod_cidr = PodCidrs::new(args.pod_cidr.iter().copied()).map_err(anyhow::Error::msg)?;
    populate_config(
        &mut ebpf,
        &args.geneve_iface,
        flow_hash_seed,
        &pod_cidr.entries(),
    )
    .context("populating CONFIG map")?;
    populate_uplink_config(&mut ebpf, &args.uplink_ifaces)
        .context("populating UPLINK_CONFIG map")?;

    let uplink_iface_refs: Vec<&str> = args.uplink_ifaces.iter().map(String::as_str).collect();
    let geneve_iface_refs = [args.geneve_iface.as_str()];
    let hooks: [(&str, &[&str], TcAttachType); 3] = [
        (
            "uplink_ingress",
            uplink_iface_refs.as_slice(),
            TcAttachType::Ingress,
        ),
        (
            "geneve_ingress",
            geneve_iface_refs.as_slice(),
            TcAttachType::Ingress,
        ),
        (
            "uplink_egress_return",
            uplink_iface_refs.as_slice(),
            TcAttachType::Egress,
        ),
    ];
    for (name, ifaces, attach_type) in hooks {
        attach_and_pin(&mut ebpf, name, ifaces, attach_type, &args.pin_dir)
            .with_context(|| format!("attaching {name} on {ifaces:?}"))?;
        eprintln!(
            "attached {name} on {ifaces:?} ({attach_type:?}), pinned under {}",
            args.pin_dir.display()
        );
    }

    // Same rationale as the standalone loader (`src/main.rs`): every hook's
    // link and every map are pinned, so this process doesn't need the
    // parsed `Ebpf` handle to keep the dataplane live -- dropping it here
    // keeps this DaemonSet's steady-state RSS below its load-time peak.
    drop(ebpf);
    // malloc_trim is a glibc extension; musl's allocator has no equivalent,
    // so the RSS-return optimization is simply skipped on musl builds.
    //
    // SAFETY: malloc_trim takes no pointers and only releases free heap pages.
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }

    let node = NodeContext {
        node_ip: args
            .node_ip
            .expect("clap requires --node-ip unless --node-prep, which already returned above"),
        pod_cidr,
    };
    let node_name = args
        .node_name
        .clone()
        .expect("clap requires --node-name unless --node-prep, which already returned above");
    let mut watch_state = WatchState::for_node(node_name.clone(), args.reserved_ports.clone());
    watch_state.front_quota =
        FrontQuota::for_capacity(front_meta_max_entries, front_endpoints_max_entries);
    let state = Arc::new(Mutex::new(watch_state));
    let maps = Arc::new(Mutex::new(
        PinnedMaps::open(&args.pin_dir).context("opening pinned dataplane maps")?,
    ));

    eprintln!("all 3 hooks attached; watching Service/EndpointSlice/Node");

    let (events, events_rx) = NodeEvents::new(&node_name);
    let controller = async {
        let (watches, seed, lease, prune, sweep, poster) = tokio::join!(
            run_controller_loop(
                Arc::clone(&client),
                Arc::clone(&state),
                Arc::clone(&maps),
                node,
                args.ready_file.clone(),
                events.clone(),
            ),
            run_seed_loop(
                Arc::clone(&client),
                args.seed_namespace.clone(),
                args.pin_dir.clone(),
                flow_hash_seed,
            ),
            run_lease_loop(
                &client,
                || state.lock().unwrap().lease_ips(node.node_ip),
                &args.lease_namespace,
                &node_name,
                &events,
            ),
            run_prune_loop(
                Arc::clone(&client),
                Arc::clone(&state),
                args.lease_namespace.clone(),
                node_name.clone(),
            ),
            run_idle_sweep_loop(
                maps,
                args.pin_dir.clone(),
                Duration::from_secs(args.udp_idle_sweep_secs),
                Duration::from_secs(args.tcp_idle_sweep_secs),
            ),
            run_event_poster(Arc::clone(&client), events_rx),
        );
        watches
            .and(seed)
            .and(lease)
            .and(prune)
            .and(sweep)
            .and(poster)
    };

    // As the container's PID 1 this process ignores SIGTERM without a handler,
    // so the kubelet would wait out the whole grace period while the Lease kept
    // renewing and the node stayed advertised.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("installing SIGTERM handler")?;
    let controller = async {
        tokio::select! {
            result = controller => result,
            _ = sigterm.recv() => {
                eprintln!("controller: SIGTERM received; withdrawing node Lease addresses");
                if let Err(e) = withdraw_lease(&client, &args.lease_namespace, &node_name).await {
                    eprintln!("controller: WARN withdrawing node Lease failed: {e:#}");
                }
                Ok(())
            }
        }
    };

    #[cfg(feature = "dhat-heap")]
    {
        tokio::select! {
            result = controller => result,
            _ = tokio::signal::ctrl_c() => {
                eprintln!("controller: dhat-heap: SIGINT received, flushing dhat-heap.json");
                Ok(())
            }
        }
    }
    #[cfg(not(feature = "dhat-heap"))]
    controller.await
}

#[cfg(test)]
mod tests {
    use super::*;

    // The readinessProbe tests for this file: if it appeared before the LISTs
    // finished, the DaemonSet would report Ready while the node publishes and
    // forwards nothing.
    #[test]
    fn ready_marker_appears_only_after_every_initial_list_completes() {
        let path = std::env::temp_dir().join(format!("beep-ready-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let local = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let state = Mutex::new(WatchState::default());
        state
            .lock()
            .unwrap()
            .replace_nodes(
                &[serde_json::json!({
                    "metadata": {"name": "node-a"},
                    "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
                })],
                local,
            )
            .unwrap();
        assert!(!sync_ready_marker(&state, &path).unwrap());
        assert!(
            !path.exists(),
            "Node LIST alone must not mark the node ready"
        );

        state.lock().unwrap().replace_services(&[]).unwrap();
        state.lock().unwrap().replace_endpoint_slices(&[]).unwrap();
        assert!(sync_ready_marker(&state, &path).unwrap());
        assert!(path.exists(), "all three LISTs done must create the marker");
        std::fs::remove_file(&path).unwrap();
    }

    // A Service that left type=LoadBalancer across a restart must lose BOTH of
    // this node's ingress entries; clearing against the pre-LIST --node-ip-only
    // set would leave the other family advertised indefinitely.
    #[test]
    fn clear_is_deferred_until_lists_complete_then_covers_both_families() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let v6 = IpAddr::V6("2001:db8::5".parse().unwrap());
        let mut state = WatchState::default();
        assert_eq!(
            ingress_clear_ips(&state, v4),
            None,
            "a pre-LIST clear would anchor on --node-ip's family alone and strand the other \
             family's entry"
        );
        state
            .replace_nodes(
                &[serde_json::json!({
                    "metadata": {"name": "node-a"},
                    "status": {"addresses": [
                        {"type": "InternalIP", "address": "10.0.0.5"},
                        {"type": "InternalIP", "address": "2001:db8::5"},
                    ]},
                })],
                v4,
            )
            .unwrap();
        state.replace_services(&[]).unwrap();
        assert_eq!(
            ingress_clear_ips(&state, v4),
            None,
            "still deferred until the EndpointSlice LIST completes"
        );
        state.replace_endpoint_slices(&[]).unwrap();
        let mut ips = ingress_clear_ips(&state, v4).expect("all LISTs done");
        ips.sort();
        assert_eq!(
            ips,
            vec![v4, v6],
            "both of this node's families must be withdrawn from the non-LB Service"
        );
    }

    #[test]
    fn deferred_clear_survives_until_the_last_list_replays_it() {
        let t0 = Instant::now();
        let mut p = PublishRetry::default();
        p.defer_clear(&svc("gone-lb"));
        p.record(&svc("publish-failed"), false, false, t0);
        assert_eq!(
            p.pending_clears(),
            vec![svc("gone-lb")],
            "a clear deferred before the LISTs completed must be replayed on the last LIST, \
             or the stale ingress entry is never withdrawn"
        );
    }

    #[test]
    fn pre_list_deferrals_do_not_escalate_another_services_failure_backoff() {
        let t0 = Instant::now();
        let mut p = PublishRetry::default();
        p.record(&svc("a"), false, false, t0);
        let t1 = t0 + RETRY_INITIAL;
        assert_eq!(p.take_due(t1), vec![(svc("a"), false)]);
        for _ in 0..10 {
            p.defer_clear(&svc("b"));
        }
        p.record(&svc("a"), false, false, t1);
        let own_delay = RETRY_INITIAL * 2;
        assert!(
            p.take_due(t1 + own_delay - Duration::from_millis(1))
                .is_empty(),
            "a's second failure must not retry before its own backoff elapses"
        );
        assert_eq!(
            p.take_due(t1 + own_delay),
            vec![(svc("a"), false)],
            "a's retry delay must be what its own two failures earn; deferrals escalating the \
             shared backoff would delay a node's stale-ingress fix for no failure"
        );
    }

    #[test]
    fn a_failure_after_a_deferral_belongs_to_the_retry_loop() {
        let t0 = Instant::now();
        let mut p = PublishRetry::default();
        p.defer_clear(&svc("a"));
        p.record(&svc("a"), false, true, t0);
        assert_eq!(
            p.take_due(t0 + RETRY_INITIAL),
            vec![(svc("a"), true)],
            "a clear that really failed after being deferred must be retried, or the stale \
             ingress stays advertised"
        );
        assert_eq!(p.pending_clears(), vec![svc("a")]);
    }

    #[test]
    fn a_deferral_after_a_failure_is_replayed_once_by_the_list_not_the_retry_loop() {
        let t0 = Instant::now();
        let mut p = PublishRetry::default();
        p.record(&svc("a"), false, true, t0);
        p.defer_clear(&svc("a"));
        assert!(
            p.take_due(t0 + RETRY_MAX).is_empty(),
            "a deferred clear must not also be re-issued by the retry loop, or it runs twice"
        );
        assert_eq!(
            p.pending_clears(),
            vec![svc("a")],
            "after_list must replay the deferred clear exactly once"
        );
    }

    #[test]
    fn deferrals_alone_never_arm_the_retry_loop() {
        let t0 = Instant::now();
        let mut p = PublishRetry::default();
        p.defer_clear(&svc("b"));
        assert!(
            p.take_due(t0 + RETRY_MAX).is_empty(),
            "a deferred clear is replayed by the last LIST, not by a retry that would only \
             re-defer it"
        );
        assert_eq!(p.pending_clears(), vec![svc("b")]);
    }

    #[test]
    fn ready_file_defaults_to_the_path_the_daemonset_probes() {
        let args = Args::try_parse_from([
            "beep-controller",
            "--uplink-iface=eth0",
            "--pod-cidr=10.42.0.0/16",
            "--node-ip=10.0.0.5",
            "--node-name=n",
        ])
        .unwrap();
        assert_eq!(args.ready_file, PathBuf::from("/tmp/beep-ready"));
    }

    // The privileged initContainer invokes this binary as `beep-controller
    // --node-prep` alone -- no --pod-cidr/--node-ip/--kubeconfig, none of
    // which node-prep needs or has available at that point in the pod's
    // startup. If `required_unless_present` ever regresses back to plain
    // `required`, the initContainer's exec fails clap's arg validation and
    // the DaemonSet crash-loops again, just on a different error than the
    // original EROFS.
    #[test]
    fn node_prep_flag_alone_is_a_valid_invocation() {
        Args::try_parse_from(["beep-controller", "--node-prep"])
            .expect("--node-prep must not require --pod-cidr/--node-ip/--kubeconfig");
    }

    // The other side of the same guarantee: outside --node-prep mode, the
    // watch/reconcile args are still mandatory. If `required_unless_present`
    // were ever loosened into unconditional non-required, this would start
    // the real controller with a garbage default pod_cidr/node_ip instead of
    // failing fast at argument parsing.
    #[test]
    fn watch_mode_still_requires_pod_cidr_and_node_ip() {
        Args::try_parse_from(["beep-controller"])
            .expect_err("pod-cidr/node-ip must stay required when --node-prep is absent");
    }

    // A DaemonSet with no kubeconfig Secret must still parse: if --kubeconfig
    // became required again, the in-cluster deploy would crash-loop at clap.
    #[test]
    fn kubeconfig_flag_is_optional_so_a_serviceaccount_only_pod_can_start() {
        let mut argv = REQUIRED.to_vec();
        argv.drain(7..9);
        let args = Args::try_parse_from(argv).expect("--kubeconfig must be optional");
        assert!(args.kubeconfig.is_none());
    }

    #[test]
    fn explicit_kubeconfig_wins_even_when_serviceaccount_files_exist() {
        assert_eq!(
            select_client_source(Some("/k"), true, true, true).unwrap(),
            ClientSource::Kubeconfig("/k"),
            "an operator-supplied kubeconfig must not be silently ignored"
        );
    }

    #[test]
    fn serviceaccount_only_daemonset_reaches_the_apiserver_in_cluster() {
        assert_eq!(
            select_client_source(None, true, true, true).unwrap(),
            ClientSource::InCluster,
            "a pod with no kubeconfig Secret can't reach the API server otherwise"
        );
    }

    #[test]
    fn missing_serviceaccount_pieces_fail_loud_naming_each() {
        let msg = select_client_source(None, false, false, false)
            .unwrap_err()
            .to_string();
        assert!(msg.contains(IN_CLUSTER_TOKEN_PATH), "{msg}");
        assert!(msg.contains(IN_CLUSTER_CA_PATH), "{msg}");
        assert!(msg.contains("KUBERNETES_SERVICE_HOST"), "{msg}");
        let msg = select_client_source(None, true, false, true)
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains(IN_CLUSTER_CA_PATH) && !msg.contains(IN_CLUSTER_TOKEN_PATH),
            "operator with automount off must be told exactly what is missing: {msg}"
        );
    }

    // uplink_ifaces carries the same required_unless_present = "node_prep" as
    // pod_cidr/node_ip/kubeconfig above, but no test exercised it directly:
    // the two cases above both omit every required arg at once, so a
    // regression that dropped required_unless_present from uplink_ifaces
    // alone (making it either unconditionally required, breaking node-prep,
    // or unconditionally optional, letting the real controller start with no
    // uplinks and admit no client traffic) would pass both tests above.
    #[test]
    fn uplink_iface_required_unless_node_prep() {
        Args::try_parse_from([
            "beep-controller",
            "--pod-cidr",
            "10.244.0.0/16",
            "--node-ip",
            "10.0.0.1",
            "--kubeconfig",
            "/tmp/kubeconfig",
            "--node-name",
            "node-a",
        ])
        .expect_err("--uplink-iface must stay required when --node-prep is absent");

        Args::try_parse_from(["beep-controller", "--node-prep"])
            .expect("--node-prep must not require --uplink-iface either");
    }

    const REQUIRED: [&str; 11] = [
        "beep-controller",
        "--uplink-iface",
        "eth0",
        "--pod-cidr",
        "10.244.0.0/16",
        "--node-ip",
        "10.0.0.1",
        "--kubeconfig",
        "/tmp/kubeconfig",
        "--node-name",
        "node-a",
    ];

    // The 17th dual-stack node (or 65th dual-stack pod) is silently
    // unreachable if the caps regress below the sized defaults.
    #[test]
    fn node_allow_and_pod_targets_caps_default_to_the_sized_values() {
        let args = Args::try_parse_from(REQUIRED).unwrap();
        assert_eq!(args.node_allow_max_entries, 32);
        assert_eq!(args.pod_targets_max_entries, 128);
    }

    // A front on a node address shadows the host's listener on that port;
    // fronting sshd, the apiserver or the kubelet locks operators out, and
    // fronting the Geneve, VXLAN or WireGuard transport port or etcd breaks
    // the overlay or the datastore.
    #[test]
    fn reserved_ports_default_to_host_services_and_overlay_transports_and_are_overridable() {
        let args = Args::try_parse_from(REQUIRED).unwrap();
        assert_eq!(
            args.reserved_ports,
            vec![22, 2379, 6081, 6443, 8472, 10250, 51820]
        );
        let mut argv = REQUIRED.to_vec();
        argv.push("--reserved-ports=22,2379");
        let args = Args::try_parse_from(argv).unwrap();
        assert_eq!(args.reserved_ports, vec![22, 2379]);
    }

    #[test]
    fn front_sizing_flags_default_to_the_decided_caps_and_have_env_aliases() {
        // 1024 fronts x 4 endpoints is the operator-decided small-cluster
        // cap; a silently different default changes every node's footprint.
        // The env names are the contract a ConfigMap relies on.
        use clap::CommandFactory;
        let args = Args::try_parse_from(REQUIRED).unwrap();
        assert_eq!((args.max_fronts, args.endpoints_per_front), (1024, 4));
        assert_eq!(
            front_map_max_entries(args.max_fronts, args.endpoints_per_front).unwrap(),
            (1024, 8192)
        );
        let cmd = Args::command();
        for (flag, env) in [
            ("max_fronts", "BEEP_MAX_FRONTS"),
            ("endpoints_per_front", "BEEP_ENDPOINTS_PER_FRONT"),
        ] {
            let arg = cmd.get_arguments().find(|a| a.get_id() == flag).unwrap();
            assert_eq!(arg.get_env().and_then(|e| e.to_str()), Some(env));
        }
        assert!(
            Args::try_parse_from(
                REQUIRED
                    .into_iter()
                    .chain(["--front-meta-max-entries", "16"])
            )
            .is_err(),
            "the raw front max-entries flags were replaced"
        );
    }

    // A controller restarted more often than the TCP interval (rolling
    // upgrades, OOM kills) must still reach the backstop: the next sweep is
    // due on the next wall-clock boundary whatever the process's uptime.
    #[test]
    fn sweep_is_due_within_one_interval_of_any_restart_time() {
        let interval = 12 * 60 * 60;
        for restart_at in [0, 1, interval - 1, interval, 5 * interval + 4321] {
            let last = sweep_bucket(restart_at, interval);
            assert!(
                sweep_bucket(restart_at, interval) <= last,
                "no sweep at the restart instant itself"
            );
            assert!(
                sweep_bucket(restart_at + interval, interval) > last,
                "a controller up for one interval from {restart_at} must have swept"
            );
        }
    }

    // At the 120 s UDP linger a 16K table fills at about 70 closed
    // connections a second; the closed-row sweep must sit well below that.
    #[test]
    fn closed_tcp_rows_linger_far_shorter_than_the_udp_sweep() {
        assert_eq!(CLOSED_TCP_TIMEOUT, Duration::from_secs(10));
        assert!(CLOSED_TCP_TIMEOUT.as_secs() * 10 <= DEFAULT_UDP_IDLE_SWEEP_SECS);
    }

    // The sweep intervals are the operator's only handle on how long an idle
    // flow's row survives; the env names are what the ConfigMap sets.
    #[test]
    fn idle_sweep_intervals_default_and_have_env_aliases() {
        use clap::CommandFactory;
        let args = Args::try_parse_from(REQUIRED).unwrap();
        assert_eq!(args.udp_idle_sweep_secs, 120);
        assert_eq!(args.tcp_idle_sweep_secs, 12 * 60 * 60);
        let cmd = Args::command();
        for (flag, env) in [
            ("udp_idle_sweep_secs", "BEEP_UDP_IDLE_SWEEP_SECS"),
            ("tcp_idle_sweep_secs", "BEEP_TCP_IDLE_SWEEP_SECS"),
            ("flow_table_max_entries", "BEEP_FLOW_TABLE_MAX_ENTRIES"),
        ] {
            let arg = cmd.get_arguments().find(|a| a.get_id() == flag).unwrap();
            assert_eq!(arg.get_env().and_then(|e| e.to_str()), Some(env));
        }
        assert!(
            Args::try_parse_from(REQUIRED.into_iter().chain(["--udp-idle-sweep-secs", "0"]))
                .is_err(),
            "a zero interval would sweep in a busy loop"
        );
    }

    // An operator with a bigger cluster must be able to raise the caps at
    // deploy time; a flag that parses but is not forwarded would not help,
    // so the field is checked end to end through `Args`.
    #[test]
    fn node_allow_and_pod_targets_caps_are_flag_overridable() {
        let args = Args::try_parse_from(REQUIRED.into_iter().chain([
            "--node-allow-max-entries",
            "64",
            "--pod-targets-max-entries",
            "512",
        ]))
        .unwrap();
        assert_eq!(args.node_allow_max_entries, 64);
        assert_eq!(args.pod_targets_max_entries, 512);
    }

    // The loader's own CLI (`src/main.rs`) already accepts a v6 --node-ip;
    // the controller's own `--node-ip` rejected one outright at argument
    // parsing until this change, so a v6-only node's DaemonSet could never
    // even start, regardless of anything watch.rs does.
    #[test]
    fn node_ip_accepts_a_v6_literal() {
        let args = Args::try_parse_from([
            "beep-controller",
            "--uplink-iface",
            "eth0",
            "--pod-cidr",
            "10.244.0.0/16",
            "--node-ip",
            "2001:db8::1",
            "--kubeconfig",
            "/tmp/kubeconfig",
            "--node-name",
            "node-a",
        ])
        .expect(
            "--node-ip must accept a v6 literal, or a v6-only node can never start this \
             DaemonSet",
        );
        assert_eq!(
            args.node_ip,
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))
        );
    }

    // Mirrors the loader's own dual-stack `--pod-cidr`: the network
    // address's family alone picks `IpCidr::V4`/`V6`, so a v6 cluster pod
    // network doesn't need a separate flag to configure.
    #[test]
    fn pod_cidr_accepts_a_v6_literal() {
        let args = Args::try_parse_from([
            "beep-controller",
            "--uplink-iface",
            "eth0",
            "--pod-cidr",
            "fd00:10:244::/56",
            "--node-ip",
            "2001:db8::1",
            "--kubeconfig",
            "/tmp/kubeconfig",
            "--node-name",
            "node-a",
        ])
        .expect(
            "--pod-cidr must accept a v6 literal, or a v6-only cluster's pod CIDR can never be \
             configured",
        );
        assert_eq!(
            args.pod_cidr,
            vec![IpCidr::V6(Ipv6Cidr::new(
                Ipv6Addr::new(0xfd00, 0x10, 0x244, 0, 0, 0, 0, 0),
                56
            ))]
        );
    }

    fn pod_cidr_args(cidrs: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = [
            "beep-controller",
            "--uplink-iface",
            "eth0",
            "--node-ip",
            "10.0.0.5",
            "--kubeconfig",
            "/tmp/kubeconfig",
            "--node-name",
            "node-a",
        ]
        .map(String::from)
        .into();
        for c in cidrs {
            v.push("--pod-cidr".into());
            v.push((*c).into());
        }
        v
    }

    // A dual-stack cluster has one pod CIDR per family; the flag must repeat
    // or the second family's pods can never be admitted.
    #[test]
    fn pod_cidr_flag_repeats_once_per_family_for_dual_stack() {
        let args = Args::try_parse_from(pod_cidr_args(&["10.42.0.0/16", "fd00:42::/56"]))
            .expect("--pod-cidr must be repeatable for dual-stack clusters");
        let cidrs = PodCidrs::new(args.pod_cidr).expect("one CIDR per family is valid");
        assert!(cidrs.contains(IpAddr::V4(Ipv4Addr::new(10, 42, 3, 4))));
        assert!(cidrs.contains(IpAddr::V6(Ipv6Addr::new(0xfd00, 0x42, 0, 0, 0, 0, 0, 9))));
    }

    #[test]
    fn single_pod_cidr_flag_still_configures_one_family() {
        let args = Args::try_parse_from(pod_cidr_args(&["10.42.0.0/16"])).unwrap();
        let cidrs = PodCidrs::new(args.pod_cidr).unwrap();
        assert!(cidrs.contains(IpAddr::V4(Ipv4Addr::new(10, 42, 3, 4))));
        assert!(
            !cidrs.contains(IpAddr::V6(Ipv6Addr::new(0xfd00, 0x42, 0, 0, 0, 0, 0, 9))),
            "an unconfigured family must stay closed"
        );
    }

    #[test]
    fn duplicate_family_pod_cidr_flags_are_rejected() {
        let args = Args::try_parse_from(pod_cidr_args(&["10.42.0.0/16", "10.43.0.0/16"])).unwrap();
        assert!(
            PodCidrs::new(args.pod_cidr).is_err(),
            "two v4 --pod-cidr values must fail startup rather than silently drop one"
        );
    }

    // A failed eviction sweep keeps departed pods' POD_TARGETS rows, but only
    // a later reconcile re-sweeps them. On a quiet cluster no watch event
    // arrives, so the retry must be due purely from elapsed time.
    #[test]
    fn failed_apply_is_retried_within_backoff_window_without_a_new_event() {
        let t0 = Instant::now();
        let mut b = RetryBackoff::default();
        assert!(!b.due(t0 + Duration::from_secs(3600)), "nothing to retry");
        b.record(false, t0);
        assert!(!b.due(t0), "retry must wait out the backoff");
        assert!(
            b.due(t0 + RETRY_INITIAL),
            "a failed apply must be retried after the initial delay with no watch event, or \
             flows stay pinned to departed pods on a quiet cluster"
        );
    }

    #[test]
    fn backoff_doubles_then_caps_so_a_persistent_failure_does_not_hammer_the_maps() {
        let t0 = Instant::now();
        let mut b = RetryBackoff::default();
        let mut now = t0;
        let mut secs = Vec::new();
        for _ in 0..8 {
            b.record(false, now);
            let at = b.retry_at.unwrap();
            secs.push((at - now).as_secs());
            now = at;
        }
        assert_eq!(secs, [1, 2, 4, 8, 16, 30, 30, 30]);
        for _ in 0..200 {
            b.record(false, now);
            let at = b.retry_at.unwrap();
            assert_eq!(at - now, RETRY_MAX, "no overflow past the cap");
            now = at;
        }
    }

    #[test]
    fn event_storm_during_failure_neither_postpones_retry_nor_inflates_backoff() {
        let t0 = Instant::now();
        let mut b = RetryBackoff::default();
        b.record(false, t0);
        let armed = b.retry_at.unwrap();
        for ms in 1..900 {
            b.record(false, t0 + Duration::from_millis(ms));
        }
        assert_eq!(
            b.retry_at,
            Some(armed),
            "watch-driven failures must not push the pending retry out"
        );
        assert_eq!(b.failures, 1, "only failed retry attempts grow the backoff");
        b.record(false, armed);
        assert_eq!(
            b.retry_at.unwrap() - armed,
            2 * RETRY_INITIAL,
            "a failed retry attempt must double the delay"
        );
    }

    fn failing() -> anyhow::Result<()> {
        Err(anyhow::anyhow!("map full"))
    }

    fn state_with_one_service() -> WatchState {
        let local = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let mut state = WatchState::default();
        state
            .replace_nodes(&[node_json(&[])], local)
            .expect("node list");
        state
            .replace_services(&[serde_json::json!({
                "metadata": {"namespace": "default", "name": "web"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
            })])
            .expect("service list");
        state
            .replace_endpoint_slices(&[slice_json("web-a", &["10.244.0.9"])])
            .expect("slice list");
        state
    }

    fn node_json(labels: &[(&str, &str)]) -> Value {
        serde_json::json!({
            "metadata": {"name": "node-a", "labels": labels.iter().cloned().collect::<HashMap<_, _>>()},
            "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.5"}]},
        })
    }

    fn slice_json(name: &str, pods: &[&str]) -> Value {
        serde_json::json!({
            "metadata": {
                "namespace": "default",
                "name": name,
                "labels": {"kubernetes.io/service-name": "web"},
            },
            "ports": [{"port": 8080, "protocol": "TCP"}],
            "endpoints": pods
                .iter()
                .map(|ip| serde_json::json!({
                    "addresses": [ip],
                    "nodeName": "node-a",
                    "conditions": {"ready": true},
                }))
                .collect::<Vec<_>>(),
        })
    }

    fn test_node() -> NodeContext {
        NodeContext {
            node_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            pod_cidr: PodCidrs::new([IpCidr::V4(Ipv4Cidr::new(Ipv4Addr::new(10, 244, 0, 0), 16))])
                .unwrap(),
        }
    }

    // Every no-op watch event used to rebuild the desired state and read back
    // every pinned map. Events that change nothing the dataplane sees must
    // skip the apply, but a real change right after them must not be skipped,
    // or the dataplane silently keeps serving the old backends.
    #[test]
    fn no_op_events_skip_the_apply_and_a_real_change_after_them_does_not() {
        let mut state = state_with_one_service();
        let node = test_node();
        let applied = state.desired(&node);

        let status_echo = serde_json::json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {"namespace": "default", "name": "web"},
                "spec": {
                    "type": "LoadBalancer",
                    "ports": [{"port": 80, "protocol": "TCP"}],
                    "ipFamilies": ["IPv4"],
                },
                "status": {"loadBalancer": {"ingress": [{"ip": "10.0.0.5"}]}},
            },
        });
        state.apply_service_event(&status_echo);
        state.apply_node_event(&serde_json::json!({
            "type": "MODIFIED",
            "object": node_json(&[("beta.kubernetes.io/os", "linux")]),
        }));
        let unrelated_slice = serde_json::json!({
            "type": "MODIFIED",
            "object": {
                "metadata": {
                    "namespace": "default",
                    "name": "other-a",
                    "labels": {"kubernetes.io/service-name": "other"},
                },
                "ports": [{"port": 80, "protocol": "TCP"}],
                "endpoints": [],
            },
        });
        state.apply_endpoint_slice_event(&unrelated_slice);
        let after_noops = state.desired(&node);
        assert!(
            !needs_apply(Some(&applied), &after_noops, false),
            "a Service status echo, a Node label change and an unrelated EndpointSlice change \
             leave the programmed maps correct; applying anyway re-reads every map per event"
        );
        assert!(
            needs_apply(Some(&applied), &after_noops, true),
            "a forced tick (previous-generation grace) must apply even an unchanged state"
        );

        state.apply_endpoint_slice_event(&serde_json::json!({
            "type": "MODIFIED",
            "object": slice_json("web-a", &["10.244.0.9", "10.244.0.10"]),
        }));
        let after_change = state.desired(&node);
        assert!(
            needs_apply(Some(&applied), &after_change, false),
            "a new backend after a burst of no-ops must still be programmed"
        );
    }

    #[test]
    fn a_repinned_map_forgets_the_last_apply_so_the_unchanged_state_is_rewritten() {
        let state = state_with_one_service();
        let desired = state.desired(&test_node());
        let last_applied: LastApplied = Mutex::new(Some(state.desired(&test_node())));

        assert!(!pin_check_forces_apply(PinCheck::Steady, &last_applied));
        assert!(last_applied.lock().unwrap().is_some());

        assert!(pin_check_forces_apply(
            PinCheck::Repinned(vec!["FRONT_META"]),
            &last_applied
        ));
        assert!(
            needs_apply(last_applied.lock().unwrap().as_ref(), &desired, false),
            "the new maps are empty; skipping the apply because the state is unchanged \
             leaves the dataplane serving nothing"
        );
    }

    #[test]
    fn an_overdue_resync_forces_an_apply_of_an_unchanged_state() {
        let state = state_with_one_service();
        let desired = state.desired(&test_node());
        let last_applied: LastApplied = Mutex::new(Some(desired));
        assert!(pin_check_forces_apply(PinCheck::ResyncDue, &last_applied));
    }

    // A failed apply stores nothing, so the retry that follows it is never
    // mistaken for a no-op.
    #[test]
    fn nothing_is_skipped_before_the_first_successful_apply() {
        let state = state_with_one_service();
        let desired = state.desired(&test_node());
        assert!(needs_apply(None, &desired, false));
    }

    // One reconcile per rollout burst instead of one per event; an event after
    // the burst still gets its own reconcile.
    #[tokio::test(start_paused = true)]
    async fn burst_of_watch_events_is_reconciled_once_and_a_later_event_again() {
        let trigger = Arc::new(ReconcileTrigger::default());
        let batches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let consumer = tokio::spawn({
            let (trigger, batches) = (Arc::clone(&trigger), Arc::clone(&batches));
            async move {
                loop {
                    trigger.next_batch().await;
                    batches.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });
        for _ in 0..20 {
            trigger.request();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            batches.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "20 events inside the debounce window must produce one reconcile"
        );

        trigger.request();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            batches.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "an event after the burst must still trigger a reconcile"
        );
        consumer.abort();
    }

    #[test]
    fn failed_reconcile_arms_a_retry_and_success_disarms_it() {
        let t0 = Instant::now();
        let retry = Mutex::new(RetryBackoff::default());
        reconcile_once(failing, &retry, t0);
        assert!(
            retry.lock().unwrap().due(t0 + RETRY_INITIAL),
            "a failed apply must arm a retry or departed pods stay pinned"
        );
        reconcile_once(|| Ok(()), &retry, t0 + RETRY_INITIAL);
        assert!(
            !retry.lock().unwrap().due(t0 + RETRY_MAX),
            "a successful apply must stop the retries"
        );
    }

    #[test]
    fn retry_tick_reruns_reconcile_only_when_due() {
        let t0 = Instant::now();
        let retry = Mutex::new(RetryBackoff::default());
        let mut runs = 0;
        assert!(!retry_tick(&retry, t0, || runs += 1), "nothing armed");
        reconcile_once(failing, &retry, t0);
        assert!(!retry_tick(&retry, t0, || runs += 1), "backoff not elapsed");
        assert_eq!(runs, 0);
        assert!(
            retry_tick(&retry, t0 + RETRY_INITIAL, || {
                runs += 1;
                reconcile_once(|| Ok(()), &retry, t0 + RETRY_INITIAL);
            }),
            "a due retry must re-run reconcile with no watch event"
        );
        assert_eq!(runs, 1);
        assert!(
            !retry_tick(&retry, t0 + RETRY_MAX, || runs += 1),
            "a successful retry must not run again"
        );
        assert_eq!(runs, 1);
    }

    fn svc(name: &str) -> ServiceKey {
        ServiceKey {
            namespace: "ns".into(),
            name: name.into(),
        }
    }

    #[test]
    fn failed_ingress_publish_is_retried_until_it_succeeds_without_a_new_event() {
        // A node that just lost its last eTP=Local pod stays listed until a
        // publish lands; a quiet cluster sends no event to trigger another.
        let t0 = Instant::now();
        let mut p = PublishRetry::default();
        p.record(&svc("a"), false, false, t0);
        assert!(p.take_due(t0).is_empty(), "backoff not elapsed");
        assert_eq!(p.take_due(t0 + RETRY_INITIAL), vec![(svc("a"), false)]);
        assert!(
            p.take_due(t0 + RETRY_INITIAL).is_empty(),
            "in-flight retry must not be re-issued on the next poll"
        );
        p.record(&svc("a"), false, false, t0 + RETRY_INITIAL);
        assert!(
            p.take_due(t0 + RETRY_INITIAL + RETRY_INITIAL).is_empty(),
            "a failed retry backs off further"
        );
        let t2 = t0 + RETRY_INITIAL + RETRY_INITIAL * 2;
        assert_eq!(p.take_due(t2), vec![(svc("a"), false)]);
        p.record(&svc("a"), true, false, t2);
        assert!(
            p.take_due(t2 + RETRY_MAX).is_empty(),
            "a successful publish must stop the retries"
        );
    }

    fn svc_event(kind: &str, service_type: &str, ingress: &[&str]) -> Value {
        let ingress: Vec<Value> = ingress
            .iter()
            .map(|ip| serde_json::json!({"ip": ip}))
            .collect();
        serde_json::json!({
            "type": kind,
            "object": {
                "metadata": {"namespace": "ns", "name": "a"},
                "spec": {"type": service_type, "ports": [{"port": 80}]},
                "status": {"loadBalancer": {"ingress": ingress}},
            },
        })
    }

    #[test]
    fn retyped_service_event_clears_its_ingress_so_no_dead_address_is_advertised() {
        let event = svc_event("MODIFIED", "ClusterIP", &["10.0.0.5"]);
        assert_eq!(
            service_event_work(None, &event),
            vec![(IngressWork::Clear, svc("a"))]
        );
    }

    #[test]
    fn changed_load_balancer_event_publishes_and_never_clears() {
        let event = svc_event("MODIFIED", "LoadBalancer", &["10.0.0.5"]);
        assert_eq!(
            service_event_work(Some(svc("a")), &event),
            vec![(IngressWork::Publish, svc("a"))],
            "a live LoadBalancer's ingress must not be withdrawn"
        );
    }

    #[test]
    fn deleted_service_event_forgets_pending_retries_so_they_do_not_loop_forever() {
        let event = svc_event("DELETED", "ClusterIP", &["10.0.0.5"]);
        assert_eq!(
            service_event_work(None, &event),
            vec![(IngressWork::Forget, svc("a"))]
        );
    }

    #[test]
    fn relist_clears_services_retyped_while_the_controller_was_down() {
        let items = [
            svc_event("ADDED", "ClusterIP", &["10.0.0.5"])["object"].clone(),
            svc_event("ADDED", "ClusterIP", &[])["object"].clone(),
        ];
        assert_eq!(
            services_relist_work(vec![svc("lb")], &items),
            vec![
                (IngressWork::Publish, svc("lb")),
                (IngressWork::Clear, svc("a"))
            ]
        );
    }

    #[test]
    fn failed_clear_is_retried_for_an_untracked_service_until_it_succeeds() {
        // A retyped Service is untracked and sees few events; dropping the
        // failed clear would leave a dead ingress advertised indefinitely.
        let t0 = Instant::now();
        let mut p = PublishRetry::default();
        p.record(&svc("a"), false, true, t0);
        let due = p.take_due(t0 + RETRY_INITIAL);
        assert_eq!(due, vec![(svc("a"), true)]);
        assert_eq!(retry_work(false, due[0].1), IngressWork::Clear);
        assert_eq!(retry_work(false, false), IngressWork::Forget);
        assert_eq!(retry_work(true, true), IngressWork::Publish);
    }

    #[test]
    fn clear_of_a_deleted_service_is_done_so_retries_and_log_spam_stop() {
        let gone = || -> anyhow::Result<()> { Err(ServiceGone("/x".into()).into()) };
        assert!(
            attempt_done(true, &gone()),
            "a retyped Service deleted before its clear landed must not be retried forever"
        );
        assert!(
            !attempt_done(false, &gone()),
            "only a clear treats 404 as done"
        );
        assert!(
            !attempt_done(true, &Err(anyhow::anyhow!("HTTP 500"))),
            "a transient error must still be retried"
        );
    }

    #[test]
    fn one_services_success_does_not_cancel_anothers_pending_retry() {
        let t0 = Instant::now();
        let mut p = PublishRetry::default();
        p.record(&svc("a"), false, false, t0);
        p.record(&svc("b"), false, false, t0);
        p.record(&svc("a"), true, false, t0);
        assert_eq!(p.take_due(t0 + RETRY_INITIAL), vec![(svc("b"), false)]);
    }

    #[test]
    fn expired_grace_triggers_a_reconcile_on_a_quiet_cluster() {
        // No watch event arrives on a quiet cluster, so without this follow-up
        // the previous generation's rows would sit in the front map forever.
        let mut reconciles = 0;
        follow_up_tick(false, || true, || reconciles += 1);
        assert_eq!(reconciles, 1);
    }

    #[test]
    fn unexpired_grace_does_not_reconcile() {
        let mut reconciles = 0;
        follow_up_tick(false, || false, || reconciles += 1);
        assert_eq!(
            reconciles, 0,
            "reconciling every tick would hammer the maps"
        );
    }

    #[test]
    fn a_retry_that_ran_already_swept_the_expired_grace() {
        // A second back-to-back reconcile would double the write load on the
        // very tick a failing apply is being retried, and the grace is not
        // even consulted.
        let mut reconciles = 0;
        let mut asked = false;
        follow_up_tick(
            true,
            || {
                asked = true;
                true
            },
            || reconciles += 1,
        );
        assert_eq!(reconciles, 0);
        assert!(!asked);
    }

    #[test]
    fn success_clears_pending_retry_and_resets_backoff() {
        let t0 = Instant::now();
        let mut b = RetryBackoff::default();
        b.record(false, t0);
        b.record(false, t0 + RETRY_INITIAL);
        b.record(true, t0 + RETRY_INITIAL);
        assert!(
            !b.due(t0 + RETRY_MAX),
            "a healthy apply must not keep retrying"
        );
        b.record(false, t0);
        assert_eq!(
            b.retry_at.unwrap() - t0,
            RETRY_INITIAL,
            "a new failure after recovery must start from the initial delay"
        );
    }

    // `on_node`'s startup race: a Service can be ADDED before this node's
    // own multi-family Node object resolves its second family, so that
    // family never reaches status.loadBalancer.ingress unless the LATER
    // Node event that resolves it re-publishes. Reverting to "never
    // republish from on_node" would fail this by never detecting the
    // change at all.
    #[test]
    fn own_node_ips_changed_detects_a_newly_resolved_second_family() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5));
        assert!(
            own_node_ips_changed(&[v4], &[v4, v6]),
            "a Node event that resolves this node's second family must be detected as a \
             change, or a Service added before that resolution would never gain the second \
             family in its status.loadBalancer.ingress"
        );
    }

    // The other side: a Node event that redelivers the same address set
    // (e.g. an unrelated label update, or a duplicate watch delivery) must
    // not be treated as a change, or `on_node` would republish
    // status.loadBalancer.ingress for every tracked Service on every such
    // no-op event.
    #[test]
    fn own_node_ips_changed_ignores_a_no_op_node_event() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        assert!(
            !own_node_ips_changed(&[v4], &[v4]),
            "a Node event that doesn't change this node's own address set must not be treated \
             as one, or every unrelated Node update would trigger a redundant status write for \
             every tracked Service"
        );
    }
}
