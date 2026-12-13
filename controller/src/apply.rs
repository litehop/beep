//! Applies a `reconcile::DesiredEntries` to the dataplane's pinned
//! `FRONT_META`/`FRONT_ENDPOINTS`/`POD_TARGETS`/`NODE_ALLOW` maps. Opens them
//! from their bpffs
//! pins (`beep::attach_and_pin`'s loader already created them at load time)
//! rather than holding an `Ebpf` handle. Also opens `FWD_PENDING`/`FLOW_TABLE`
//! -- narrowed from "never touches" to "touches only via one targeted,
//! per-departed-pod conntrack eviction" (`apply_pod_targets`/
//! `beep::evict_pod_flows`): the kernel-written rows for every OTHER flow
//! must still survive every controller reconcile untouched.
//!
//! The front maps are written with the generation-swap protocol of
//! `beep::front_swap`, per front and only when its endpoint set changes: (1)
//! delete endpoint generation `g-1`, (2) write all slots under `g+1`, (3) one
//! `FRONT_META` update to `{g+1, count, flags}`. `FRONT_META` is a HASH map so
//! that single update is an atomic element replace for concurrent readers;
//! deleting a front drops its `FRONT_META` entry first, then its endpoints.
//! After a commit `g` stays as `g-1` for `PREVIOUS_GENERATION_GRACE` and is
//! then deleted; every tick also deletes any other non-current generation,
//! which is what cleans up after a crashed predecessor on startup.

use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::Context;
use aya::maps::{
    lpm_trie::{Key as LpmKey, LpmTrie},
    HashMap as AyaHashMap, Map, MapData, MapInfo, PerCpuArray,
};
use beep::front_swap::{
    apply_fronts, DesiredFront, FailureKind, FrontCapacity, FrontFailure, RecentSwaps,
};
use beep_common::{
    unmap_ipv4, FlowKey, FlowValue, FrontEndpoint, FrontEndpointKey, FrontMeta, LbFrontKey,
    PendingForwardValue, PendingReverseValue, SourceRangeData, TcpFlowKey,
};

use crate::{reconcile::DesiredEntries, seed::write_config_node_allow_ready};

/// The controller-written/-swept maps, opened once from their pins and
/// kept open across every reconcile tick (avoids a `MapData::from_pin`
/// syscall round trip per event).
pub struct PinnedMaps {
    front_meta: AyaHashMap<MapData, LbFrontKey, FrontMeta>,
    front_endpoints: AyaHashMap<MapData, FrontEndpointKey, FrontEndpoint>,
    /// The pinned front maps' `max_entries`, read once at open: the pre-write
    /// capacity check compares against what the kernel enforces, not what
    /// this process was started with.
    front_capacity: FrontCapacity,
    /// Fronts whose previous generation is still inside its grace.
    recent_swaps: RecentSwaps,
    pod_targets: AyaHashMap<MapData, [u8; 16], u8>,
    /// `POD_TARGETS`' pinned `max_entries`.
    pod_targets_max: usize,
    node_allow: AyaHashMap<MapData, [u8; 16], u8>,
    /// `NODE_ALLOW`'s pinned `max_entries`.
    node_allow_max: usize,
    source_ranges: SourceRangesTrie,
    /// Opened for the eviction sweep only (`apply_pod_targets`) -- never
    /// diffed/full-synced like the four maps above.
    fwd_pending: AyaHashMap<MapData, TcpFlowKey, PendingForwardValue>,
    rev_pending: AyaHashMap<MapData, FlowKey, PendingReverseValue>,
    flow_table: AyaHashMap<MapData, FlowKey, FlowValue>,
    /// The pinned `FLOW_TABLE`'s `max_entries`, the denominator of its
    /// occupancy.
    flow_table_max: u32,
    /// Read-only: its `FLOW_TABLE_FULL_REFUSED_SLOT` counts refused promotions.
    front_misses: PerCpuArray<MapData, u64>,
    /// "Has `fronts_known` ever been true in this process." Starts `false`
    /// on every controller start (including a restart), and once
    /// `apply` observes `fronts_known == true` it stays `true` for the rest
    /// of the process -- see `apply_node_allow`'s doc comment for why
    /// `NODE_ALLOW` needs its own sticky latch instead of just reading
    /// `desired.fronts_known` directly on each tick.
    fronts_ever_known: bool,
    /// Whether `CONFIG.node_allow_ready` has been set through these handles.
    node_allow_ready: bool,
    /// What the last tick's `NODE_ALLOW` write could not fit, if anything.
    node_allow_overflow: Option<String>,
    /// Every cluster backend (and its pod uid, if known) as of the last tick
    /// whose sweep finished. In-memory only, so it cannot see a pod that
    /// departed while the controller was down; `orphans_swept` covers that.
    /// Local departures also survive a restart via the `POD_TARGETS` rows.
    known_backends: HashMap<[u8; 16], Option<String>>,
    /// Whether this process has done its one walk of the conntrack pins for
    /// backends absent from every slice (pods that left while the controller
    /// was down). Stays `false` until it succeeds.
    orphans_swept: bool,
    pin_dir: PathBuf,
    /// Ids of the maps the handles above were opened on.
    held_ids: PinIds,
    last_full_apply: Instant,
}

/// Kernel map id of each pinned map, by pin name.
pub type PinIds = Vec<(&'static str, u32)>;

/// How long a quiet controller goes without a full apply. Backstop for drift
/// the id check cannot see (a map emptied or rewritten out of band).
pub const FULL_RESYNC_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Result of comparing the held handles with what the pins now point at.
#[derive(Debug, PartialEq, Eq)]
pub enum PinCheck {
    Steady,
    /// These pins now name different maps; the handles were re-opened.
    Repinned(Vec<&'static str>),
    ResyncDue,
}

fn repinned_names(held: &PinIds, current: &PinIds) -> Vec<&'static str> {
    held.iter()
        .filter(|held_pin| !current.contains(held_pin))
        .map(|(name, _)| *name)
        .collect()
}

/// Compares the held map ids with `current` (the pins' ids now). On a
/// mismatch, calls `reopen` and reports `Repinned` only if it succeeded; a
/// failed lookup or re-open leaves the old handles and is retried next tick.
fn poll_pins(
    held: &PinIds,
    current: anyhow::Result<PinIds>,
    since_full_apply: Duration,
    reopen: impl FnOnce() -> anyhow::Result<()>,
) -> PinCheck {
    let current = match current {
        Ok(current) => current,
        Err(e) => {
            eprintln!("controller: reading pinned map ids failed (keeping open handles): {e:#}");
            return PinCheck::Steady;
        }
    };
    let moved = repinned_names(held, &current);
    if moved.is_empty() {
        return if since_full_apply >= FULL_RESYNC_INTERVAL {
            PinCheck::ResyncDue
        } else {
            PinCheck::Steady
        };
    }
    eprintln!(
        "controller: WARN pinned maps {moved:?} were re-pinned (the loader restarted); \
         re-opening every map handle and re-applying the full state"
    );
    match reopen() {
        Ok(()) => PinCheck::Repinned(moved),
        Err(e) => {
            eprintln!("controller: re-opening pinned maps failed (will retry): {e:#}");
            PinCheck::Steady
        }
    }
}

fn open_hash_map<K: aya::Pod, V: aya::Pod>(
    pin_dir: &Path,
    name: &'static str,
    ids: &mut PinIds,
) -> anyhow::Result<AyaHashMap<MapData, K, V>> {
    let path = pin_dir.join(name);
    let map_data = MapData::from_pin(&path)
        .with_context(|| format!("opening pinned map `{name}` from {}", path.display()))?;
    ids.push((name, held_id(&map_data, name)?));
    AyaHashMap::try_from(Map::HashMap(map_data))
        .with_context(|| format!("map `{name}` is not a BPF_MAP_TYPE_HASH"))
}

fn held_id(map_data: &MapData, name: &str) -> anyhow::Result<u32> {
    Ok(map_data
        .info()
        .with_context(|| format!("reading info of opened map `{name}`"))?
        .id())
}

fn current_pin_ids(pin_dir: &Path) -> anyhow::Result<PinIds> {
    PIN_NAMES
        .iter()
        .map(|name| {
            let path = pin_dir.join(name);
            let info = MapInfo::from_pin(&path).with_context(|| {
                format!("reading pinned map `{name}` info from {}", path.display())
            })?;
            Ok((*name, info.id()))
        })
        .collect()
}

fn open_front_misses(
    pin_dir: &Path,
    ids: &mut PinIds,
) -> anyhow::Result<PerCpuArray<MapData, u64>> {
    let path = pin_dir.join("FRONT_MISSES");
    let map_data = MapData::from_pin(&path)
        .with_context(|| format!("opening pinned map `FRONT_MISSES` from {}", path.display()))?;
    ids.push(("FRONT_MISSES", held_id(&map_data, "FRONT_MISSES")?));
    PerCpuArray::try_from(Map::PerCpuArray(map_data))
        .context("map `FRONT_MISSES` is not a BPF_MAP_TYPE_PERCPU_ARRAY")
}

const PIN_NAMES: [&str; 9] = [
    "FRONT_MISSES",
    "FRONT_META",
    "FRONT_ENDPOINTS",
    "POD_TARGETS",
    "NODE_ALLOW",
    "SOURCE_RANGES",
    "FWD_PENDING",
    "REV_PENDING",
    "FLOW_TABLE",
];

type SourceRangesTrie = LpmTrie<MapData, SourceRangeData, u8>;

fn open_source_ranges(pin_dir: &Path, ids: &mut PinIds) -> anyhow::Result<SourceRangesTrie> {
    let path = pin_dir.join("SOURCE_RANGES");
    let map_data = MapData::from_pin(&path)
        .with_context(|| format!("opening pinned map `SOURCE_RANGES` from {}", path.display()))?;
    ids.push(("SOURCE_RANGES", held_id(&map_data, "SOURCE_RANGES")?));
    LpmTrie::try_from(Map::LpmTrie(map_data))
        .context("map `SOURCE_RANGES` is not a BPF_MAP_TYPE_LPM_TRIE")
}

/// What a tick must write to bring `SOURCE_RANGES` to the desired rows.
#[derive(Debug, Default, PartialEq, Eq)]
struct SourceRangeDiff {
    put: Vec<(SourceRangeData, u32)>,
    stale: Vec<(SourceRangeData, u32)>,
}

fn source_range_diff(
    existing: &HashSet<(SourceRangeData, u32)>,
    desired: &HashSet<(SourceRangeData, u32)>,
) -> SourceRangeDiff {
    SourceRangeDiff {
        put: desired.difference(existing).copied().collect(),
        stale: existing.difference(desired).copied().collect(),
    }
}

fn diff_source_ranges(
    map: &SourceRangesTrie,
    desired: &HashSet<(SourceRangeData, u32)>,
) -> anyhow::Result<SourceRangeDiff> {
    let existing = map
        .keys()
        .map(|k| k.map(|k| (k.data(), k.prefix_len())))
        .collect::<Result<HashSet<_>, _>>()?;
    Ok(source_range_diff(&existing, desired))
}

fn put_source_ranges(
    map: &mut SourceRangesTrie,
    rows: &[(SourceRangeData, u32)],
) -> anyhow::Result<()> {
    let mut failed = 0;
    for (data, prefix_len) in rows {
        if let Err(e) = map.insert(&LpmKey::new(*prefix_len, *data), &1u8, 0) {
            failed += 1;
            eprintln!(
                "controller: SOURCE_RANGES insert failed (the front admits no client in this \
                 range): {e:#}"
            );
        }
    }
    if failed > 0 {
        anyhow::bail!(
            "{failed} write(s) to `SOURCE_RANGES` failed -- see per-entry errors above; the map \
             holds at most 16384 rows (fronts x allowed ranges)"
        );
    }
    Ok(())
}

fn remove_source_ranges(
    map: &mut SourceRangesTrie,
    rows: &[(SourceRangeData, u32)],
) -> anyhow::Result<()> {
    let mut failed = 0;
    for (data, prefix_len) in rows {
        if let Err(e) = map.remove(&LpmKey::new(*prefix_len, *data)) {
            failed += 1;
            eprintln!("controller: SOURCE_RANGES delete failed (stale range stays): {e:#}");
        }
    }
    if failed > 0 {
        anyhow::bail!("{failed} delete(s) from `SOURCE_RANGES` failed -- see errors above");
    }
    Ok(())
}

fn pinned_max_entries(pin_dir: &Path, name: &str) -> anyhow::Result<u32> {
    let path = pin_dir.join(name);
    Ok(MapInfo::from_pin(&path)
        .with_context(|| format!("reading pinned map `{name}` info from {}", path.display()))?
        .max_entries())
}

impl PinnedMaps {
    pub fn open(pin_dir: &Path) -> anyhow::Result<Self> {
        let mut ids = PinIds::new();
        Ok(Self {
            front_meta: open_hash_map(pin_dir, "FRONT_META", &mut ids)?,
            front_endpoints: open_hash_map(pin_dir, "FRONT_ENDPOINTS", &mut ids)?,
            front_capacity: FrontCapacity {
                meta: pinned_max_entries(pin_dir, "FRONT_META")?,
                endpoints: pinned_max_entries(pin_dir, "FRONT_ENDPOINTS")?,
            },
            recent_swaps: RecentSwaps::default(),
            pod_targets: open_hash_map(pin_dir, "POD_TARGETS", &mut ids)?,
            pod_targets_max: pinned_max_entries(pin_dir, "POD_TARGETS")? as usize,
            node_allow: open_hash_map(pin_dir, "NODE_ALLOW", &mut ids)?,
            node_allow_max: pinned_max_entries(pin_dir, "NODE_ALLOW")? as usize,
            source_ranges: open_source_ranges(pin_dir, &mut ids)?,
            // `FWD_PENDING`/`REV_PENDING` are `BPF_MAP_TYPE_LRU_HASH`
            // (`ebpf/src/main.rs`), not `BPF_MAP_TYPE_HASH` -- `open_hash_map`
            // still opens them correctly regardless: aya's `HashMap<K, V>`
            // wrapper accepts either kernel map type on conversion (its
            // `impl_try_from_map!` macro's `HashMap from HashMap|LruHashMap`
            // arm), and this helper's `Map::HashMap(map_data)` construction
            // is just a compile-time `TryFrom` selector, not a runtime check
            // against the fd's actual kernel map type.
            fwd_pending: open_hash_map(pin_dir, "FWD_PENDING", &mut ids)?,
            rev_pending: open_hash_map(pin_dir, "REV_PENDING", &mut ids)?,
            flow_table: open_hash_map(pin_dir, "FLOW_TABLE", &mut ids)?,
            flow_table_max: pinned_max_entries(pin_dir, "FLOW_TABLE")?,
            front_misses: open_front_misses(pin_dir, &mut ids)?,
            fronts_ever_known: false,
            node_allow_ready: false,
            node_allow_overflow: None,
            known_backends: HashMap::new(),
            orphans_swept: false,
            pin_dir: pin_dir.to_path_buf(),
            held_ids: ids,
            last_full_apply: Instant::now(),
        })
    }

    /// One cheap tick check (an open plus an info read per pin, no map
    /// reads): has the loader re-pinned any map since the handles were
    /// opened, or has the full-resync interval run out? On a re-pin every
    /// handle is re-opened, keeping only the state that describes the cluster
    /// rather than the old maps.
    pub fn check_pins(&mut self, now: Instant) -> PinCheck {
        let current = current_pin_ids(&self.pin_dir);
        let since_full = now.saturating_duration_since(self.last_full_apply);
        let held = self.held_ids.clone();
        let mut fresh = None;
        let check = poll_pins(&held, current, since_full, || {
            fresh = Some(Self::open(&self.pin_dir)?);
            Ok(())
        });
        if let Some(fresh) = fresh.filter(|_| matches!(check, PinCheck::Repinned(_))) {
            let known_backends = std::mem::take(&mut self.known_backends);
            let (fronts_ever_known, orphans_swept) = (self.fronts_ever_known, self.orphans_swept);
            *self = Self {
                known_backends,
                fronts_ever_known,
                orphans_swept,
                ..fresh
            };
        }
        check
    }

    /// Brings each map's live contents to `desired` with the minimal writes --
    /// an unchanged reconcile costs only the read-back (`beep::front_swap`'s
    /// module doc for the front maps' generation-swap order). Runs every
    /// map to completion before propagating any error: a capacity failure
    /// on the front maps must never suppress the POD_TARGETS/NODE_ALLOW
    /// writes, nor one front's failure the writes of OTHER, unrelated
    /// Services in the same reconcile tick.
    ///
    /// Skips the front maps entirely while
    /// `desired.fronts_known` is `false` (`DesiredEntries`'s doc comment):
    /// syncing an empty `fronts` against these maps'
    /// actual contents would delete every front, even ones a previous run
    /// already programmed and pinned -- `desired.fronts_known == false`
    /// means "not known yet", not "no fronts should exist". NODE_ALLOW runs
    /// every tick regardless (see `apply_node_allow`'s doc comment): it
    /// stays additive-only (upsert, never delete) until `fronts_known`
    /// first becomes true this process, narrowing the cold-start Geneve
    /// blackout without reopening the restart-wipe window `fronts_known`
    /// exists to prevent. Skips the POD_TARGETS full-sync the same way as
    /// the front maps while `desired.pod_targets_known` is
    /// `false` -- same reasoning, keyed on this node's own Node LIST/watch
    /// entry instead of the whole list (`DesiredEntries::pod_targets_known`'s
    /// doc comment).
    pub fn apply(&mut self, desired: &DesiredEntries) -> anyhow::Result<()> {
        // Stamped on attempt, not success: a persistent failure is paced by
        // the retry backoff, not re-forced every tick by an overdue resync.
        self.last_full_apply = Instant::now();
        // Departed and reused pod IPs (cluster-wide, local or remote) are
        // swept in one walk BEFORE any new state naming them is written; on a
        // failed sweep only the installs naming those IPs are withheld and the
        // next tick retries.
        let installed_pod_targets: anyhow::Result<Vec<[u8; 16]>> = if desired.pod_targets_known {
            self.pod_targets
                .keys()
                .collect::<Result<_, _>>()
                .context("reading POD_TARGETS")
        } else {
            Ok(Vec::new())
        };
        let orphan_walk = if orphan_sweep_due(desired, self.orphans_swept) {
            let live: HashSet<[u8; 16]> = desired.cluster_backends.keys().copied().collect();
            Some(
                beep::orphaned_pin_backends(&self.fwd_pending, &self.flow_table, &live)
                    .context("walking conntrack for pins to departed backends"),
            )
        } else {
            None
        };
        let (orphans, orphan_walk_error) = split_orphan_walk(orphan_walk);
        let (fwd_pending, rev_pending, flow_table) = (
            &mut self.fwd_pending,
            &mut self.rev_pending,
            &mut self.flow_table,
        );
        let mut plan = plan_tick(
            desired,
            installed_pod_targets.as_deref().unwrap_or_default(),
            &mut self.known_backends,
            orphans.as_ref(),
            |pods| beep::evict_pod_flows(fwd_pending, rev_pending, flow_table, pods),
        );
        self.orphans_swept = orphans_swept_after(
            self.orphans_swept,
            orphans.as_ref(),
            plan.sweep_error.as_ref(),
        );
        let sweep_result = match plan.sweep_error.take() {
            Some(e) => Err(e.context("sweeping flows of departed or reused backend pods")),
            None => orphan_walk_error.map_or(Ok(()), Err),
        };
        // Rows go in before the front flag that makes them required and come
        // out after the flag or endpoints that stop requiring them, so a
        // restricted front never sees a missing row it should have had.
        let range_diff = if desired.fronts_known {
            Some(
                diff_source_ranges(&self.source_ranges, &desired.source_ranges)
                    .context("reading SOURCE_RANGES"),
            )
        } else {
            None
        };
        let range_put_result = match &range_diff {
            Some(Ok(diff)) => put_source_ranges(&mut self.source_ranges, &diff.put),
            Some(Err(_)) | None => Ok(()),
        };
        let fronts_result = if desired.fronts_known {
            self.apply_front_maps(&plan.fronts, plan.prune_fronts)
        } else {
            Ok(())
        };
        let range_delete_result = match range_diff {
            Some(Ok(diff)) => remove_source_ranges(&mut self.source_ranges, &diff.stale),
            Some(Err(e)) => Err(e),
            None => Ok(()),
        };
        self.fronts_ever_known =
            node_allow_may_delete(desired.fronts_known, self.fronts_ever_known);
        let (node_allow_report, node_allow_result) = apply_node_allow(
            &mut self.node_allow,
            self.node_allow_max,
            &desired.node_allow,
            self.fronts_ever_known,
        );
        let node_allow_result = node_allow_result.context("applying NODE_ALLOW");
        self.node_allow_overflow = node_allow_overflow_after(
            self.node_allow_overflow.take(),
            &node_allow_report,
            self.node_allow_max,
            desired.node_allow.len(),
        );
        if let Some(overflow) = &self.node_allow_overflow {
            eprintln!("controller: WARN {overflow}");
        }
        // Armed only after a complete Node list has been written: with an
        // empty or partial NODE_ALLOW the egress fragment drop would take a
        // node's own addresses for pods'. A set that stays over capacity
        // therefore never arms it; `node_allow_overflow` makes that visible.
        let ready_result = if node_allow_result.is_ok()
            && desired.fronts_known
            && !desired.node_allow.is_empty()
            && !self.node_allow_ready
        {
            write_config_node_allow_ready(&self.pin_dir)
                .context("marking NODE_ALLOW ready in CONFIG")
                .map(|()| self.node_allow_ready = true)
        } else {
            Ok(())
        };
        let pod_targets_result = match installed_pod_targets {
            Ok(installed) if desired.pod_targets_known => apply_pod_targets(
                &mut self.pod_targets,
                &installed,
                self.pod_targets_max,
                &plan.pod_targets,
                &plan.delete_rows,
            )
            .context("applying POD_TARGETS"),
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };

        fronts_result?;
        range_put_result?;
        range_delete_result?;
        node_allow_result?;
        ready_result?;
        pod_targets_result?;
        sweep_result?;
        Ok(())
    }
}

impl PinnedMaps {
    /// `Some(detail)` while the last `apply` left Node addresses out of
    /// `NODE_ALLOW` for lack of room; `None` once they all fit.
    pub fn node_allow_overflow(&self) -> Option<&str> {
        self.node_allow_overflow.as_deref()
    }

    /// One idle-GC delete pass over `FLOW_TABLE` for `proto`'s class: returns
    /// `(rows scanned, rows deleted)`. The caller flips that class's parity
    /// only after this succeeds.
    pub fn sweep_idle_flows(
        &mut self,
        proto: u8,
        parity: beep_common::GcParity,
    ) -> anyhow::Result<(usize, usize)> {
        beep::sweep_idle_flows(&mut self.flow_table, proto, parity)
    }

    /// One closed-row delete pass (`beep::sweep_closed_flows`): returns
    /// `(rows scanned, rows deleted)`.
    pub fn sweep_closed_flows(
        &mut self,
        seen: &mut HashSet<FlowKey>,
    ) -> anyhow::Result<(usize, usize)> {
        beep::sweep_closed_flows(&mut self.flow_table, seen)
    }

    /// Promotions `FLOW_TABLE` refused and forward rows it admitted (new
    /// flows) since the dataplane loaded, each summed over CPUs, and the
    /// table's `max_entries`.
    pub fn flow_table_pressure(&self) -> anyhow::Result<(u64, u64, u32)> {
        let sum = |slot: u32, what: &str| -> anyhow::Result<u64> {
            let per_cpu = self
                .front_misses
                .get(&slot, 0)
                .with_context(|| format!("reading the FRONT_MISSES {what} counter"))?;
            Ok(per_cpu.iter().sum())
        };
        Ok((
            sum(
                beep_common::FLOW_TABLE_FULL_REFUSED_SLOT,
                "refused-promotion",
            )?,
            sum(beep_common::FLOW_TABLE_NEW_FLOW_SLOT, "new-flow")?,
            self.flow_table_max,
        ))
    }

    /// Whether a swapped front's `g-1` grace has run out, so a reconcile pass
    /// would now delete its rows. A quiet cluster has no other trigger.
    pub fn previous_generations_due(&self, now: Instant) -> bool {
        self.recent_swaps.expired(now, PREVIOUS_GENERATION_GRACE)
    }

    /// Runs `beep::front_swap::apply_fronts` and turns its per-front failures
    /// into logged lines plus one loud reconcile-level error.
    fn apply_front_maps(
        &mut self,
        fronts: &HashMap<LbFrontKey, DesiredFront>,
        prune_absent: bool,
    ) -> anyhow::Result<()> {
        let now = Instant::now();
        let held = self.recent_swaps.held(now, PREVIOUS_GENERATION_GRACE);
        let applied = apply_fronts(
            &mut self.front_meta,
            &mut self.front_endpoints,
            self.front_capacity,
            fronts,
            prune_absent,
            &held,
        )
        .context("reading FRONT_META/FRONT_ENDPOINTS")?;
        self.recent_swaps
            .record(&applied.swapped, now, PREVIOUS_GENERATION_GRACE);
        report_front_failures(&applied.failures)
    }
}

/// How long a swapped front keeps its previous generation's rows. A reader
/// needs them only for the microseconds between its `FRONT_META` and
/// `FRONT_ENDPOINTS` lookups inside one tc invocation (no sleeping, no I/O),
/// so even a stalled vCPU is orders of magnitude below this. Two retry polls
/// (`RETRY_POLL`, 1 s) makes the follow-up pass land on a tick boundary
/// within about 3 s of the commit.
const PREVIOUS_GENERATION_GRACE: Duration = Duration::from_secs(2);

/// The front writes that failed in one pass, typed so the reconcile caller can
/// classify them (`event::front_map_observations`).
#[derive(Debug)]
pub struct FrontWritesFailed {
    /// Each failure's kind and its per-front log line.
    pub failures: Vec<(FailureKind, String)>,
    /// Cap-flag remedy, non-empty only when a `Capacity` failure is present.
    pub advice: String,
}

impl std::fmt::Display for FrontWritesFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} front write(s) failed -- see per-front errors above{}",
            self.failures.len(),
            self.advice
        )
    }
}

impl std::error::Error for FrontWritesFailed {}

fn report_front_failures(failures: &[(LbFrontKey, FrontFailure)]) -> anyhow::Result<()> {
    let mut lines = Vec::new();
    for (front, failure) in failures {
        let line = format!(
            "front {} {}",
            describe_lb_front_key(front),
            front_failure_line(failure)
        );
        eprintln!("controller: {line}");
        lines.push((failure.kind, line));
    }
    if !failures.is_empty() {
        let kinds: Vec<FailureKind> = failures.iter().map(|(_, f)| f.kind).collect();
        return Err(FrontWritesFailed {
            failures: lines,
            advice: front_failure_advice(&kinds),
        }
        .into());
    }
    Ok(())
}

/// The log line for one failed front write. Only a `Capacity` failure may talk
/// about a cap: blaming it for ENOMEM sends the operator after the wrong knob.
fn front_failure_line(failure: &FrontFailure) -> String {
    let cause = match failure.kind {
        FailureKind::Capacity => "map at capacity",
        FailureKind::OutOfMemory => {
            "kernel out of memory allocating a map element (ENOMEM), not a map-size limit; \
             retried on the next reconcile"
        }
        FailureKind::Other => "unexpected map error",
    };
    format!(
        "{} ({cause}; front left on its previous endpoints)",
        failure.message
    )
}

/// What to tell the operator after a failed apply: the cap flags only when a
/// cap was actually hit.
fn front_failure_advice(kinds: &[FailureKind]) -> String {
    if kinds.contains(&FailureKind::Capacity) {
        format!(
            "; {} / {}",
            beep::capacity_hint("FRONT_META"),
            beep::capacity_hint("FRONT_ENDPOINTS")
        )
    } else {
        String::new()
    }
}

fn describe_lb_front_key(key: &LbFrontKey) -> String {
    // front_ip is [u8; 16]; every value in play today is v4-mapped-v6, so this
    // always takes the Some arm -- the None arm is just a legible fallback
    // for a genuine v6 front, not yet reachable.
    let front = match unmap_ipv4(&key.front_ip) {
        Some(v4) => Ipv4Addr::from(u32::from_be(v4)).to_string(),
        None => format!("{:x?}", key.front_ip),
    };
    format!(
        "{front}:{}/proto={}",
        u16::from_be(key.front_port),
        key.proto
    )
}

/// `POD_TARGETS` isn't map-shaped like the front maps
/// (`reconcile::DesiredEntries::pod_targets` is a set, not a map), so it's a
/// full membership sync -- same prune-then-insert pattern as the loader's
/// own `populate_fixtures`. `delete_rows` are the departed rows whose conntrack
/// sweep already succeeded (`plan_tick`); `install` excludes IPs whose sweep is
/// still pending. Continues past an individual write failure, like the front
/// writes.
fn apply_pod_targets(
    map: &mut AyaHashMap<MapData, [u8; 16], u8>,
    installed: &[[u8; 16]],
    capacity: usize,
    install: &HashSet<[u8; 16]>,
    delete_rows: &HashSet<[u8; 16]>,
) -> anyhow::Result<()> {
    let mut failed = 0;
    for pod in delete_rows {
        if let Err(e) = map.remove(pod) {
            failed += 1;
            eprintln!(
                "controller: POD_TARGETS delete for pod {} failed: {e:#}",
                describe_pod_target_ip(*pod)
            );
        }
    }
    let held: HashSet<[u8; 16]> = installed
        .iter()
        .filter(|ip| !delete_rows.contains(*ip))
        .copied()
        .collect();
    let (inserts, refused) = plan_inserts(install, &held, capacity);
    for ip in &refused {
        failed += 1;
        eprintln!(
            "controller: POD_TARGETS has no room for pod {} (pod left undeliverable)",
            describe_pod_target_ip(*ip)
        );
    }
    for ip in &inserts {
        if let Err(e) = map.insert(ip, &1u8, 0) {
            failed += 1;
            eprintln!(
                "controller: POD_TARGETS upsert for pod {} failed (pod left undeliverable): \
                 {e:#}",
                describe_pod_target_ip(*ip)
            );
        }
    }
    if failed > 0 {
        anyhow::bail!(
            "{failed} write(s) to `POD_TARGETS` failed -- see per-entry errors above; {}",
            beep::capacity_hint("POD_TARGETS")
        );
    }
    Ok(())
}

/// The keys of `desired` to write into a set-shaped map that already holds
/// `held` and takes `capacity` entries, plus the ones that do not fit. Keys
/// already held are always kept; new keys are admitted in ascending order until
/// the map is full, so an over-full desired set loses the same keys on every
/// tick and on every node instead of whichever the hash order tried last.
fn plan_inserts(
    desired: &HashSet<[u8; 16]>,
    held: &HashSet<[u8; 16]>,
    capacity: usize,
) -> (Vec<[u8; 16]>, Vec<[u8; 16]>) {
    let mut keep: Vec<[u8; 16]> = desired.intersection(held).copied().collect();
    let mut fresh: Vec<[u8; 16]> = desired.difference(held).copied().collect();
    keep.sort_unstable();
    fresh.sort_unstable();
    let room = capacity.saturating_sub(held.len());
    let refused = fresh.split_off(room.min(fresh.len()));
    keep.extend(fresh);
    (keep, refused)
}

/// Pod IPs present in both maps under different known uids: the IP now belongs
/// to a different pod, so conntrack rows pinned for the old owner would steer
/// its in-flight packets to the new one. New IPs, unchanged uids, and IPs
/// without a known uid on either side are never reused.
fn reused_pod_ips(
    known: &HashMap<[u8; 16], Option<String>>,
    desired: &HashMap<[u8; 16], Option<String>>,
) -> HashSet<[u8; 16]> {
    desired
        .iter()
        .filter(|(ip, uid)| match (known.get(*ip), uid) {
            (Some(Some(old)), Some(new)) => old != new,
            _ => false,
        })
        .map(|(ip, _)| *ip)
        .collect()
}

/// Whether this tick should walk the conntrack pins for orphaned backends:
/// once per process, only after Services, EndpointSlices and Nodes have all
/// been listed (`fronts_known`), and never against an empty backend set. The
/// relist guards cannot protect a first list (nothing is held to compare), so
/// an empty `cluster_backends` is treated as "not trustworthy yet" rather than
/// "every pin is an orphan"; the walk waits for a non-empty one.
fn orphan_sweep_due(desired: &DesiredEntries, already_swept: bool) -> bool {
    desired.fronts_known && !already_swept && !desired.cluster_backends.is_empty()
}

type OrphanWalk = Option<anyhow::Result<HashSet<[u8; 16]>>>;

/// Separates a tick's orphan walk into the orphans to sweep and the walk's
/// error to report after the maps converge. A failed walk yields no orphans.
fn split_orphan_walk(walk: OrphanWalk) -> (Option<HashSet<[u8; 16]>>, Option<anyhow::Error>) {
    match walk {
        Some(Ok(orphans)) => (Some(orphans), None),
        Some(Err(e)) => (None, Some(e)),
        None => (None, None),
    }
}

/// The `orphans_swept` latch after a tick: set only once a walk's orphans were
/// swept without error, so a failed walk or sweep is retried next tick. The
/// arguments have distinct types so a call site cannot transpose them.
fn orphans_swept_after(
    already: bool,
    swept: Option<&HashSet<[u8; 16]>>,
    sweep_error: Option<&anyhow::Error>,
) -> bool {
    already || (swept.is_some() && sweep_error.is_none())
}

/// What one reconcile tick may write after its conntrack sweep.
pub(crate) struct TickPlan {
    /// The sweep's failure, if any; the caller reports it after every map has
    /// converged.
    sweep_error: Option<anyhow::Error>,
    /// Fronts to write: those naming an IP whose sweep is pending are held
    /// back at their installed endpoints.
    fronts: HashMap<LbFrontKey, DesiredFront>,
    /// False while a front is held back (pruning would delete it). This
    /// pauses pruning of every absent front, not just the held one, until the
    /// sweep succeeds: `plan_front_writes` only knows all-or-nothing pruning,
    /// and the pause is bounded by the sweep retry.
    prune_fronts: bool,
    /// `POD_TARGETS` IPs to insert, minus IPs whose sweep is pending.
    pod_targets: HashSet<[u8; 16]>,
    /// Departed `POD_TARGETS` rows to delete: only once their sweep succeeded,
    /// since the row is what makes the pod show up as departed on a retry.
    delete_rows: HashSet<[u8; 16]>,
}

/// Decides the sweep and runs it through `evict` (one conntrack walk for every
/// IP in the set), then derives what the rest of the tick may install.
///
/// The sweep covers (a) local `POD_TARGETS` rows no longer desired and (b)
/// every cluster backend that left `desired.cluster_backends` or came back
/// under a different uid -- including remote pods, whose pins live on this
/// (ingress) node but which `POD_TARGETS` never holds. On failure only the
/// swept IPs stay pending (in `known`, and out of the installs); everything
/// else converges. `orphans` (once per process, `orphan_sweep_due`) adds the
/// pins found to name a backend no slice carries, i.e. one that left while the
/// controller was down.
pub(crate) fn plan_tick(
    desired: &DesiredEntries,
    installed_pod_targets: &[[u8; 16]],
    known: &mut HashMap<[u8; 16], Option<String>>,
    orphans: Option<&HashSet<[u8; 16]>>,
    evict: impl FnOnce(&HashSet<[u8; 16]>) -> anyhow::Result<()>,
) -> TickPlan {
    let mut sweep: HashSet<[u8; 16]> = orphans.cloned().unwrap_or_default();
    let mut delete_rows = HashSet::new();
    if desired.pod_targets_known {
        let live: Vec<[u8; 16]> = desired.pod_targets.iter().copied().collect();
        delete_rows = beep::stale_pod_targets(installed_pod_targets, &live)
            .into_iter()
            .collect();
        sweep.extend(delete_rows.iter().copied());
        sweep.extend(
            known
                .keys()
                .filter(|ip| !desired.cluster_backends.contains_key(*ip))
                .copied(),
        );
        sweep.extend(reused_pod_ips(known, &desired.cluster_backends));
    }

    let sweep_error = if sweep.is_empty() {
        None
    } else {
        evict(&sweep).err()
    };
    let pending: HashSet<[u8; 16]> = if sweep_error.is_some() {
        sweep
    } else {
        HashSet::new()
    };

    if desired.pod_targets_known {
        if sweep_error.is_some() {
            known.retain(|ip, _| pending.contains(ip));
            for (ip, uid) in &desired.cluster_backends {
                if !pending.contains(ip) {
                    known.insert(*ip, uid.clone());
                }
            }
            delete_rows.clear();
        } else {
            known.clone_from(&desired.cluster_backends);
        }
    }

    let fronts: HashMap<_, _> = desired
        .fronts
        .iter()
        .filter(|(_, front)| {
            !front
                .endpoints
                .iter()
                .any(|ep| pending.contains(&ep.backend.pod_ip))
        })
        .map(|(key, front)| (*key, front.clone()))
        .collect();
    TickPlan {
        prune_fronts: fronts.len() == desired.fronts.len(),
        fronts,
        pod_targets: desired.pod_targets.difference(&pending).copied().collect(),
        delete_rows,
        sweep_error,
    }
}

/// Formats a `POD_TARGETS` pod IP for logging. Unlike `describe_node_allow_peer`'s
/// host-native peer key, this key is wire_ip-wrapped (`pod_targets_for_node`'s doc
/// comment), so recovering the dotted-octet form needs the extra `u32::from_be`.
fn describe_pod_target_ip(ip: [u8; 16]) -> String {
    match unmap_ipv4(&ip) {
        Some(wire) => Ipv4Addr::from(u32::from_be(wire)).to_string(),
        None => format!("{ip:x?}"),
    }
}

/// Whether `apply_node_allow` may delete stale peers this tick, given
/// `fronts_known` (this tick's `DesiredEntries::fronts_known`) and
/// `fronts_ever_known` (the latch's value coming in, i.e.
/// `PinnedMaps::fronts_ever_known` before this tick). Sticky once true:
/// `desired.fronts_known` never actually regresses within one controller
/// process (`WatchState::nodes_listed` is itself a one-way latch), but this
/// stays defensive against that changing rather than trusting it -- a
/// controller RESTART is exactly the case that matters here, and a fresh
/// process's `PinnedMaps` starts this latch at `false` again regardless of
/// what the previous process last knew.
fn node_allow_may_delete(fronts_known: bool, fronts_ever_known: bool) -> bool {
    fronts_known || fronts_ever_known
}

/// Formats a `NODE_ALLOW` peer key for logging. Keys are host-native,
/// v4-mapped-v6 (`DesiredEntries::node_allow`'s doc comment) -- every value
/// in play today unmaps cleanly; the fallback is just a legible stand-in for
/// a genuine v6 peer, not yet reachable.
fn describe_node_allow_peer(peer: [u8; 16]) -> String {
    match unmap_ipv4(&peer) {
        Some(v4) => Ipv4Addr::from(v4).to_string(),
        None => format!("{peer:x?}"),
    }
}

/// `NODE_ALLOW`'s peer-attestation full-sync -- same set-shaped,
/// prune-then-insert pattern as `apply_pod_targets` above, reusing the same
/// generic `beep::stale_pod_targets` set diff.
///
/// `may_delete` (`node_allow_may_delete`'s output) gates the delete half of
/// the sync: while it's `false` -- before `fronts_known` has ever been true
/// this process -- already-discovered peers still get upserted, but nothing
/// is ever deleted, no matter how partial `desired.node_allow` is against
/// what's already pinned. That partial-vs-pinned gap is exactly the
/// restart-wipe scenario `fronts_known` exists to prevent: a controller
/// restart's `node_ips` mid-Node-LIST is a strict subset of the peer set a
/// previous run already pinned, and wiping down to that subset would drop
/// Geneve traffic from every not-yet-relisted peer.
///
/// Returns what was refused for lack of room alongside the outcome, so the
/// caller can report it even though the tick fails.
fn apply_node_allow(
    map: &mut AyaHashMap<MapData, [u8; 16], u8>,
    capacity: usize,
    desired: &HashSet<[u8; 16]>,
    may_delete: bool,
) -> (NodeAllowRefusals, anyhow::Result<()>) {
    let read = map.keys().collect::<Result<Vec<_>, _>>();
    let held_known = read.is_ok();
    let existing = match node_allow_existing(read, may_delete) {
        Ok(existing) => existing,
        Err(e) => return (NodeAllowRefusals::unread(), Err(e)),
    };
    let live: Vec<[u8; 16]> = desired.iter().copied().collect();
    let mut failed = 0;
    let mut refusals = NodeAllowRefusals {
        held_known,
        ..NodeAllowRefusals::default()
    };
    let mut held: HashSet<[u8; 16]> = existing.iter().copied().collect();
    for stale in node_allow_stale_peers(&existing, &live, may_delete) {
        held.remove(&stale);
        if let Err(e) = map.remove(&stale) {
            failed += 1;
            eprintln!(
                "controller: NODE_ALLOW delete for peer {} failed: {e:#}",
                describe_node_allow_peer(stale)
            );
        }
    }
    let (inserts, refused) = plan_inserts(desired, &held, capacity);
    failed += refused.len();
    refusals.refused = refused;
    for ip in &inserts {
        if let Err(e) = map.insert(ip, &1u8, 0) {
            failed += 1;
            if is_capacity_refusal(&e) {
                refusals.refused.push(*ip);
            }
            eprintln!(
                "controller: NODE_ALLOW upsert for peer {} failed (node left unreachable): \
                 {e:#}",
                describe_node_allow_peer(*ip)
            );
        }
    }
    let result = if failed > 0 {
        Err(anyhow::anyhow!(
            "{failed} write(s) to `NODE_ALLOW` failed -- see per-entry errors above; {}",
            beep::capacity_hint("NODE_ALLOW")
        ))
    } else {
        Ok(())
    };
    (refusals, result)
}

/// What one `NODE_ALLOW` sync could not fit.
#[derive(Debug, Default, PartialEq)]
struct NodeAllowRefusals {
    /// Peers left out for lack of room: planned out, or refused by the kernel
    /// with a full-map errno.
    refused: Vec<[u8; 16]>,
    /// `false` when the `keys()` read failed, so the map's fill level (and
    /// with it the planned refusals) is unknown.
    held_known: bool,
    /// The sync stopped before writing anything; the previous verdict stands.
    aborted: bool,
}

impl NodeAllowRefusals {
    fn unread() -> Self {
        Self {
            aborted: true,
            ..Self::default()
        }
    }
}

/// `E2BIG`/`ENOSPC` are what a full hash map returns on insert.
fn is_capacity_refusal(e: &aya::maps::MapError) -> bool {
    match e {
        aya::maps::MapError::SyscallError(s) => {
            matches!(s.io_error.raw_os_error(), Some(libc::E2BIG | libc::ENOSPC))
        }
        _ => false,
    }
}

/// The overflow verdict after a sync. `apply` always reaches this (its
/// failures are collected, not returned early), so a verdict never outlives
/// the tick that produced it; only a sync that could not read the map keeps
/// the previous one, since clearing it would claim everything fits.
fn node_allow_overflow_after(
    previous: Option<String>,
    report: &NodeAllowRefusals,
    capacity: usize,
    desired: usize,
) -> Option<String> {
    if report.aborted {
        return previous;
    }
    node_allow_overflow_message(&report.refused, capacity, desired, report.held_known)
}

/// The peers already pinned in `NODE_ALLOW`, from the `keys()` read's result.
/// Only the delete half of the sync needs the read to succeed: while
/// `may_delete` is `false` a failed read degrades to "nothing known held" so
/// the additive upserts still go in.
fn node_allow_existing<E: Into<anyhow::Error>>(
    read: Result<Vec<[u8; 16]>, E>,
    may_delete: bool,
) -> anyhow::Result<Vec<[u8; 16]>> {
    match read {
        Ok(existing) => Ok(existing),
        Err(e) if !may_delete => {
            eprintln!(
                "controller: WARN reading NODE_ALLOW failed ({:#}); upserting without deletes",
                e.into()
            );
            Ok(Vec::new())
        }
        Err(e) => Err(e.into()),
    }
}

/// How many refused peers an overflow message names.
const NODE_ALLOW_REFUSED_LISTED: usize = 5;

/// The operator-facing line for a `NODE_ALLOW` that could not take every Node
/// address, `None` when everything fit. Names the count, the capacity and the
/// first refused addresses (ascending, the order they were refused in).
fn node_allow_overflow_message(
    refused: &[[u8; 16]],
    capacity: usize,
    desired: usize,
    held_known: bool,
) -> Option<String> {
    if refused.is_empty() {
        return None;
    }
    let fill = if held_known {
        String::new()
    } else {
        " (NODE_ALLOW could not be read, so how full it is is unknown; refusals are the \
         kernel's)"
            .to_owned()
    };
    let mut sorted = refused.to_vec();
    sorted.sort_unstable();
    let shown: Vec<String> = sorted
        .iter()
        .take(NODE_ALLOW_REFUSED_LISTED)
        .map(|ip| describe_node_allow_peer(*ip))
        .collect();
    let more = sorted.len().saturating_sub(NODE_ALLOW_REFUSED_LISTED);
    Some(format!(
        "NODE_ALLOW holds at most {capacity} node addresses but the cluster has {desired}; \
         {} refused ({}{}){fill}. Traffic from those nodes is dropped and the egress fragment \
         drop stays disarmed (fail-open) until it fits. {}",
        sorted.len(),
        shown.join(", "),
        if more > 0 {
            format!(", and {more} more")
        } else {
            String::new()
        },
        beep::capacity_hint("NODE_ALLOW"),
    ))
}

/// The additive-only guard itself: peers to delete from `NODE_ALLOW` this
/// tick. Returns nothing at all while `may_delete` is `false`, regardless of
/// how `existing`/`live` compare -- even when `live` is a strict subset of
/// `existing` (a controller restart mid-Node-LIST, the scenario
/// `apply_node_allow`'s doc comment describes). Once `may_delete` is `true`
/// it reduces to the plain `beep::stale_pod_targets` set diff, matching
/// `apply_pod_targets`'s destructive full-sync. Split out as its own pure
/// function (no bpf map I/O) so this guard is unit-testable without a live
/// pinned map.
fn node_allow_stale_peers(
    existing: &[[u8; 16]],
    live: &[[u8; 16]],
    may_delete: bool,
) -> Vec<[u8; 16]> {
    if may_delete {
        beep::stale_pod_targets(existing, live)
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use beep_common::{ipv4_mapped_v6, LbFrontBackend};

    type Known = HashMap<[u8; 16], Option<String>>;

    fn key(n: u8) -> [u8; 16] {
        let mut k = [0u8; 16];
        k[15] = n;
        k
    }

    #[test]
    fn over_capacity_peers_are_refused_by_key_order_not_hash_order() {
        // A hostile or oversized peer set must drop the same peers on every
        // tick and node; otherwise which real peer loses its slot is random.
        let desired: HashSet<_> = (1..=10).map(key).collect();
        let (inserts, refused) = plan_inserts(&desired, &HashSet::new(), 4);
        assert_eq!(inserts, (1..=4).map(key).collect::<Vec<_>>());
        assert_eq!(refused, (5..=10).map(key).collect::<Vec<_>>());
    }

    #[test]
    fn a_peer_already_in_the_map_is_never_displaced_by_a_lower_new_one() {
        // Evicting a working peer to admit a new one would cut live traffic.
        let held: HashSet<_> = [key(9)].into();
        let desired: HashSet<_> = [key(1), key(9)].into();
        let (inserts, refused) = plan_inserts(&desired, &held, 1);
        assert_eq!(inserts, vec![key(9)]);
        assert_eq!(refused, vec![key(1)]);
    }

    #[test]
    fn a_set_that_fits_is_inserted_whole_and_sorted() {
        let desired: HashSet<_> = [key(3), key(1), key(2)].into();
        let (inserts, refused) = plan_inserts(&desired, &HashSet::new(), 3);
        assert_eq!(inserts, vec![key(1), key(2), key(3)]);
        assert!(refused.is_empty());
    }

    #[test]
    fn an_over_capacity_node_set_is_reported_with_count_capacity_and_refused_peers() {
        // Without this the egress fragment drop stays disarmed (fail-open)
        // with nothing telling the operator to raise NODE_ALLOW.
        let desired: HashSet<_> = (1..=10).map(key).collect();
        let (_, refused) = plan_inserts(&desired, &HashSet::new(), 4);
        let msg = node_allow_overflow_message(&refused, 4, desired.len(), true).unwrap();
        assert!(msg.contains("at most 4"), "{msg}");
        assert!(msg.contains("has 10"), "{msg}");
        assert!(msg.contains("6 refused"), "{msg}");
        assert!(msg.contains("and 1 more"), "{msg}");
    }

    #[test]
    fn a_node_set_that_fits_raises_no_overflow() {
        // A stale warning would never recover otherwise.
        let desired: HashSet<_> = (1..=3).map(key).collect();
        let (_, refused) = plan_inserts(&desired, &HashSet::new(), 4);
        assert_eq!(node_allow_overflow_message(&refused, 4, 3, true), None);
    }

    fn full_map_error(errno: i32) -> aya::maps::MapError {
        aya::maps::MapError::SyscallError(aya::sys::SyscallError {
            call: "bpf_map_update_elem",
            io_error: std::io::Error::from_raw_os_error(errno),
        })
    }

    #[test]
    fn kernel_full_map_errnos_count_as_capacity_refusals_other_errors_do_not() {
        // A full NODE_ALLOW whose keys() read failed is only visible through
        // the insert errno; counting EPERM too would blame capacity for a
        // permissions fault.
        assert!(is_capacity_refusal(&full_map_error(libc::E2BIG)));
        assert!(is_capacity_refusal(&full_map_error(libc::ENOSPC)));
        assert!(!is_capacity_refusal(&full_map_error(libc::EPERM)));
    }

    #[test]
    fn kernel_refusals_with_an_unreadable_map_still_raise_overflow_and_say_capacity_is_unknown() {
        // Without this a genuinely full map hidden behind a failed keys()
        // read leaves the egress fragment drop disarmed with no Event.
        let report = NodeAllowRefusals {
            refused: vec![key(7)],
            held_known: false,
            aborted: false,
        };
        let msg = node_allow_overflow_after(None, &report, 4, 5).expect("overflow must be raised");
        assert!(msg.contains("unknown"), "{msg}");
        assert!(msg.contains("1 refused"), "{msg}");
    }

    #[test]
    fn a_sync_that_fits_clears_the_previous_overflow_verdict() {
        // A stale overflow would keep the Event and the operator alarm up
        // after the node set shrank.
        let report = NodeAllowRefusals {
            held_known: true,
            ..NodeAllowRefusals::default()
        };
        assert_eq!(
            node_allow_overflow_after(Some("old".into()), &report, 4, 3),
            None
        );
    }

    #[test]
    fn an_aborted_sync_keeps_the_previous_overflow_verdict() {
        // A failed delete-sync read says nothing about capacity; clearing the
        // verdict would claim every node fits while the map may be full.
        assert_eq!(
            node_allow_overflow_after(Some("old".into()), &NodeAllowRefusals::unread(), 4, 3),
            Some("old".to_owned())
        );
    }

    #[test]
    fn a_failed_node_allow_read_does_not_block_cold_start_upserts() {
        // Before the first full Node list only additive upserts run; a
        // transient keys() error must not stop them and blind Geneve ingress.
        let read: Result<Vec<[u8; 16]>, anyhow::Error> = Err(anyhow::anyhow!("EIO"));
        assert_eq!(
            node_allow_existing(read, false).unwrap(),
            Vec::<[u8; 16]>::new()
        );
    }

    #[test]
    fn a_failed_node_allow_read_still_aborts_the_delete_sync() {
        // Deleting against an unknown map state could wipe live peers.
        let read: Result<Vec<[u8; 16]>, anyhow::Error> = Err(anyhow::anyhow!("EIO"));
        assert!(node_allow_existing(read, true).is_err());
    }

    fn ids(flow_table: u32) -> PinIds {
        vec![("FRONT_META", 1), ("FLOW_TABLE", flow_table)]
    }

    #[test]
    fn a_loader_restart_does_not_leave_the_controller_writing_to_orphaned_maps() {
        let mut reopened = 0;
        let check = poll_pins(&ids(2), Ok(ids(9)), Duration::ZERO, || {
            reopened += 1;
            Ok(())
        });
        assert_eq!(
            check,
            PinCheck::Repinned(vec!["FLOW_TABLE"]),
            "a pin naming a new map id means the held handle is detached; the caller must \
             force a full apply onto the new map"
        );
        assert_eq!(reopened, 1, "handles must be re-opened exactly once");
    }

    #[test]
    fn unchanged_pins_cost_no_reopen_and_no_forced_apply() {
        let check = poll_pins(&ids(2), Ok(ids(2)), Duration::from_secs(1), || {
            panic!("re-opened handles of maps that were not re-pinned")
        });
        assert_eq!(check, PinCheck::Steady);
    }

    #[test]
    fn a_failed_reopen_keeps_the_old_handles_and_is_retried() {
        let check = poll_pins(&ids(2), Ok(ids(9)), Duration::ZERO, || {
            anyhow::bail!("pin missing while the loader restarts")
        });
        assert_eq!(
            check,
            PinCheck::Steady,
            "claiming a re-open that failed would force an apply onto the orphaned maps"
        );
    }

    #[test]
    fn an_unreadable_pin_does_not_force_an_apply() {
        let check = poll_pins(
            &ids(2),
            Err(anyhow::anyhow!("ENOENT")),
            Duration::ZERO,
            || panic!("re-opened without knowing the pins moved"),
        );
        assert_eq!(check, PinCheck::Steady);
    }

    #[test]
    fn a_quiet_controller_still_resyncs_fully_once_per_interval() {
        let just_before = FULL_RESYNC_INTERVAL - Duration::from_secs(1);
        assert_eq!(
            poll_pins(&ids(2), Ok(ids(2)), just_before, || Ok(())),
            PinCheck::Steady
        );
        assert_eq!(
            poll_pins(&ids(2), Ok(ids(2)), FULL_RESYNC_INTERVAL, || Ok(())),
            PinCheck::ResyncDue,
            "out-of-band drift in a map that kept its id is only repaired by a periodic \
             full apply"
        );
    }

    fn failure(kind: FailureKind) -> FrontFailure {
        FrontFailure {
            kind,
            message: "FRONT_ENDPOINTS write failed".to_string(),
        }
    }

    #[test]
    fn enomem_is_never_blamed_on_a_cap() {
        // Telling an operator to raise a cap on a transient kernel ENOMEM
        // sends them after the wrong knob during an incident.
        let line = front_failure_line(&failure(FailureKind::OutOfMemory));
        assert!(
            line.contains("ENOMEM") && !line.contains("capacity"),
            "{line}"
        );
        assert!(
            front_failure_advice(&[FailureKind::OutOfMemory, FailureKind::Other]).is_empty(),
            "no cap flag advice without a capacity failure"
        );
    }

    #[test]
    fn a_capacity_failure_names_the_cap_flags() {
        let line = front_failure_line(&failure(FailureKind::Capacity));
        assert!(line.contains("capacity"), "{line}");
        let advice = front_failure_advice(&[FailureKind::OutOfMemory, FailureKind::Capacity]);
        assert!(
            advice.contains("FRONT_META") && advice.contains("FRONT_ENDPOINTS"),
            "{advice}"
        );
    }

    fn ip(n: u32) -> [u8; 16] {
        ipv4_mapped_v6(n)
    }

    fn backends(pairs: &[(u32, Option<&str>)]) -> Known {
        pairs
            .iter()
            .map(|(n, uid)| (ip(*n), uid.map(str::to_owned)))
            .collect()
    }

    fn range_row(client_octet: u8, len: u32) -> (SourceRangeData, u32) {
        let mut client = [0u8; 16];
        client[0] = client_octet;
        (
            SourceRangeData {
                front: front_key(80),
                client,
            },
            len,
        )
    }

    #[test]
    fn tightened_ranges_put_the_new_rows_and_retire_the_old_so_a_dropped_range_stops_admitting() {
        let existing: HashSet<_> = [range_row(10, 168), range_row(20, 168)].into();
        let desired: HashSet<_> = [range_row(10, 168), range_row(30, 168)].into();
        let diff = source_range_diff(&existing, &desired);
        assert_eq!(diff.put, [range_row(30, 168)]);
        assert_eq!(
            diff.stale,
            [range_row(20, 168)],
            "a range removed from the Service must leave the trie"
        );
    }

    #[test]
    fn unchanged_ranges_cost_no_writes() {
        let rows: HashSet<_> = [range_row(10, 168)].into();
        assert_eq!(source_range_diff(&rows, &rows), SourceRangeDiff::default());
    }

    fn front_key(port: u16) -> LbFrontKey {
        LbFrontKey {
            front_ip: ip(100),
            front_port: port,
            proto: 6,
            _pad: 0,
        }
    }

    fn front_to(pod: u32) -> DesiredFront {
        DesiredFront {
            prefer_local: true,
            flags: 0,
            endpoints: vec![FrontEndpoint {
                backend: LbFrontBackend {
                    backend_node_ip: ip(200),
                    pod_ip: ip(pod),
                },
                target_port: 80,
                flags: 0,
                _pad: [0; 4],
            }],
        }
    }

    fn desired(cluster: Known, local: &[u32], fronts: &[(u16, u32)]) -> DesiredEntries {
        DesiredEntries {
            fronts: fronts
                .iter()
                .map(|(port, pod)| (front_key(*port), front_to(*pod)))
                .collect(),
            pod_targets: local.iter().map(|n| ip(*n)).collect(),
            cluster_backends: cluster,
            fronts_known: true,
            pod_targets_known: true,
            ..DesiredEntries::default()
        }
    }

    /// Runs `plan_tick` with an evictor that records its calls.
    fn tick(
        d: &DesiredEntries,
        installed: &[u32],
        known: &mut Known,
        fail: bool,
    ) -> (TickPlan, Vec<HashSet<[u8; 16]>>) {
        tick_with_orphans(d, installed, known, None, fail)
    }

    fn tick_with_orphans(
        d: &DesiredEntries,
        installed: &[u32],
        known: &mut Known,
        orphans: Option<&HashSet<[u8; 16]>>,
        fail: bool,
    ) -> (TickPlan, Vec<HashSet<[u8; 16]>>) {
        let installed: Vec<[u8; 16]> = installed.iter().map(|n| ip(*n)).collect();
        let mut calls = Vec::new();
        let plan = plan_tick(d, &installed, known, orphans, |pods| {
            calls.push(pods.clone());
            if fail {
                anyhow::bail!("map iter failed")
            }
            Ok(())
        });
        (plan, calls)
    }

    fn set(ns: &[u32]) -> HashSet<[u8; 16]> {
        ns.iter().map(|n| ip(*n)).collect()
    }

    #[test]
    fn departed_remote_backend_is_swept_on_the_ingress_node() {
        // Pins to a pod on another node live here, but POD_TARGETS only holds
        // local pods: without cluster-wide tracking the flow blackholes at
        // the backend's decap check until LRU eviction.
        let mut known = backends(&[(7, Some("remote"))]);
        let d = desired(Known::new(), &[], &[]);
        let (plan, calls) = tick(&d, &[], &mut known, false);
        assert_eq!(calls, vec![set(&[7])]);
        assert!(plan.sweep_error.is_none());
        assert!(known.is_empty(), "swept pod is forgotten");
    }

    #[test]
    fn reused_remote_ip_is_swept_before_the_new_pod_is_fronted() {
        // The old pod's pins would otherwise steer in-flight packets to the
        // different workload that now owns the IP.
        let mut known = backends(&[(7, Some("old"))]);
        let d = desired(backends(&[(7, Some("new"))]), &[], &[(80, 7)]);
        let (plan, calls) = tick(&d, &[], &mut known, false);
        assert_eq!(calls, vec![set(&[7])]);
        assert!(plan.sweep_error.is_none());
        assert_eq!(known, backends(&[(7, Some("new"))]));
    }

    #[test]
    fn unchanged_new_or_unidentified_backends_never_sweep() {
        // A sweep resets live flows; it must only fire on a real departure or
        // identity change.
        let mut known = backends(&[(1, Some("a")), (2, None), (3, Some("c"))]);
        let d = desired(
            backends(&[(1, Some("a")), (2, Some("x")), (3, None), (4, Some("d"))]),
            &[],
            &[],
        );
        let (_, calls) = tick(&d, &[], &mut known, false);
        assert!(calls.is_empty(), "no pod left or changed owner: {calls:?}");
    }

    #[test]
    fn local_departed_row_is_swept_even_after_a_controller_restart() {
        // `known` is empty after a restart; the POD_TARGETS row is the only
        // record that the local pod ever existed.
        let mut known = Known::new();
        let d = desired(Known::new(), &[], &[]);
        let (plan, calls) = tick(&d, &[5], &mut known, false);
        assert_eq!(calls, vec![set(&[5])]);
        assert_eq!(plan.delete_rows, set(&[5]));
    }

    #[test]
    fn remote_backend_that_left_while_the_controller_was_down_is_swept_after_restart() {
        // `known` is empty after a restart and the pod is remote, so neither
        // `known` nor POD_TARGETS remembers it: only the orphan walk's result
        // can get its pins swept, and without it they blackhole at the
        // backend's decap until LRU eviction.
        let mut known = Known::new();
        let d = desired(backends(&[(1, Some("live"))]), &[], &[(80, 1)]);
        let (plan, calls) = tick_with_orphans(&d, &[], &mut known, Some(&set(&[7])), false);
        assert_eq!(calls, vec![set(&[7])]);
        assert!(plan.sweep_error.is_none());
        assert_eq!(plan.fronts.len(), 1, "live fronts are unaffected");
    }

    #[test]
    fn failed_orphan_sweep_is_reported_so_the_next_tick_retries_it() {
        let mut known = Known::new();
        let d = desired(backends(&[(1, None)]), &[], &[]);
        let (plan, calls) = tick_with_orphans(&d, &[], &mut known, Some(&set(&[7])), true);
        assert_eq!(calls, vec![set(&[7])]);
        assert!(plan.sweep_error.is_some());
    }

    #[test]
    fn orphan_sweep_waits_for_a_full_listing_and_a_non_empty_backend_set_and_runs_once() {
        let d = desired(backends(&[(1, None)]), &[], &[]);
        assert!(orphan_sweep_due(&d, false));
        assert!(
            !orphan_sweep_due(&d, true),
            "a second walk would reset flows pinned since the first"
        );
        let mut partial = desired(backends(&[(1, None)]), &[], &[]);
        partial.fronts_known = false;
        assert!(
            !orphan_sweep_due(&partial, false),
            "before the full listing every pin looks orphaned"
        );
        let empty = desired(Known::new(), &[], &[]);
        assert!(
            !orphan_sweep_due(&empty, false),
            "an empty first list is untrusted: sweeping against it would reset every live flow"
        );
    }

    #[test]
    fn orphan_latch_sets_only_after_a_clean_walk_and_sweep() {
        let sweep_err = anyhow::anyhow!("sweep failed");
        assert!(
            orphans_swept_after(false, Some(&set(&[7])), None),
            "a clean sweep must latch or every tick re-walks the tables and resets flows pinned since"
        );
        assert!(
            !orphans_swept_after(false, Some(&set(&[7])), Some(&sweep_err)),
            "a failed sweep must stay unlatched so the next tick retries it"
        );
        assert!(
            !orphans_swept_after(false, None, None),
            "no walk happened (failed or not due): nothing was swept"
        );
        assert!(
            orphans_swept_after(true, None, None),
            "the latch never resets"
        );
        assert!(
            orphans_swept_after(true, Some(&set(&[7])), Some(&sweep_err)),
            "the latch never resets"
        );
    }

    #[test]
    fn failed_orphan_walk_is_reported_and_leaves_the_latch_open() {
        let (orphans, err) = split_orphan_walk(Some(Err(anyhow::anyhow!("map read failed"))));
        assert!(orphans.is_none(), "a failed walk has no orphans to sweep");
        assert!(err.is_some(), "the walk error must reach the tick's result");
        assert!(
            !orphans_swept_after(false, orphans.as_ref(), None),
            "a failed walk must be retried next tick, or orphaned pins blackhole until LRU eviction"
        );

        let (orphans, err) = split_orphan_walk(Some(Ok(set(&[7]))));
        assert_eq!((orphans, err.is_some()), (Some(set(&[7])), false));
        let (orphans, err) = split_orphan_walk(None);
        assert_eq!((orphans, err.is_some()), (None, false));
    }

    #[test]
    fn every_departed_and_reused_ip_shares_one_table_walk() {
        let mut known = backends(&[(1, Some("a")), (2, Some("b")), (3, Some("c"))]);
        let d = desired(backends(&[(3, Some("c2"))]), &[], &[]);
        let (_, calls) = tick(&d, &[9], &mut known, false);
        assert_eq!(calls, vec![set(&[1, 2, 3, 9])]);
    }

    #[test]
    fn unknown_pod_targets_skip_the_sweep_and_keep_tracking() {
        // Own node not resolved yet: the cluster set is untrustworthy, so
        // nothing may be swept or forgotten.
        let mut known = backends(&[(7, Some("remote"))]);
        let mut d = desired(Known::new(), &[], &[]);
        d.pod_targets_known = false;
        let (_, calls) = tick(&d, &[], &mut known, false);
        assert!(calls.is_empty());
        assert_eq!(known, backends(&[(7, Some("remote"))]));
    }

    #[test]
    fn failed_sweep_withholds_only_the_affected_ips_installs() {
        // R's IP changed owner and its sweep fails; S is unrelated. S's front
        // and POD_TARGETS row, and a new front, must still converge -- only
        // what names R waits for the retry.
        let mut known = backends(&[(7, Some("old")), (8, Some("s"))]);
        let d = desired(
            backends(&[(7, Some("new")), (8, Some("s")), (9, Some("t"))]),
            &[7, 8, 9],
            &[(80, 7), (81, 8), (82, 9)],
        );
        let (plan, calls) = tick(&d, &[7, 8], &mut known, true);
        assert_eq!(calls, vec![set(&[7])]);
        assert!(plan.sweep_error.is_some());
        assert_eq!(
            plan.fronts.keys().copied().collect::<HashSet<_>>(),
            [front_key(81), front_key(82)].into_iter().collect(),
            "only the front naming the unswept IP is held back"
        );
        assert!(
            !plan.prune_fronts,
            "pruning would delete the held-back front instead of leaving it"
        );
        assert_eq!(plan.pod_targets, set(&[8, 9]));
        assert_eq!(
            known,
            backends(&[(7, Some("old")), (8, Some("s")), (9, Some("t"))]),
            "the reuse stays pending; unaffected backends are tracked"
        );

        let (plan, calls) = tick(&d, &[7, 8], &mut known, false);
        assert_eq!(calls, vec![set(&[7])], "the retry sweeps the pending IP");
        assert_eq!(plan.fronts.len(), 3);
        assert!(plan.prune_fronts);
        assert_eq!(plan.pod_targets, set(&[7, 8, 9]));
    }

    #[test]
    fn failed_sweep_keeps_departed_pod_rows_so_next_tick_retries() {
        // Deleting the row before a failed sweep orphans that pod's flows
        // forever: nothing would mark it departed again.
        let mut known = Known::new();
        let d = desired(Known::new(), &[], &[]);
        let (plan, _) = tick(&d, &[1, 2], &mut known, true);
        assert!(plan.delete_rows.is_empty());
        let (plan, calls) = tick(&d, &[1, 2], &mut known, false);
        assert_eq!(calls, vec![set(&[1, 2])]);
        assert_eq!(plan.delete_rows, set(&[1, 2]));
    }

    #[test]
    fn departed_pod_whose_sweep_is_pending_is_recognised_when_its_ip_returns() {
        // The IP leaves, the sweep fails, the IP returns under a new pod: the
        // departed pod's pins must still be swept.
        let mut known = backends(&[(1, Some("old"))]);
        let gone = desired(Known::new(), &[], &[]);
        let (_, _) = tick(&gone, &[], &mut known, true);
        let back = desired(backends(&[(1, Some("new"))]), &[], &[]);
        let (_, calls) = tick(&back, &[], &mut known, false);
        assert_eq!(calls, vec![set(&[1])]);
    }

    #[test]
    fn node_allow_stale_peers_never_deletes_before_fronts_known_first_seen() {
        // Regression test for the restart-wipe bug: a controller
        // restart's `desired.node_allow` mid-Node-LIST is a strict SUBSET of
        // what a previous run already pinned to NODE_ALLOW -- exactly what
        // `existing`/`live` model here. If this guard is reverted (deletes
        // computed unconditionally), this call returns `[2, 3]` instead of
        // `[]`, and every not-yet-relisted peer's Geneve traffic gets
        // dropped until the full Node LIST completes.
        let existing = [ipv4_mapped_v6(1), ipv4_mapped_v6(2), ipv4_mapped_v6(3)];
        let live = [ipv4_mapped_v6(1)];

        let stale = node_allow_stale_peers(&existing, &live, false);

        assert_eq!(
            stale,
            Vec::<[u8; 16]>::new(),
            "additive-only mode (fronts_known not yet seen true) must never delete a peer, even \
             though the restarted controller's live set is a strict subset of what's already \
             pinned -- deleting here is the restart-wipe bug fronts_known exists to prevent"
        );
    }

    #[test]
    fn node_allow_stale_peers_deletes_once_fronts_known_has_been_seen_true() {
        // Complement of the test above: once the latch has flipped (the
        // Node LIST is known-complete), NODE_ALLOW must go back to a real
        // full-sync, or a peer removed from the cluster stays admitted
        // forever.
        let existing = [ipv4_mapped_v6(1), ipv4_mapped_v6(2), ipv4_mapped_v6(3)];
        let live = [ipv4_mapped_v6(1)];

        let mut stale = node_allow_stale_peers(&existing, &live, true);
        stale.sort_unstable();

        assert_eq!(
            stale,
            vec![ipv4_mapped_v6(2), ipv4_mapped_v6(3)],
            "destructive full-sync mode must delete every peer no longer in the desired set, \
             the same way apply_pod_targets's full-sync already does"
        );
    }

    #[test]
    fn node_allow_may_delete_latches_true_once_fronts_known_has_been_seen() {
        // The latch itself: once `fronts_known` has been observed true on
        // any past tick, later ticks must stay destructive even if
        // `fronts_known` were to report false again -- a fresh
        // `PinnedMaps` (a controller restart) is the only thing allowed to
        // reset this back to additive-only.
        assert!(
            !node_allow_may_delete(false, false),
            "fronts_known never yet true and no latch set -- must stay additive-only"
        );
        assert!(
            node_allow_may_delete(true, false),
            "fronts_known true on this tick must switch to destructive mode immediately, not \
             wait for a later tick"
        );
        assert!(
            node_allow_may_delete(false, true),
            "the latch must stay tripped even if fronts_known transiently reports false again \
             -- regressing back to additive-only would silently stop pruning removed peers"
        );
    }
}
