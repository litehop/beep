//! Reusable attach/pin/config logic behind the `beep` eBPF loader's
//! hard-won invariants -- extracted out of the `beep` binary (`src/main.rs`)
//! into this library target so a future control-plane binary (Phase 5's
//! Service/EndpointSlice watcher) reuses it instead of re-deriving the same
//! invariants from scratch: the `drop(ebpf)` restart-branch detach, pin
//! reuse across a loader restart, the dot-in-filename EPERM avoidance in
//! link pin paths, and map-reopen-from-pin.

pub mod front_swap;
pub mod pin_migrate;

// build.rs's `.BTF.ext` rewrite; build scripts can't host tests themselves.
#[cfg(test)]
#[path = "../build_support/btf_ext.rs"]
#[allow(dead_code)]
mod btf_ext;

use std::{collections::HashSet, net::IpAddr, path::Path};

use anyhow::{anyhow, bail, Context};
use aya::{
    include_bytes_aligned,
    maps::{Array as AyaArray, HashMap as AyaHashMap, MapData, MapInfo},
    programs::{
        links::{FdLink, LinkError, PinnedLink},
        tc::{SchedClassifierLink, TcAttach},
        LinkOrder, ProgramError, SchedClassifier, TcAttachType,
    },
    sys::SyscallError,
    Ebpf, EbpfLoader,
};
use beep_common::{
    decode_tcp_flow_key, encode_flow_key, ipv4_mapped_v6, parity_sweep_deletes, parse_source_cidr,
    port_memo_wanted, sweep_class, wire_ip, Config, FlowDirection, FlowKey, FlowValue,
    ForwardFlowValue, GcParity, PendingForwardValue, PendingReverseValue, PodCidr, SourceCidr,
    TcpFlowKey, UplinkConfig, BPF_F_NO_PREALLOC, FLOW_FLAG_CLOSED, IPPROTO_TCP, IPPROTO_UDP,
    TCP_FLOW_KEY_LEN,
};
use clap::ValueEnum;
use pin_migrate::{
    apply_restore, couple_front_fates, plan_restore, snapshot_pin, Entry, Fate, FRONT_ENDPOINTS,
    FRONT_META,
};

// Every map `beep-ebpf` declares (`ebpf/src/main.rs`'s
// `#[map]` statics). Pinned by name below so a loader restart reuses them
// instead of `Ebpf::load` creating an empty set -- an omission here silently
// drops that map's state on every restart with no build-time signal.
pub const MAP_NAMES: [&str; 11] = [
    "CONFIG",
    "SOURCE_RANGES",
    "UPLINK_CONFIG",
    "FRONT_META",
    "FRONT_ENDPOINTS",
    "FRONT_MISSES",
    "POD_TARGETS",
    "NODE_ALLOW",
    "FWD_PENDING",
    "REV_PENDING",
    "FLOW_TABLE",
];

/// Pins an earlier release created for maps that no longer exist. aya
/// silently reuses any pin it finds, so a stale pin would sit in the pin
/// dir forever (and a later map reusing the name would inherit its layout).
const LEGACY_MAP_PINS: [&str; 3] = ["LB_FRONT_MAP", "TARGET_PORTS", "REJECT_BUCKET"];

/// Removes `LEGACY_MAP_PINS` under `pin_dir`; returns the names it removed.
pub fn remove_legacy_map_pins(pin_dir: &Path) -> anyhow::Result<Vec<&'static str>> {
    let mut removed = Vec::new();
    for name in LEGACY_MAP_PINS {
        let path = pin_dir.join(name);
        match std::fs::remove_file(&path) {
            Ok(()) => removed.push(name),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("removing legacy map pin {}", path.display()))
            }
        }
    }
    Ok(removed)
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_ip_proto(self) -> u8 {
        match self {
            Proto::Tcp => IPPROTO_TCP,
            Proto::Udp => IPPROTO_UDP,
        }
    }
}

/// One FRONT_IP:PORT -> backend-node/PodIP:TargetPort fixture entry (see the
/// `--fixture` CLI flag's doc comment in `src/main.rs` for the full field
/// semantics). Lives here, not in the binary, because `local_pod_ips`'s
/// signature and its tests need the type.
///
/// Address fields are `IpAddr`, not `Ipv4Addr`: a Service and its backend
/// Pod can each independently be IPv4 or IPv6 (`beep-ebpf`'s dual-stack
/// inner-packet parsing), so the fixture format itself must not assume one
/// family. `wire_ip_v6`/`tunnel_remote_v6` below widen a parsed field into
/// the `[u8; 16]` shape the maps store, picking the convention (wire-token
/// vs. `bpf_tunnel_key`-native) that field's map actually uses.
#[derive(Clone, Copy, Debug)]
pub struct Fixture {
    pub front_ip: IpAddr,
    pub front_port: u16,
    pub proto: Proto,
    pub backend_node_ip: IpAddr,
    pub pod_ip: IpAddr,
    pub target_port: u16,
    /// Optional trailing `affinity` field: the front hashes new flows on the
    /// client IP alone (`FRONT_FLAG_CLIENT_IP_AFFINITY`).
    pub client_ip_affinity: bool,
    /// Optional trailing CIDR: the front admits new flows only from clients
    /// inside it (`FRONT_FLAG_SOURCE_RANGES`). Repeat the front's `--fixture`
    /// with another CIDR to allow more than one range.
    pub source_range: Option<SourceCidr>,
}

/// Widens a *wire-token* address field (`Fixture::front_ip`/`pod_ip`) into
/// `beep_common`'s dual-stack `[u8; 16]` shape: a v4 address goes through
/// `wire_ip` + `ipv4_mapped_v6`, exactly the embedding `beep-ebpf`'s inner-
/// packet parsing produces for a real v4 packet; a v6 address's own octets
/// already ARE that same wire representation (an IPv6 address has no
/// separate host-order form the way a v4 address's `u32` does), so no
/// conversion beyond `Ipv6Addr::octets()` is needed.
pub fn wire_ip_v6(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => ipv4_mapped_v6(wire_ip(u32::from(v4))),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Widens a Geneve tunnel-remote address field (`Fixture::backend_node_ip`,
/// and `--node-ip` for `NODE_ALLOW`) into the same `[u8; 16]` shape, but in
/// `bpf_tunnel_key.remote_ipv4`'s host-native convention for a v4 address
/// (confirmed empirically against a live kernel -- see `ebpf/src/main.rs`'s
/// module doc) rather than `wire_ip_v6`'s wire-token one. A v6 address has
/// no such host/wire distinction, so this is identical to `wire_ip_v6`'s v6
/// arm.
pub fn tunnel_remote_v6(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => ipv4_mapped_v6(u32::from(v4)),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Splits a `--fixture` string on top-level `:` delimiters, treating a
/// bracketed `[...]` span as one token -- the same convention `SocketAddr`'s
/// own `Display`/`FromStr` uses to disambiguate a literal IPv6 address's own
/// internal `:` characters from the fixture format's field separators.
fn split_fixture_fields(s: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut rest = s;
    while !rest.is_empty() {
        let (field, remainder) = if let Some(after_bracket) = rest.strip_prefix('[') {
            match after_bracket.find(']') {
                Some(end) => {
                    let after = &after_bracket[end + 1..];
                    (
                        &after_bracket[..end],
                        after.strip_prefix(':').unwrap_or(after),
                    )
                }
                None => (rest, ""),
            }
        } else if let Some(i) = rest.find(':') {
            (&rest[..i], &rest[i + 1..])
        } else {
            (rest, "")
        };
        fields.push(field);
        rest = remainder;
    }
    fields
}

pub fn parse_fixture(s: &str) -> Result<Fixture, String> {
    let parts = split_fixture_fields(s);
    let usage = || {
        format!(
            "expected front_ip:front_port:proto:backend_node_ip:pod_ip:target_port\
             [:affinity][:allowed_cidr] (bracket an IPv6 address or CIDR, e.g. `[2001:db8::1]`), \
             got `{s}`"
        )
    };
    let [front_ip, front_port, proto, backend_node_ip, pod_ip, target_port, tail @ ..] =
        parts.as_slice()
    else {
        return Err(usage());
    };
    let mut client_ip_affinity = false;
    let mut source_range = None;
    for field in tail {
        if *field == "affinity" && !client_ip_affinity {
            client_ip_affinity = true;
        } else if let (None, Some(cidr)) = (source_range, parse_source_cidr(field)) {
            source_range = Some(cidr);
        } else {
            return Err(usage());
        }
    }
    let not_mapped = |what: &str, raw: &str| -> Result<IpAddr, String> {
        let ip: IpAddr = raw.parse().map_err(|e| format!("{what} `{raw}`: {e}"))?;
        match ip {
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => Err(format!(
                "{what} `{raw}`: v4-mapped IPv6 literals collide with the IPv4 key; write the IPv4 address"
            )),
            ip => Ok(ip),
        }
    };
    Ok(Fixture {
        client_ip_affinity,
        source_range,
        front_ip: not_mapped("front_ip", front_ip)?,
        front_port: front_port
            .parse()
            .map_err(|e| format!("front_port `{front_port}`: {e}"))?,
        proto: match *proto {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            other => return Err(format!("proto: expected `tcp` or `udp`, got `{other}`")),
        },
        backend_node_ip: backend_node_ip
            .parse()
            .map_err(|e| format!("backend_node_ip `{backend_node_ip}`: {e}"))?,
        pod_ip: not_mapped("pod_ip", pod_ip)?,
        target_port: target_port
            .parse()
            .map_err(|e| format!("target_port `{target_port}`: {e}"))?,
    })
}

/// Wire-form pod_ips of fixtures THIS node itself backs (`backend_node_ip
/// == node_ip`) -- the `POD_TARGETS` local serving-set, unlike `FRONT_META`/
/// `FRONT_ENDPOINTS` which every node populates identically from the full
/// fixture set since any node can be ingress for any front. `node_ip`'s family
/// need not match every fixture's `backend_node_ip`; `IpAddr`'s `PartialEq`
/// already treats a v4 and a v6 address as unequal regardless of numeric
/// value, so a cross-family fixture is correctly excluded rather than
/// spuriously matched.
pub fn local_pod_ips(fixtures: &[Fixture], node_ip: IpAddr) -> Vec<[u8; 16]> {
    fixtures
        .iter()
        .filter(|f| f.backend_node_ip == node_ip)
        .map(|f| wire_ip_v6(f.pod_ip))
        .collect()
}

/// Keys in `existing` (a map's current contents, carried over from a prior
/// loader/controller run against the same pinned map) that `live` (this
/// run's desired set) no longer claims. Split out of `populate_fixtures` as
/// a pure function so the prune decision is testable without a live eBPF
/// map. Generic over the key type (`[u8; 16]` for both `POD_TARGETS` and
/// `NODE_ALLOW`) rather than duplicated per map: both are the identical
/// prune-then-insert set diff.
pub fn stale_pod_targets<T: Copy + Eq + std::hash::Hash>(existing: &[T], live: &[T]) -> Vec<T> {
    let live: HashSet<T> = live.iter().copied().collect();
    existing
        .iter()
        .copied()
        .filter(|ip| !live.contains(ip))
        .collect()
}

/// A `FLOW_TABLE` key's own `FlowDirection` tag byte (`FlowKey`'s last byte,
/// `beep_common::encode_flow_key`'s doc comment), or `None` for a tag value
/// `beep-ebpf` never writes. Callers MUST branch on this before reading
/// either the key (Reverse/PortMemo) or the value's union arm (Forward) --
/// `FlowValue::as_forward` is an unchecked read
/// (`beep_common`'s own doc comment on `FlowValue`) that silently returns
/// garbage for the wrong arm instead of erroring.
pub fn flow_key_direction(key: &FlowKey) -> Option<FlowDirection> {
    match key[TCP_FLOW_KEY_LEN] {
        x if x == FlowDirection::Forward as u8 => Some(FlowDirection::Forward),
        x if x == FlowDirection::Reverse as u8 => Some(FlowDirection::Reverse),
        x if x == FlowDirection::PortMemo as u8 => Some(FlowDirection::PortMemo),
        _ => None,
    }
}

/// Forward-role rows (`FWD_PENDING` entries, or `FLOW_TABLE` rows the caller
/// has already confirmed are `FlowDirection::Forward`-tagged via
/// `flow_key_direction` and read with `FlowValue::as_forward`) whose backend
/// points at any of `departed_pods` -- the eviction sweep's Forward case. Forward is
/// the ONLY role where pod identity lives in the VALUE rather than the key: the
/// key is `(client, front, proto)`, which never carries pod identity at all.
/// Generic over `K` so the identical filter serves both `FWD_PENDING`'s
/// `TcpFlowKey` and `FLOW_TABLE`'s wider `FlowKey`.
pub fn stale_forward_entries<K: Copy>(
    entries: &[(K, ForwardFlowValue)],
    departed_pods: &HashSet<[u8; 16]>,
) -> Vec<K> {
    entries
        .iter()
        .filter(|(_, value)| departed_pods.contains(&value.backend.pod_ip))
        .map(|(key, _)| *key)
        .collect()
}

/// `FLOW_TABLE` keys tagged `Reverse` or `PortMemo` whose key embeds
/// any of `departed_pods` in bytes 16..32 (`decode_tcp_flow_key`'s `other_ip`) --
/// the eviction sweep's Reverse/PortMemo case. Both roles key on
/// `(client, ..., pod_ip, ...)`, the exact opposite of Forward's value-based
/// match above, and share this identical match: PortMemo's key shape is
/// Reverse's own (`common/src/lib.rs`'s `PortMemo` doc comment), so a stale
/// memo for a reused pod IP is the same misrouting hazard a stale reverse
/// entry is. Caller must pass only already tag-filtered keys (via
/// `flow_key_direction`) -- this function does not itself check the tag.
pub fn stale_flow_table_keys(keys: &[FlowKey], departed_pods: &HashSet<[u8; 16]>) -> Vec<FlowKey> {
    keys.iter()
        .copied()
        .filter(|key| {
            let tcp_key: TcpFlowKey = key[..TCP_FLOW_KEY_LEN].try_into().unwrap();
            let (_, _, other_ip, _, _) = decode_tcp_flow_key(&tcp_key);
            departed_pods.contains(&other_ip)
        })
        .collect()
}

/// Backend pod IPs named by a forward pin (`FWD_PENDING` entries and
/// `FLOW_TABLE` Forward rows) that are absent from `live`: pins whose pod left
/// every EndpointSlice while no controller was running to sweep them.
///
/// The walks are not atomic against the dataplane, but a pin present for the
/// whole walk is never skipped: `bpf_map_get_next_key` iterates the hash
/// buckets, and only a delete of the walk's current key (LRU eviction or a
/// TCP-close delete) makes the kernel restart from the first key, which yields
/// duplicates, not gaps. A pin
/// inserted mid-walk may be missed, which only leaves it to LRU eviction.
pub fn orphaned_pin_backends(
    fwd_pending: &AyaHashMap<MapData, TcpFlowKey, PendingForwardValue>,
    flow_table: &AyaHashMap<MapData, FlowKey, FlowValue>,
    live: &HashSet<[u8; 16]>,
) -> anyhow::Result<HashSet<[u8; 16]>> {
    let mut pinned = HashSet::new();
    for entry in fwd_pending.iter() {
        pinned.insert(entry?.1.flow.backend.pod_ip);
    }
    for entry in flow_table.iter() {
        let (key, value) = entry?;
        if flow_key_direction(&key) == Some(FlowDirection::Forward) {
            pinned.insert(value.as_forward().backend.pod_ip);
        }
    }
    Ok(backends_absent_from(&pinned, live))
}

/// Pinned backend IPs that no EndpointSlice names any more.
pub fn backends_absent_from(
    pinned: &HashSet<[u8; 16]>,
    live: &HashSet<[u8; 16]>,
) -> HashSet<[u8; 16]> {
    pinned.difference(live).copied().collect()
}

/// Runs the full conntrack eviction sweep for ALL of a tick's departed pod IPs
/// in one pass over each map (set-membership per row), so a mass scale-down
/// costs three table walks, not three per pod, against the live pinned
/// `FWD_PENDING`/`REV_PENDING`/`FLOW_TABLE` maps -- shared by the
/// controller's per-reconcile `POD_TARGETS` prune (`apply_pod_targets`) and
/// the loader's hidden `evict-pod` one-shot test trigger, so
/// `scripts/smoke.sh` exercises the exact sweep logic production runs.
///
/// Collects every matching key from ALL maps into `Vec`s before removing
/// any of them: they are all `BPF_MAP_TYPE_LRU_HASH`,
/// and deleting while `.iter()` is still walking a live LRU map races the
/// kernel's own LRU bookkeeping. Logs and continues past an individual
/// delete failure rather than aborting -- same convention as
/// `apply_diff_ops` (`controller/src/apply.rs`) -- so one map-at-capacity
/// error never leaves the other map's stale rows behind.
pub fn evict_pod_flows(
    fwd_pending: &mut AyaHashMap<MapData, TcpFlowKey, PendingForwardValue>,
    rev_pending: &mut AyaHashMap<MapData, FlowKey, PendingReverseValue>,
    flow_table: &mut AyaHashMap<MapData, FlowKey, FlowValue>,
    departed_pods: &HashSet<[u8; 16]>,
) -> anyhow::Result<()> {
    if departed_pods.is_empty() {
        return Ok(());
    }
    let pending_entries: Vec<(TcpFlowKey, ForwardFlowValue)> = fwd_pending
        .iter()
        .map(|entry| entry.map(|(key, value)| (key, value.flow)))
        .collect::<Result<_, _>>()?;
    let stale_pending = stale_forward_entries(&pending_entries, departed_pods);
    let rev_pending_keys: Vec<FlowKey> = rev_pending.keys().collect::<Result<_, _>>()?;
    let stale_rev_pending = stale_flow_table_keys(&rev_pending_keys, departed_pods);

    let mut forward_entries = Vec::new();
    let mut reverse_and_port_memo_keys = Vec::new();
    for entry in flow_table.iter() {
        let (key, value) = entry?;
        match flow_key_direction(&key) {
            Some(FlowDirection::Forward) => forward_entries.push((key, value.as_forward())),
            Some(FlowDirection::Reverse) | Some(FlowDirection::PortMemo) => {
                reverse_and_port_memo_keys.push(key)
            }
            None => {}
        }
    }
    let mut stale_flow_table = stale_forward_entries(&forward_entries, departed_pods);
    stale_flow_table.extend(stale_flow_table_keys(
        &reverse_and_port_memo_keys,
        departed_pods,
    ));

    let mut failed = 0;
    for key in &stale_pending {
        if let Err(e) = fwd_pending.remove(key) {
            failed += 1;
            eprintln!("controller: FWD_PENDING eviction delete failed: {e:#}");
        }
    }
    for key in &stale_rev_pending {
        if let Err(e) = rev_pending.remove(key) {
            failed += 1;
            eprintln!("controller: REV_PENDING eviction delete failed: {e:#}");
        }
    }
    for key in &stale_flow_table {
        if let Err(e) = flow_table.remove(key) {
            failed += 1;
            eprintln!("controller: FLOW_TABLE eviction delete failed: {e:#}");
        }
    }
    if failed > 0 {
        anyhow::bail!("{failed} conntrack eviction delete(s) failed -- see per-entry errors above");
    }
    Ok(())
}

/// Whether the sweep of `class` (`beep_common::sweep_class`) deletes this
/// Forward/Reverse row.
fn row_swept(key: &FlowKey, value: &FlowValue, class: u8, parity: GcParity) -> bool {
    let proto = key[TCP_FLOW_KEY_LEN - 1];
    sweep_class(value.flags(), proto) == class && parity_sweep_deletes(value.flags(), proto, parity)
}

/// `FLOW_TABLE` keys the idle sweep of `class` deletes: Forward/Reverse rows
/// it owns (`beep_common::sweep_class`: a protocol's rows, except that closed
/// TCP rows belong to the UDP sweep) whose parity bit differs from the global
/// parity (`beep_common::parity_sweep_deletes`), plus every PortMemo row whose
/// reverse row is not among the survivors (`beep_common::port_memo_wanted`).
/// Pure so the keep/delete decision is testable without a kernel map.
pub fn idle_flow_keys(rows: &[(FlowKey, FlowValue)], class: u8, parity: GcParity) -> Vec<FlowKey> {
    doomed_flow_keys(rows, &|key, value| row_swept(key, value, class, parity))
}

/// `idle_flow_keys` for an arbitrary per-row rule: the Forward/Reverse rows
/// `swept` selects, plus every PortMemo row whose reverse row survives it not.
fn doomed_flow_keys(
    rows: &[(FlowKey, FlowValue)],
    swept: &dyn Fn(&FlowKey, &FlowValue) -> bool,
) -> Vec<FlowKey> {
    let mut doomed = Vec::new();
    let mut surviving_reverse: std::collections::HashMap<FlowKey, u16> =
        std::collections::HashMap::new();
    for (key, value) in rows {
        match flow_key_direction(key) {
            Some(FlowDirection::Forward) | Some(FlowDirection::Reverse) => {
                if swept(key, value) {
                    doomed.push(*key);
                } else if flow_key_direction(key) == Some(FlowDirection::Reverse) {
                    surviving_reverse.insert(*key, value.as_reverse().original_client_port);
                }
            }
            _ => {}
        }
    }
    for (key, value) in rows {
        if flow_key_direction(key) != Some(FlowDirection::PortMemo) {
            continue;
        }
        let (client_port, reverse_key) = memo_reverse_key(key, value, key[TCP_FLOW_KEY_LEN - 1]);
        if !port_memo_wanted(client_port, surviving_reverse.get(&reverse_key).copied()) {
            doomed.push(*key);
        }
    }
    doomed
}

/// The memo's real client port and the key of the `Reverse` row it points at.
fn memo_reverse_key(key: &FlowKey, value: &FlowValue, proto: u8) -> (u16, FlowKey) {
    let tcp_key: TcpFlowKey = key[..TCP_FLOW_KEY_LEN].try_into().unwrap();
    let (client_ip, client_port, pod_ip, target_port, _) = decode_tcp_flow_key(&tcp_key);
    let reverse_key = encode_flow_key(
        client_ip,
        value.as_port_memo().backend_src_port,
        pod_ip,
        target_port,
        proto,
        FlowDirection::Reverse,
    );
    (client_port, reverse_key)
}

/// Whether `key`, snapshotted as idle, still is by the time it is about to be
/// deleted. `fresh` reads the current row. A packet that matched the row
/// since the snapshot copied the new parity into it (and a memo follows its
/// reverse row), so the deletion is skipped. This shrinks the sweep-vs-packet
/// race from the whole scan to the gap between this read and the delete.
pub fn still_idle(
    key: &FlowKey,
    class: u8,
    parity: GcParity,
    fresh: &dyn Fn(&FlowKey) -> Option<FlowValue>,
) -> bool {
    still_doomed(key, &|k, v| row_swept(k, v, class, parity), fresh)
}

/// `still_idle` for an arbitrary per-row rule (`doomed_flow_keys`).
fn still_doomed(
    key: &FlowKey,
    swept: &dyn Fn(&FlowKey, &FlowValue) -> bool,
    fresh: &dyn Fn(&FlowKey) -> Option<FlowValue>,
) -> bool {
    let Some(value) = fresh(key) else {
        return false;
    };
    match flow_key_direction(key) {
        Some(FlowDirection::Forward) | Some(FlowDirection::Reverse) => swept(key, &value),
        Some(FlowDirection::PortMemo) => {
            let (client_port, reverse_key) =
                memo_reverse_key(key, &value, key[TCP_FLOW_KEY_LEN - 1]);
            let surviving = fresh(&reverse_key)
                .filter(|row| !swept(&reverse_key, row))
                .map(|row| row.as_reverse().original_client_port);
            !port_memo_wanted(client_port, surviving)
        }
        None => false,
    }
}

/// One idle-GC pass for one sweep class (`beep_common::sweep_class`): deletes
/// its rows that no packet matched since the previous flip
/// (`idle_flow_keys`). `proto` names the class (`IPPROTO_UDP` also sweeps
/// closed TCP rows). The caller flips
/// the class's `Config` parity afterwards. Only ever deletes; a live row's
/// value is never rewritten from userspace. Collects before deleting, like
/// `evict_pod_flows`, since the map is an LRU hash.
pub fn sweep_idle_flows(
    flow_table: &mut AyaHashMap<MapData, FlowKey, FlowValue>,
    proto: u8,
    parity: GcParity,
) -> anyhow::Result<(usize, usize)> {
    let rows: Vec<(FlowKey, FlowValue)> = flow_table.iter().collect::<Result<_, _>>()?;
    let doomed = idle_flow_keys(&rows, proto, parity);
    let mut failed = 0;
    let mut deleted = 0;
    for key in &doomed {
        if !still_idle(key, proto, parity, &|k| flow_table.get(k, 0).ok()) {
            continue;
        }
        match flow_table.remove(key) {
            Ok(()) => deleted += 1,
            Err(e) => {
                failed += 1;
                eprintln!("controller: FLOW_TABLE idle sweep delete failed: {e:#}");
            }
        }
    }
    if failed > 0 {
        anyhow::bail!("{failed} idle-flow delete(s) failed -- see per-entry errors above");
    }
    Ok((rows.len(), deleted))
}

/// How long a closed TCP row (RST, or FIN both ways) may linger. The closed-row
/// sweep runs this often and deletes a row it saw closed on the previous pass,
/// so a closed row goes between one and two timeouts after it closed. Short,
/// because a non-evicting `FLOW_TABLE` refuses new flows while dead rows fill it.
pub const CLOSED_TCP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether the row is a TCP `Forward`/`Reverse` row the datapath marked closed
/// (RST, or FIN both ways).
fn closed_tcp_row(key: &FlowKey, value: &FlowValue) -> bool {
    matches!(
        flow_key_direction(key),
        Some(FlowDirection::Forward) | Some(FlowDirection::Reverse)
    ) && key[TCP_FLOW_KEY_LEN - 1] == IPPROTO_TCP
        && value.flags() & FLOW_FLAG_CLOSED != 0
}

/// Rows the closed-row sweep deletes: closed TCP rows already closed at the
/// previous pass (`seen`), plus their `PortMemo` rows. The row carries no
/// timestamp, so a closed row is reclaimed on the second pass that sees it:
/// between one and two passes after it closed. Also returns the next pass's
/// `seen`: the closed rows that stay. A reopened row (a SYN clears the closed
/// bit) is in neither.
pub fn closed_flow_keys(
    rows: &[(FlowKey, FlowValue)],
    seen: &HashSet<FlowKey>,
) -> (Vec<FlowKey>, HashSet<FlowKey>) {
    let doomed = doomed_flow_keys(rows, &|key, value| {
        closed_tcp_row(key, value) && seen.contains(key)
    });
    let doomed_set: HashSet<&FlowKey> = doomed.iter().collect();
    let next_seen = rows
        .iter()
        .filter(|(key, value)| closed_tcp_row(key, value) && !doomed_set.contains(key))
        .map(|(key, _)| *key)
        .collect();
    (doomed, next_seen)
}

/// One closed-row sweep pass (`closed_flow_keys`): returns `(rows scanned, rows
/// deleted)` and updates `seen` for the next pass. Short-lived closed
/// connections would otherwise hold a slot until the UDP sweep, 120-240 s: with
/// a non-evicting table that is what bounds the new-flow rate it can absorb.
pub fn sweep_closed_flows(
    flow_table: &mut AyaHashMap<MapData, FlowKey, FlowValue>,
    seen: &mut HashSet<FlowKey>,
) -> anyhow::Result<(usize, usize)> {
    let rows: Vec<(FlowKey, FlowValue)> = flow_table.iter().collect::<Result<_, _>>()?;
    let (doomed, next_seen) = closed_flow_keys(&rows, seen);
    let still_closed = |key: &FlowKey, value: &FlowValue| closed_tcp_row(key, value);
    let mut failed = 0;
    let mut deleted = 0;
    for key in &doomed {
        if !still_doomed(key, &still_closed, &|k| flow_table.get(k, 0).ok()) {
            continue;
        }
        match flow_table.remove(key) {
            Ok(()) => deleted += 1,
            Err(e) => {
                failed += 1;
                eprintln!("controller: FLOW_TABLE closed-row sweep delete failed: {e:#}");
            }
        }
    }
    *seen = next_seen;
    if failed > 0 {
        anyhow::bail!("{failed} closed-flow delete(s) failed -- see per-entry errors above");
    }
    Ok((rows.len(), deleted))
}

/// Default `--max-fronts`: one `FRONT_META` entry per front address x Service
/// port x protocol, so nodes x Service ports under the every-node-is-a-front
/// model.
pub const DEFAULT_MAX_FRONTS: u32 = 1024;
/// Default `--endpoints-per-front`: the endpoints each front is sized for.
pub const DEFAULT_ENDPOINTS_PER_FRONT: u32 = 4;

/// `(FRONT_META, FRONT_ENDPOINTS)` `max_entries` for the derived front-map
/// sizing flags: `FRONT_META` holds `max_fronts` rows and `FRONT_ENDPOINTS`
/// `max_fronts x endpoints_per_front x 2` -- the factor 2 is swap headroom,
/// since a front's new generation is written next to the live one before the
/// commit. Both maps are `BPF_F_NO_PREALLOC`, so these are ceilings: only the
/// ~16 B/slot bucket array is paid up front, entries cost memory as they are
/// used. Prefer values at or just below a power of two; one just above doubles
/// the bucket array.
pub fn front_map_max_entries(
    max_fronts: u32,
    endpoints_per_front: u32,
) -> anyhow::Result<(u32, u32)> {
    if max_fronts == 0 || endpoints_per_front == 0 {
        bail!("--max-fronts and --endpoints-per-front must be at least 1");
    }
    let rows = max_fronts
        .checked_mul(endpoints_per_front)
        .and_then(|rows| rows.checked_mul(2))
        .ok_or_else(|| {
            anyhow!(
                "--max-fronts {max_fronts} x --endpoints-per-front {endpoints_per_front} x 2 \
                 overflows the FRONT_ENDPOINTS row count"
            )
        })?;
    Ok((max_fronts, rows))
}

/// `NODE_ALLOW` holds one entry per node underlay address, so a dual-stack
/// node costs two; 32 covers 16 dual-stack nodes.
pub const DEFAULT_NODE_ALLOW_MAX_ENTRIES: u32 = 32;
/// `POD_TARGETS` holds one entry per local backend pod IP, so a dual-stack pod
/// costs two; 128 covers 64 dual-stack pods per node.
pub const DEFAULT_POD_TARGETS_MAX_ENTRIES: u32 = 128;

/// Operator-facing advice appended to a failed `NODE_ALLOW`/`POD_TARGETS`/
/// `FRONT_META`/`FRONT_ENDPOINTS`
/// write: these maps are capped by `--node-allow-max-entries`/
/// `--pod-targets-max-entries` and, for the front maps, by `--max-fronts`/
/// `--endpoints-per-front`, and an insert past the cap would otherwise
/// surface only the kernel's bare `E2BIG`, leaving a node or pod silently
/// unreachable with no hint which knob to turn. Empty for any other map.
pub fn capacity_hint(map_name: &str) -> String {
    let flags = match map_name {
        "NODE_ALLOW" => "`--node-allow-max-entries`",
        "POD_TARGETS" => "`--pod-targets-max-entries`",
        "FRONT_META" => "`--max-fronts`",
        "FRONT_ENDPOINTS" => "`--max-fronts` or `--endpoints-per-front`",
        _ => return String::new(),
    };
    format!(
        "if `{map_name}` is full (E2BIG), raise {flags}; a changed cap recreates the pinned \
         `{map_name}` on the next loader start"
    )
}

/// Loads the `beep-ebpf` object embedded at build time (`build.rs`'s
/// aya-build cross-build, embedded here via `OUT_DIR`, which Cargo sets
/// identically for every target in this package -- lib or bin -- that has a
/// build script), pinning each of `MAP_NAMES` under `pin_dir` so a loader
/// restart reuses the existing map set instead of `Ebpf::load` creating an
/// empty one (`MAP_NAMES`'s own doc comment). `fwd_pending_max_entries`/
/// `flow_table_max_entries`/`front_meta_max_entries`/`front_endpoints_max_entries`/
/// `node_allow_max_entries`/`pod_targets_max_entries`
/// size the six maps whose entry count scales with cluster/Service state --
/// a load-time DaemonSet config knob, not a value baked into the eBPF
/// object. aya itself silently ignores an override for an already-pinned map
/// (`EbpfLoader::map_max_entries`'s own semantics), so
/// `recreate_mismatched_pins` first deletes any pin whose type/key/value
/// size/max_entries/flags differs from the request, logging each one. Entries
/// of a pin whose layout is unchanged are restored into the recreated map
/// here, after the load and before the caller attaches any program.
///
/// Shared by the `beep` loader binary and the controller binary (Phase 5's
/// Service/EndpointSlice watcher) so both embed and load the exact same
/// object the exact same way, rather than each re-deriving this from
/// scratch.
#[allow(clippy::too_many_arguments)]
pub fn load_ebpf(
    pin_dir: &Path,
    fwd_pending_max_entries: u32,
    rev_pending_max_entries: u32,
    flow_table_max_entries: u32,
    front_meta_max_entries: u32,
    front_endpoints_max_entries: u32,
    node_allow_max_entries: u32,
    pod_targets_max_entries: u32,
) -> anyhow::Result<Ebpf> {
    for name in remove_legacy_map_pins(pin_dir)? {
        eprintln!("beep: removed legacy map pin {name} (replaced by FRONT_META/FRONT_ENDPOINTS)");
    }
    let max_entries = [
        ("FWD_PENDING", fwd_pending_max_entries),
        ("REV_PENDING", rev_pending_max_entries),
        ("FLOW_TABLE", flow_table_max_entries),
        ("FRONT_META", front_meta_max_entries),
        ("FRONT_ENDPOINTS", front_endpoints_max_entries),
        ("NODE_ALLOW", node_allow_max_entries),
        ("POD_TARGETS", pod_targets_max_entries),
    ];
    let requested = requested_shapes(ebpf_object(), &max_entries)?;
    let pins = BpffsPins(pin_dir);
    let recreated = recreate_mismatched_pins(&pins, &requested)?;
    let parked: Vec<_> = recreated
        .iter()
        .filter(|r| r.parked)
        .map(|r| r.name)
        .collect();
    let mut loader = EbpfLoader::new();
    for name in MAP_NAMES {
        loader.map_pin_path(name, pin_dir.join(name));
    }
    for &(name, size) in &max_entries {
        loader.map_max_entries(name, size);
    }
    let ebpf = loader
        .load(ebpf_object())
        .context("loading the beep-ebpf object")?;
    if !parked.is_empty() && fault_set(FAULT_BEFORE_RESTORE_ENV) {
        bail!("{FAULT_BEFORE_RESTORE_ENV} set: aborting before restoring migrated map entries");
    }
    restore_migrated(pin_dir, recreated, &requested).context("restoring migrated map entries")?;
    unpark_migrated(&pins, &parked).context("unpinning the migrated maps")?;
    Ok(ebpf)
}

fn ebpf_object() -> &'static [u8] {
    include_bytes_aligned!(concat!(env!("OUT_DIR"), "/beep-ebpf"))
}

/// The kernel-visible definition of a map: what must match for a reused pin
/// to be interchangeable with a freshly created one. `map_type` is the raw
/// `bpf_map_type` id.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MapShape {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
}

/// The `map_flags` bits beep itself sets on its maps (`BPF_F_NO_PREALLOC`).
/// Only these are compared: the kernel may report extra bits on a live map
/// (e.g. `BPF_F_MMAPABLE`), which must not force a recreate on every restart.
const COMPARED_MAP_FLAGS: u32 = BPF_F_NO_PREALLOC;

impl MapShape {
    fn from_info(info: &MapInfo) -> anyhow::Result<Self> {
        Ok(Self {
            map_type: info.map_type()? as u32,
            key_size: info.key_size(),
            value_size: info.value_size(),
            max_entries: info.max_entries(),
            map_flags: info.map_flags(),
        })
    }
}

/// One human-readable `field old -> new` entry per differing field; empty
/// means the existing pin is safe to reuse. aya reuses any pin it finds
/// without comparing it to the object's definition, so a stale layout or cap
/// would otherwise be served silently.
pub fn map_shape_mismatches(existing: &MapShape, requested: &MapShape) -> Vec<String> {
    let mut diffs = Vec::new();
    for (field, old, new) in [
        ("map_type", existing.map_type, requested.map_type),
        ("key_size", existing.key_size, requested.key_size),
        ("value_size", existing.value_size, requested.value_size),
        ("max_entries", existing.max_entries, requested.max_entries),
        (
            "map_flags",
            existing.map_flags & COMPARED_MAP_FLAGS,
            requested.map_flags & COMPARED_MAP_FLAGS,
        ),
    ] {
        if old != new {
            diffs.push(format!("{field} {old} -> {new}"));
        }
    }
    diffs
}

/// The shape `load` would create for each of `MAP_NAMES`, read from the
/// object's own ELF map definitions plus the `max_entries` overrides -- no
/// kernel object is created.
fn requested_shapes(
    object: &[u8],
    max_entries: &[(&str, u32)],
) -> anyhow::Result<Vec<(&'static str, MapShape)>> {
    let parsed = aya_obj::Object::parse(object)
        .map_err(|e| anyhow!("parsing the beep-ebpf object's map definitions: {e}"))?;
    MAP_NAMES
        .iter()
        .map(|&name| {
            let map = parsed
                .maps
                .get(name)
                .ok_or_else(|| anyhow!("map {name} is missing from the beep-ebpf object"))?;
            let max = max_entries
                .iter()
                .find(|(n, _)| *n == name)
                .map_or(map.max_entries(), |&(_, v)| v);
            Ok((
                name,
                MapShape {
                    map_type: map.map_type(),
                    key_size: map.key_size(),
                    value_size: map.value_size(),
                    max_entries: max,
                    map_flags: map.map_flags(),
                },
            ))
        })
        .collect()
}

/// Where pinned maps live: read a pin's shape and contents, move or delete a
/// pin. Names are file names under the pin dir, so a `_migrating` pin is
/// addressed like any other.
trait PinStore {
    /// `None` if no pin exists under `name`.
    fn shape(&self, name: &str) -> anyhow::Result<Option<MapShape>>;
    fn snapshot(&self, name: &str) -> anyhow::Result<Vec<Entry>>;
    fn remove(&self, name: &str) -> anyhow::Result<()>;
    /// Re-pins the map pinned at `from` under `to`, without touching the map.
    fn repin(&self, from: &str, to: &str) -> anyhow::Result<()>;
}

struct BpffsPins<'a>(&'a Path);

impl PinStore for BpffsPins<'_> {
    fn shape(&self, name: &str) -> anyhow::Result<Option<MapShape>> {
        let pin = self.0.join(name);
        if !pin.exists() {
            return Ok(None);
        }
        let info = MapInfo::from_pin(&pin)
            .with_context(|| format!("reading pinned map {}", pin.display()))?;
        MapShape::from_info(&info).map(Some)
    }

    fn snapshot(&self, name: &str) -> anyhow::Result<Vec<Entry>> {
        snapshot_pin(&self.0.join(name))
    }

    fn remove(&self, name: &str) -> anyhow::Result<()> {
        let pin = self.0.join(name);
        std::fs::remove_file(&pin).with_context(|| format!("removing stale pin {}", pin.display()))
    }

    fn repin(&self, from: &str, to: &str) -> anyhow::Result<()> {
        // Pin a second name, then drop the first: no rename(2) on the map.
        let (from, to) = (self.0.join(from), self.0.join(to));
        MapData::from_pin(&from)
            .with_context(|| format!("opening {}", from.display()))?
            .pin(&to)
            .with_context(|| format!("re-pinning {} as {}", from.display(), to.display()))?;
        std::fs::remove_file(&from).with_context(|| format!("unpinning {}", from.display()))
    }
}

/// Suffix of the pin an old map is parked under while its entries are carried
/// into the new map. It is removed only after the restore succeeded, so a
/// crash in between leaves the entries recoverable by the next start. No dot:
/// bpffs rejects any pin name containing one with `EPERM`.
const MIGRATING_SUFFIX: &str = "_migrating";

fn migrating_name(name: &str) -> String {
    format!("{name}{MIGRATING_SUFFIX}")
}

/// Whether the fault-injection env var `name` is set to a non-empty value.
/// Always false unless built with the `fault-hooks` feature, so a release
/// binary ignores every `BEEP_FAULT_*` variable.
#[cfg(feature = "fault-hooks")]
pub(crate) fn fault_set(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

#[cfg(not(feature = "fault-hooks"))]
pub(crate) fn fault_set(_name: &str) -> bool {
    false
}

/// With the `fault-hooks` feature, setting this to a non-empty value makes
/// `load_ebpf` fail after the new maps are created and before the old entries
/// are restored into them: a test hook for the crash window the `_migrating`
/// pin protects.
pub const FAULT_BEFORE_RESTORE_ENV: &str = "BEEP_FAULT_ABORT_BEFORE_RESTORE";

/// With the `fault-hooks` feature, setting this to a non-empty value makes the
/// first restore write fail with `ENOMEM`, so the start fails with a
/// `RestoreFailure` and the controller posts its `MapRestoreFailed` Events.
pub const FAULT_FAIL_RESTORE_WRITE_ENV: &str = "BEEP_FAULT_FAIL_RESTORE_WRITE";

/// A pin `recreate_mismatched_pins` replaced. `snapshot` holds the old entries
/// when the map's layout is unchanged and they should be restored into the
/// new map; `parked` says the old map is still pinned as `<name>_migrating`.
struct Recreated {
    name: &'static str,
    snapshot: Option<Vec<Entry>>,
    parked: bool,
}

/// Map types whose entries a `BPF_NOEXIST` restore can fill. An ARRAY slot
/// always exists, so `BPF_NOEXIST` reports `EEXIST` without writing and the
/// restore would count the entry as landed while losing it.
fn restorable_map_type(map_type: u32) -> bool {
    [BPF_MAP_TYPE_HASH_ID, BPF_MAP_TYPE_LRU_HASH_ID].contains(&map_type)
}

const BPF_MAP_TYPE_HASH_ID: u32 = aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_HASH as u32;
const BPF_MAP_TYPE_LRU_HASH_ID: u32 =
    aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_LRU_HASH as u32;

fn pin_fate(existing: &MapShape, wanted: &MapShape) -> Fate {
    if map_shape_mismatches(existing, wanted).is_empty() {
        Fate::Keep
    } else if (existing.map_type, existing.key_size, existing.value_size)
        == (wanted.map_type, wanted.key_size, wanted.value_size)
        && restorable_map_type(wanted.map_type)
    {
        Fate::Migrate
    } else {
        Fate::RecreateEmpty
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Plain,
    Migrating,
}

/// Which pin holds the entries to carry over. A leftover `_migrating` pin is
/// the source of truth even when a pin of the wanted shape also exists: that
/// one is the new map of an interrupted run, empty or partly restored, and the
/// entries are restored over it. A `_migrating` pin is never `Keep`, since
/// its entries have not reached the live map yet.
fn pin_source(
    plain: Option<MapShape>,
    migrating: Option<MapShape>,
    wanted: &MapShape,
) -> Option<(Source, MapShape, Fate)> {
    match (migrating, plain) {
        (Some(m), _) => {
            let fate = match pin_fate(&m, wanted) {
                Fate::Keep => Fate::Migrate,
                other => other,
            };
            Some((Source::Migrating, m, fate))
        }
        (None, Some(p)) => Some((Source::Plain, p, pin_fate(&p, wanted))),
        (None, None) => None,
    }
}

/// Prepares every pin whose shape differs from `requested` (or whose
/// migration was interrupted) so the load that follows recreates it; matching
/// pins are left alone and reused.
/// A pin differing only in `map_flags`/`max_entries` is snapshotted and its
/// old map re-pinned as `<name>_migrating`, so `restore_migrated` can refill
/// the new map before any program is attached (an empty front table would
/// send established front flows to the host) and a crash before then loses
/// nothing: the next start finds the `_migrating` pin and migrates from it.
/// A layout change recreates it empty (pre-1.0: recreate-and-log beats
/// refusing to start). `FRONT_META`/`FRONT_ENDPOINTS` always share one fate
/// (`couple_front_fates`). Returns what it replaced.
///
/// Unlinking a pin does not touch the old map: tc programs attached by the
/// previous loader keep referencing it until the new loader re-attaches, so
/// right after a restart traffic is still served from the old (stale-shape)
/// map. Not a correctness hazard -- the old programs only ever see the old map
/// -- but the new shape takes effect only once attach completes. Entries the
/// old programs write after the snapshot (new flows) are not carried over.
fn recreate_mismatched_pins(
    pins: &dyn PinStore,
    requested: &[(&'static str, MapShape)],
) -> anyhow::Result<Vec<Recreated>> {
    let mut fates = Vec::new();
    for &(name, wanted) in requested {
        let source = pin_source(
            pins.shape(name)?,
            pins.shape(&migrating_name(name))?,
            &wanted,
        );
        fates.push((name, source, wanted));
    }
    let fate_of = |name: &str| {
        fates
            .iter()
            .find(|(n, ..)| *n == name)
            .and_then(|(_, source, _)| source.map(|(.., fate)| fate))
    };
    let coupled = couple_front_fates([fate_of(FRONT_META), fate_of(FRONT_ENDPOINTS)]);
    let mut recreated = Vec::new();
    for (name, source, wanted) in fates {
        let Some((source, existing, fate)) = source else {
            continue;
        };
        let fate = match name {
            FRONT_META => coupled[0],
            FRONT_ENDPOINTS => coupled[1],
            _ => fate,
        };
        if fate == Fate::Keep {
            continue;
        }
        let parked = migrating_name(name);
        let src_pin = match source {
            Source::Plain => name,
            Source::Migrating => &parked,
        };
        let diffs = map_shape_mismatches(&existing, &wanted);
        let mut snapshot = None;
        let outcome = match fate {
            Fate::Migrate => match pins.snapshot(src_pin) {
                Ok(entries) => {
                    let n = entries.len();
                    snapshot = Some(entries);
                    format!("migrating its {n} entries")
                }
                Err(e) => format!("snapshot failed ({e:#}); recreating it empty"),
            },
            _ if matches!(name, "FWD_PENDING" | "REV_PENDING" | "FLOW_TABLE") => {
                "recreating it empty; its conntrack state is dropped".to_owned()
            }
            _ => "recreating it empty".to_owned(),
        };
        let why = if !diffs.is_empty() {
            diffs.join(", ")
        } else if source == Source::Migrating {
            format!("leftover {parked} pin from an interrupted migration")
        } else {
            "paired front map changed".to_owned()
        };
        eprintln!(
            "beep: pinned map {name} differs from the requested definition ({why}); {outcome}"
        );
        let keeps_entries = snapshot.is_some();
        match (source, keeps_entries) {
            (Source::Plain, true) => pins.repin(name, &parked)?,
            (Source::Plain, false) => pins.remove(name)?,
            (Source::Migrating, true) => {
                // A plain pin of the wanted shape is the interrupted run's new
                // map and is reused; any other shape is stale.
                if let Some(plain) = pins.shape(name)? {
                    if !map_shape_mismatches(&plain, &wanted).is_empty() {
                        pins.remove(name)?;
                    }
                }
            }
            (Source::Migrating, false) => {
                pins.remove(&parked)?;
                if pins.shape(name)?.is_some() {
                    pins.remove(name)?;
                }
            }
        }
        recreated.push(Recreated {
            name,
            snapshot,
            parked: keeps_entries,
        });
    }
    Ok(recreated)
}

/// Unpins the `_migrating` pins once their entries are in the new maps.
fn unpark_migrated(pins: &dyn PinStore, parked: &[&'static str]) -> anyhow::Result<()> {
    for name in parked {
        pins.remove(&migrating_name(name))?;
    }
    Ok(())
}

/// Refills the maps `recreate_mismatched_pins` snapshotted. Runs after the
/// load created the new pinned maps and before any program is attached, so no
/// program ever observes them empty.
fn restore_migrated(
    pin_dir: &Path,
    recreated: Vec<Recreated>,
    requested: &[(&'static str, MapShape)],
) -> anyhow::Result<()> {
    let snapshots: Vec<_> = recreated
        .into_iter()
        .filter_map(|r| r.snapshot.map(|s| (r.name, s)))
        .collect();
    if snapshots.is_empty() {
        return Ok(());
    }
    let plan = plan_restore(snapshots, |name| {
        requested
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(0, |(_, s)| s.max_entries)
    });
    apply_restore(pin_dir, &plan)
}

/// Kernel `IFNAMSIZ` includes the trailing NUL, so a name is at most 15 bytes.
const IFNAME_MAX_BYTES: usize = 15;

/// clap `value_parser` for interface-name flags: names are interpolated into
/// `/sys/class/net/<name>/...`, so anything the kernel would not accept as a
/// name (and any path component like `/`, `.`, `..`) must be rejected up front.
pub fn parse_iface_name(name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err("interface name must not be empty".into());
    }
    if name.len() > IFNAME_MAX_BYTES {
        return Err(format!(
            "interface name {name:?} is {} bytes; the kernel limit is {IFNAME_MAX_BYTES}",
            name.len()
        ));
    }
    if name.contains('/') {
        return Err(format!("interface name {name:?} must not contain '/'"));
    }
    if name.contains(|c: char| c.is_ascii_whitespace() || c == ':') {
        return Err(format!(
            "interface name {name:?} must not contain whitespace or ':'"
        ));
    }
    if name.starts_with(['-', '.']) {
        return Err(format!(
            "interface name {name:?} must not start with '-' or '.'"
        ));
    }
    Ok(name.to_owned())
}

/// Creates `pin_dir` mode 0700 (missing parents too) and refuses one that is a
/// symlink, is not owned by `euid`, or is group/other-writable: anyone who can
/// write there can replace pinned maps and links the dataplane trusts.
pub fn ensure_pin_dir(pin_dir: &Path, euid: u32) -> anyhow::Result<()> {
    use std::os::unix::{
        fs::{DirBuilderExt, MetadataExt},
        prelude::PermissionsExt,
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(pin_dir)
        .with_context(|| format!("creating pin dir {}", pin_dir.display()))?;
    let meta = std::fs::symlink_metadata(pin_dir)
        .with_context(|| format!("stat pin dir {}", pin_dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(anyhow!(
            "pin dir {} is a symlink; refusing to pin through it",
            pin_dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(anyhow!("pin dir {} is not a directory", pin_dir.display()));
    }
    if meta.uid() != euid {
        return Err(anyhow!(
            "pin dir {} is owned by uid {}, not the loader's uid {euid}",
            pin_dir.display(),
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(anyhow!(
            "pin dir {} is group/other-writable (mode {mode:o}); chmod 0700 it",
            pin_dir.display()
        ));
    }
    Ok(())
}

/// Reads the uplink's Linux ARPHRD_* hardware type from sysfs -- the no_std
/// `beep-ebpf` classifiers have no syscall of their own to tell a real
/// NIC/veth apart from an L3-only overlay like WireGuard, so the loader
/// resolves it once here and feeds the result to `uplink_l2_header_len`.
pub fn iface_arphrd_type(name: &str) -> anyhow::Result<u16> {
    let path = format!("/sys/class/net/{name}/type");
    let raw = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    raw.trim()
        .parse::<u16>()
        .with_context(|| format!("parsing ARPHRD type from {path} (got {raw:?})"))
}

/// Resolves an interface's ifindex from sysfs in the caller's network
/// namespace; a missing interface fails naming its sysfs path.
pub fn iface_index(name: &str) -> anyhow::Result<u32> {
    let path = format!("/sys/class/net/{name}/ifindex");
    let raw = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    parse_ifindex(&raw).with_context(|| format!("parsing ifindex from {path} (got {raw:?})"))
}

fn parse_ifindex(raw: &str) -> anyhow::Result<u32> {
    match raw.trim().parse::<u32>()? {
        0 => Err(anyhow!("ifindex 0 is not a valid interface")),
        n => Ok(n),
    }
}

/// Creates `iface` as an external-mode ("collect metadata") L3 Geneve device
/// (`innerprotoinherit`: no inner Ethernet header, Linux >= 5.18) and brings
/// it up -- idempotent so a restart against a node that already has it is a
/// no-op. An existing `iface` that lacks `innerprotoinherit` (an
/// Ethernet-framed device from an older release) is deleted and recreated: the
/// dataplane parses L3 at offset 0 and would drop every packet on it. The
/// shipped DaemonSet has no other node-prep step, and a missing `geneve0`
/// used to crash-loop it at `populate_config`'s ifindex resolution ("resolving
/// ifindex for geneve0 / No such device").
///
/// Shells out to `ip` (iproute2, added to the runtime image in `Dockerfile`)
/// rather than emitting a raw `RTM_NEWLINK` netlink message directly: this
/// workspace has no netlink crate dependency (minimal-deps stance), and
/// hand-rolling the GENEVE collect-metadata link-info attributes over a raw
/// `AF_NETLINK` socket is a lot of unsafe FFI for a one-shot node-prep step.
pub fn ensure_geneve_iface(iface: &str) -> anyhow::Result<()> {
    if iface_index(iface).is_ok() && !geneve_iface_is_l3(iface)? {
        eprintln!(
            "controller: {iface} is Ethernet-framed (no innerprotoinherit); recreating as L3"
        );
        run_ip(&["link", "del", iface])?;
    }
    if iface_index(iface).is_err() {
        run_ip(&[
            "link",
            "add",
            iface,
            "type",
            "geneve",
            "external",
            "innerprotoinherit",
        ])?;
    }
    run_ip(&["link", "set", iface, "up"])?;
    Ok(())
}

/// Whether the existing Geneve device `iface` is L3 (`innerprotoinherit`),
/// per `ip -d -j link show`.
pub fn geneve_iface_is_l3(iface: &str) -> anyhow::Result<bool> {
    let stdout = run_ip(&["-d", "-j", "link", "show", iface])?;
    geneve_is_l3(&stdout)
        .with_context(|| format!("cannot determine whether {iface} is an L3 Geneve device"))
}

fn run_ip(args: &[&str]) -> anyhow::Result<String> {
    let out = std::process::Command::new("ip")
        .args(args)
        .output()
        .with_context(|| format!("running `ip {}`", args.join(" ")))?;
    if !out.status.success() {
        return Err(anyhow!(
            "`ip {}` exited with {}: {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Whether `ip -d -j link show` output describes an L3 Geneve device
/// (`innerprotoinherit`). Errors when the output is not Geneve link JSON, so an
/// iproute2 that cannot report the state fails loudly instead of recreating
/// the device on every start. The kernel-derived `link_type":"none"` (no
/// Ethernet header) is accepted alongside iproute2's `inner_proto_inherit`.
fn geneve_is_l3(ip_json: &str) -> anyhow::Result<bool> {
    let links: serde_json::Value = serde_json::from_str(ip_json)
        .with_context(|| format!("parsing `ip -d -j` output: {ip_json}"))?;
    let link = links
        .as_array()
        .and_then(|a| a.first())
        .filter(|l| l.pointer("/linkinfo/info_kind").and_then(|v| v.as_str()) == Some("geneve"))
        .ok_or_else(|| anyhow!("no Geneve link info in `ip -d -j` output: {ip_json}"))?;
    let inherit = link
        .pointer("/linkinfo/info_data/inner_proto_inherit")
        .and_then(|v| v.as_bool())
        == Some(true);
    let headerless = link.get("link_type").and_then(|v| v.as_str()) == Some("none");
    Ok(inherit || headerless)
}

/// Fixed drop-in path, independent of the iface name: the DaemonSet bind-mounts
/// exactly this one file from the host, so the name cannot vary with
/// `--geneve-iface`.
const RP_FILTER_DROPIN: &str = "/etc/sysctl.d/60-beep.conf";

/// Content of the sysctl.d drop-in pinning `iface`'s `rp_filter` to 0. The
/// `60-` prefix of [`RP_FILTER_DROPIN`] sorts after systemd's
/// `50-default.conf` so this wins when `systemd-sysctl` applies both to a new
/// netdev.
fn rp_filter_dropin_body(iface: &str) -> String {
    format!("net.ipv4.conf.{iface}.rp_filter = 0\n")
}

/// Disables the kernel reverse-path filter on `all` and on `iface` (the
/// Geneve device) -- effective RPF is `max(conf.all.rp_filter,
/// conf.<iface>.rp_filter)` (see `ip-sysctl.rst`), so both writes are
/// required or the `all` exception alone is moot.
///
/// DELIBERATE, operator-decided tradeoff (2026-09-17), not an oversight: to
/// preserve the client's real source IP across the tunnel -- the entire
/// point of this LB -- the decapped inner packet's source address is the
/// external client, never reachable back out an address-less `geneve0`;
/// strict or loose RPF drops it by construction (Cilium and Katran run the
/// same way, for the same reason). This weakens anti-spoof protection
/// node-wide (`all`), not just on `geneve0`. REVISIT if that turns out to
/// matter -- the escape hatch is a routing-based/policy-routing decap
/// alternative that preserves symmetric RPF at a real datapath cost.
///
/// Also persists `iface`'s `rp_filter=0` as a sysctl.d drop-in under
/// [`RP_FILTER_DROPIN`] (the node-prep container bind-mounts that one host
/// file, so it is rewritten in place -- truncate + write, never
/// write-temp-then-rename, which fails with EBUSY on a bind mount). On
/// systemd hosts udev re-runs `systemd-sysctl` for every netdev `add` event
/// and re-applies `/usr/lib/sysctl.d/50-default.conf`'s
/// `net.ipv4.conf.*.rp_filter = 2` AFTER the `/proc` write below, so the
/// write alone loses the race and decapped packets are dropped. `all` is
/// not per-netdev: it is applied once at boot, so it needs no drop-in.
pub fn disable_rp_filter(iface: &str) -> anyhow::Result<()> {
    std::fs::write(RP_FILTER_DROPIN, rp_filter_dropin_body(iface))
        .with_context(|| format!("writing {RP_FILTER_DROPIN}"))?;
    for dev in ["all", iface] {
        let path = format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter");
        std::fs::write(&path, b"0").with_context(|| format!("writing 0 to {path}"))?;
    }
    Ok(())
}

/// Resolves the Geneve device's ifindex (unknown until this host's `ip link`
/// state is inspected, so it can't be a compile-time constant in the eBPF
/// program) and writes it to the single-entry `CONFIG` map the classifiers
/// read at runtime, together with the cluster-wide `flow_hash_seed`.
/// Per-uplink data (ifindex, L2 header length) is a
/// separate map -- see `populate_uplink_config`.
pub fn populate_config(
    ebpf: &mut Ebpf,
    geneve_iface: &str,
    flow_hash_seed: u64,
    pod_cidrs: &[(IpAddr, u8)],
) -> anyhow::Result<()> {
    let geneve_ifindex = iface_index(geneve_iface)
        .with_context(|| format!("resolving ifindex for {geneve_iface}"))?;
    let (pod_cidr_v4, pod_cidr_v6) = pod_cidr_pair(pod_cidrs)?;
    let mut config: AyaArray<_, Config> = AyaArray::try_from(
        ebpf.map_mut("CONFIG")
            .ok_or_else(|| anyhow!("no map named `CONFIG` in the eBPF object"))?,
    )?;
    let existing = config.get(&0, 0)?;
    config.set(
        0,
        &Config {
            pod_cidr_v4,
            pod_cidr_v6,
            ..config_keeping_parity(existing, geneve_ifindex, flow_hash_seed)
        },
        0,
    )?;
    Ok(())
}

/// Marks `NODE_ALLOW` as holding the node addresses, arming the egress
/// fragment drop. Read-modify-write so seed and parity survive.
pub fn mark_node_allow_ready(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    let mut config: AyaArray<_, Config> = AyaArray::try_from(
        ebpf.map_mut("CONFIG")
            .ok_or_else(|| anyhow!("no map named `CONFIG` in the eBPF object"))?,
    )?;
    let mut value = config.get(&0, 0)?;
    value.node_allow_ready = 1;
    config.set(0, &value, 0)?;
    Ok(())
}

/// The dataplane's per-family pod CIDRs from `(network, prefix_len)` pairs, at
/// most one per family; a family with none stays unset and so contains nothing.
fn pod_cidr_pair(cidrs: &[(IpAddr, u8)]) -> anyhow::Result<(PodCidr, PodCidr)> {
    let (mut v4, mut v6) = (PodCidr::default(), PodCidr::default());
    for &(network, prefix_len) in cidrs {
        let (slot, bits) = match network {
            IpAddr::V4(_) => (&mut v4, 96 + prefix_len),
            IpAddr::V6(_) => (&mut v6, prefix_len),
        };
        if slot.set != 0 {
            bail!("more than one pod CIDR for the family of {network}/{prefix_len}");
        }
        *slot = PodCidr::new(wire_ip_v6(network), bits);
    }
    Ok((v4, v6))
}

/// The `CONFIG` row a (re)start writes: fresh ifindex and seed, but the idle-GC
/// parities of the pinned row. Resetting them would leave rows carrying the
/// old parity looking idle (or live) a flip early, and a restart must not
/// count as a sweep interval. The pod CIDRs are left unset for the caller, and
/// `node_allow_ready` is cleared: the pinned `NODE_ALLOW` may have been
/// recreated empty, so the caller re-marks it once the node set is written.
fn config_keeping_parity(existing: Config, geneve_ifindex: u32, flow_hash_seed: u64) -> Config {
    Config {
        geneve_ifindex,
        udp_parity: existing.udp_parity,
        tcp_parity: existing.tcp_parity,
        node_allow_ready: 0,
        _pad: [0; 1],
        flow_hash_seed,
        pod_cidr_v4: PodCidr::default(),
        pod_cidr_v6: PodCidr::default(),
    }
}

/// A random 64-bit flow-hash seed from the OS CSPRNG.
pub fn random_seed() -> anyhow::Result<u64> {
    use std::io::Read;
    let mut bytes = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .context("reading /dev/urandom")?;
    Ok(u64::from_le_bytes(bytes))
}

fn arphrd_name(arphrd: u16) -> &'static str {
    match arphrd {
        1 => "ETHER",
        6 => "IEEE802",
        32 => "INFINIBAND",
        512 => "PPP",
        519 => "RAWIP",
        768 => "TUNNEL",
        769 => "TUNNEL6",
        776 => "SIT",
        778 => "IPGRE",
        823 => "IP6GRE",
        0xFFFE => "NONE",
        _ => "unknown",
    }
}

/// `beep_common::uplink_l2_header_len`, failing at load time -- naming the
/// interface, its ARPHRD type and the supported set -- instead of letting an
/// unsupported link type silently no-op in the dataplane.
fn uplink_l2_hlen_or_err(iface: &str, arphrd: u16) -> anyhow::Result<u32> {
    beep_common::uplink_l2_header_len(arphrd).ok_or_else(|| {
        let supported: Vec<String> = std::iter::once(beep_common::ARPHRD_ETHER)
            .chain(beep_common::L3_ONLY_ARPHRD)
            .map(|t| format!("{t} ({})", arphrd_name(t)))
            .collect();
        anyhow!(
            "uplink {iface} has unsupported ARPHRD type {arphrd} ({}); supported types: {}",
            arphrd_name(arphrd),
            supported.join(", ")
        )
    })
}

/// An uplink past `UPLINK_CONFIG`'s capacity would fail at map insert (or be
/// silently dropped from admission), so refuse the whole list up front.
fn check_uplink_count(count: usize, capacity: u32) -> anyhow::Result<()> {
    if count > capacity as usize {
        return Err(anyhow!(
            "{count} --uplink-iface values exceed UPLINK_CONFIG capacity ({capacity})"
        ));
    }
    Ok(())
}

fn uplink_config_capacity() -> anyhow::Result<u32> {
    Ok(aya_obj::Object::parse(ebpf_object())
        .map_err(|e| anyhow!("parsing the beep-ebpf object's map definitions: {e}"))?
        .maps
        .get("UPLINK_CONFIG")
        .ok_or_else(|| anyhow!("map UPLINK_CONFIG is missing from the beep-ebpf object"))?
        .max_entries())
}

/// Resolves each uplink's ifindex and L2 header length (a WireGuard/tun
/// uplink has no Ethernet header, unlike a real NIC/veth -- see
/// `uplink_l2_header_len`'s doc comment) and writes one `UPLINK_CONFIG`
/// entry per uplink, keyed by ifindex -- `try_uplink_ingress`'s hit-is-
/// admission gate for multi-uplink client traffic
/// (`docs/decisions/servicelb-multi-symmetric-uplink.md`).
pub fn populate_uplink_config(ebpf: &mut Ebpf, uplink_ifaces: &[String]) -> anyhow::Result<()> {
    check_uplink_count(uplink_ifaces.len(), uplink_config_capacity()?)?;
    let mut uplink_config: AyaHashMap<_, u32, UplinkConfig> = AyaHashMap::try_from(
        ebpf.map_mut("UPLINK_CONFIG")
            .ok_or_else(|| anyhow!("no map named `UPLINK_CONFIG` in the eBPF object"))?,
    )?;
    let mut configured = Vec::with_capacity(uplink_ifaces.len());
    for uplink_iface in uplink_ifaces {
        let uplink_ifindex = iface_index(uplink_iface)
            .with_context(|| format!("resolving ifindex for {uplink_iface}"))?;
        let uplink_arphrd = iface_arphrd_type(uplink_iface)
            .with_context(|| format!("resolving ARPHRD type for {uplink_iface}"))?;
        let l2_hlen = uplink_l2_hlen_or_err(uplink_iface, uplink_arphrd)?;
        eprintln!(
            "uplink {uplink_iface}: ifindex {uplink_ifindex}, ARPHRD type {uplink_arphrd}, L2 header skip {l2_hlen} byte(s)"
        );
        uplink_config.insert(&uplink_ifindex, &UplinkConfig { l2_hlen }, 0)?;
        configured.push(uplink_ifindex);
    }
    // The map is pinned, so rows from a prior run survive a restart. Deleted
    // only after the new set is in place, so a kept uplink is never absent.
    let existing: Vec<u32> = uplink_config.keys().collect::<Result<_, _>>()?;
    for ifindex in stale_uplink_ifindexes(&existing, &configured) {
        uplink_config.remove(&ifindex)?;
    }
    Ok(())
}

/// `UPLINK_CONFIG` rows in `existing` whose ifindex is not in `configured`.
/// A row is an admission grant for ingress on that ifindex, so one left behind
/// by a dropped `--uplink-iface` keeps admitting traffic on it.
pub fn stale_uplink_ifindexes(existing: &[u32], configured: &[u32]) -> Vec<u32> {
    stale_pod_targets(existing, configured)
}

/// Loads the named classifier once, then attaches it at EVERY iface in
/// `ifaces`, pinning each link under `pin_dir` so every attachment survives
/// this process exiting. If a link is already pinned from a prior run for a
/// given iface, atomically swaps in the freshly loaded program on that same
/// kernel link object instead of creating a second attachment.
///
/// One `program.load()` call regardless of `ifaces.len()`: aya's
/// `load_program` errors `AlreadyLoaded` on a second call for the same
/// program, so a multi-uplink `--uplink-iface` attaches the SAME loaded
/// `SchedClassifier` to each configured uplink via repeated
/// `attach`/`attach_to_link` calls on that one handle, never a
/// second `load()`. Every link returned by `attach` MUST be
/// pinned (or otherwise retained) individually -- an un-pinned,
/// un-retained link auto-detaches silently on drop, with no error surfaced.
pub fn attach_and_pin(
    ebpf: &mut Ebpf,
    name: &str,
    ifaces: &[&str],
    attach_type: TcAttachType,
    pin_dir: &Path,
) -> anyhow::Result<()> {
    // No `tc::qdisc_add_clsact` call: `attach` below always
    // requests `TcxOrder`, and aya's TCX branch of `do_attach` calls
    // `bpf_link_create` directly -- it never touches (or needs) a clsact
    // qdisc, that's only for the legacy netlink attach path.
    let program: &mut SchedClassifier = ebpf
        .program_mut(name)
        .ok_or_else(|| anyhow!("no program named `{name}` in the eBPF object"))?
        .try_into()?;
    program.load()?;

    // A link pinned for an uplink dropped from the config would keep the
    // program attached to it after restart.
    if let Ok(dir) = std::fs::read_dir(pin_dir) {
        let present: Vec<String> = dir
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .collect();
        for stale in stale_link_pins(&present, name, ifaces) {
            let path = pin_dir.join(&stale);
            eprintln!(
                "beep: unpinning link {} for an interface no longer configured",
                path.display()
            );
            std::fs::remove_file(&path)
                .with_context(|| format!("removing stale link pin {}", path.display()))?;
        }
    }

    for iface in ifaces {
        // Pin filenames must not contain a literal `.`: this kernel's bpffs
        // rejects `BPF_OBJ_PIN`/`BPF_OBJ_GET` on any path whose final
        // component has a dot with EPERM (verified by bisecting an
        // otherwise-identical repro down to a single `-` vs `.` swap) -- a
        // narrow, surprising constraint worth more investigation, but not a
        // verifier or aya bug. Suffixed by iface so N links for the same
        // program (one per configured uplink) each get their own pin file.
        let link_pin_path = pin_dir.join(format!("{name}-{iface}-link"));
        let mut fresh = false;
        match PinnedLink::from_pin(&link_pin_path) {
            Ok(existing) => {
                // bpf_link_update swaps the target program on the *same*
                // kernel link object referenced by the existing pin file, so
                // the pin file itself needs no changes.
                let link: SchedClassifierLink = FdLink::from(existing).try_into()?;
                match program.attach_to_link(link) {
                    Ok(_) => {}
                    Err(ProgramError::SyscallError(SyscallError { io_error, .. }))
                        if is_severed_link(&io_error) =>
                    {
                        eprintln!(
                            "beep: pinned link {} for {iface} is severed ({io_error}); \
                             its device was deleted. Unpinning and re-attaching",
                            link_pin_path.display()
                        );
                        std::fs::remove_file(&link_pin_path).with_context(|| {
                            format!("removing severed link pin {}", link_pin_path.display())
                        })?;
                        fresh = true;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Err(LinkError::SyscallError(SyscallError { io_error, .. }))
                if io_error.kind() == std::io::ErrorKind::NotFound =>
            {
                fresh = true;
            }
            Err(e) => return Err(e.into()),
        }
        if fresh {
            let iface_c = std::ffi::CString::new(*iface)?;
            let link_id = program.attach(
                &iface_c,
                TcAttach::Tcx {
                    attach_type,
                    order: LinkOrder::default(),
                },
            )?;
            let link = program.take_link(link_id)?;
            let fd_link: FdLink = link.try_into()?;
            fd_link.pin(&link_pin_path)?;
        }
    }

    // Pinning the program itself (separate from the link) is only for
    // `bpftool prog show pinned ...` introspection by name; restart-survival
    // of the attachment depends solely on the per-iface link pins above.
    let prog_pin_path = pin_dir.join(format!("{name}-prog"));
    let _ = std::fs::remove_file(&prog_pin_path);
    program.pin(&prog_pin_path)?;

    Ok(())
}

/// Pin-dir entries named `{name}-{iface}-link` whose `iface` is not in `ifaces`.
fn stale_link_pins(present: &[String], name: &str, ifaces: &[&str]) -> Vec<String> {
    present
        .iter()
        .filter(|f| {
            f.strip_prefix(name)
                .and_then(|r| r.strip_prefix('-'))
                .and_then(|r| r.strip_suffix("-link"))
                .is_some_and(|iface| !ifaces.contains(&iface))
        })
        .cloned()
        .collect()
}

/// `bpf_link_update` fails with ENOLINK once the link's target device has been
/// deleted; the pinned link can never be revived and must be replaced.
pub fn is_severed_link(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(67)
}

/// Attach goes through TCX only (no netlink fallback), which needs Linux 6.6.
pub const MIN_KERNEL: (u32, u32) = (6, 6);

/// Fails closed on unparseable input: every Linux release string starts
/// `major.minor`, and a kernel that hides it is not one we can vouch for.
pub fn check_kernel_release(release: &str) -> Result<(), String> {
    let mut nums = release.trim().splitn(3, '.').map(|p| {
        p.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
    });
    let parse = |s: Option<String>| s.and_then(|s| s.parse::<u32>().ok());
    let (Some(major), Some(minor)) = (parse(nums.next()), parse(nums.next())) else {
        return Err(format!(
            "cannot parse kernel release {release:?}; beep requires Linux >= {}.{} (TCX attach)",
            MIN_KERNEL.0, MIN_KERNEL.1
        ));
    };
    if (major, minor) < MIN_KERNEL {
        return Err(format!(
            "kernel {release:?} is too old: beep requires Linux >= {}.{} (TCX attach)",
            MIN_KERNEL.0, MIN_KERNEL.1
        ));
    }
    Ok(())
}

pub fn require_supported_kernel() -> anyhow::Result<()> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .context("reading /proc/sys/kernel/osrelease")?;
    check_kernel_release(&release).map_err(|e| anyhow!(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use beep_common::{encode_flow_key, encode_tcp_flow_key};
    use std::net::Ipv4Addr;

    #[test]
    fn rp_filter_dropin_sorts_after_systemd_default_and_zeroes_iface() {
        let body = rp_filter_dropin_body("geneve0");
        let name = RP_FILTER_DROPIN.rsplit('/').next().unwrap();
        assert!(
            name > "50-default.conf",
            "systemd-sysctl applies drop-ins in lexical order; sorting before 50-default.conf lets its rp_filter=2 win and black-holes decapped packets"
        );
        assert!(
            name.ends_with(".conf"),
            "systemd-sysctl ignores non-.conf files"
        );
        assert_eq!(body, "net.ipv4.conf.geneve0.rp_filter = 0\n");
    }

    #[test]
    fn kernel_floor_accepts_cloud_suffix_release() {
        assert!(
            check_kernel_release("6.17.0-1022-azure\n").is_ok(),
            "CI/cloud kernels carry vendor suffixes and a trailing newline from procfs"
        );
    }

    #[test]
    fn kernel_floor_boundary_is_inclusive() {
        assert!(
            check_kernel_release("6.6.0").is_ok(),
            "6.6 is the first kernel with TCX; rejecting it would lock out supported hosts"
        );
    }

    #[test]
    fn kernel_floor_rejects_just_below_with_version_in_message() {
        let err = check_kernel_release("6.5.13").unwrap_err();
        assert!(
            err.contains("6.5.13") && err.contains("6.6") && err.contains("TCX"),
            "operator must see detected version and the requirement, got: {err}"
        );
    }

    #[test]
    fn kernel_floor_compares_major_before_minor() {
        assert!(
            check_kernel_release("7.0.0-rc1").is_ok(),
            "major 7 with minor 0 must not be rejected by a minor-only comparison"
        );
    }

    #[test]
    fn kernel_floor_rejects_old_lts() {
        assert!(
            check_kernel_release("5.15.0-91-generic").is_err(),
            "5.15 has no TCX; loader would otherwise fail with an opaque attach error"
        );
    }

    #[test]
    fn kernel_floor_fails_closed_on_unparseable() {
        for bad in ["", "garbage", "6", "6.x.1", ".6.1"] {
            assert!(
                check_kernel_release(bad).is_err(),
                "unverifiable kernel {bad:?} must not be assumed new enough"
            );
        }
    }

    #[test]
    fn only_pins_to_backends_no_slice_names_are_orphans() {
        let ip = |n: u8| [n; 16];
        let pinned = HashSet::from([ip(1), ip(2), ip(3)]);
        let live = HashSet::from([ip(2), ip(9)]);
        assert_eq!(
            backends_absent_from(&pinned, &live),
            HashSet::from([ip(1), ip(3)]),
            "a live backend must not be swept (resets its flows); a departed one must be (else its pins blackhole)"
        );
    }

    #[test]
    fn uplink_count_at_capacity_ok_one_past_rejected() {
        assert!(check_uplink_count(8, 8).is_ok());
        let err = check_uplink_count(9, 8).unwrap_err().to_string();
        assert!(
            err.contains("capacity (8)"),
            "a 9th uplink must fail loud naming the cap, not be silently unadmitted: {err}"
        );
    }

    #[test]
    fn embedded_object_uplink_config_capacity_reads_as_8() {
        assert_eq!(
            uplink_config_capacity().unwrap(),
            8,
            "the cap check reads UPLINK_CONFIG from the ELF; a rename/resize must update it"
        );
    }

    #[test]
    fn iface_name_accepts_normal_and_15_byte_names() {
        assert_eq!(parse_iface_name("eth0").unwrap(), "eth0");
        assert!(
            parse_iface_name("123456789012345").is_ok(),
            "a 15-byte name is valid (IFNAMSIZ 16 includes the NUL)"
        );
    }

    #[test]
    fn iface_name_rejects_forms_that_would_become_sysfs_paths_or_never_exist() {
        for bad in [
            "",
            "1234567890123456",
            "../eth0",
            "a/b",
            ".",
            "..",
            "eth 0",
            "eth0\n",
            "\teth0",
            "eth0:1",
            "-eth0",
            "--help",
            ".hidden",
        ] {
            assert!(
                parse_iface_name(bad).is_err(),
                "{bad:?} must be rejected at parse, not read as a sysfs path"
            );
        }
    }

    #[test]
    fn fixture_rejects_v4_mapped_front_and_pod_because_they_alias_the_v4_key() {
        assert!(parse_fixture("[::ffff:10.0.0.5]:80:tcp:10.0.0.6:10.244.1.7:8080").is_err());
        assert!(parse_fixture("10.0.0.5:80:tcp:10.0.0.6:[::ffff:10.244.1.7]:8080").is_err());
        assert!(parse_fixture("[fd00::5]:80:tcp:10.0.0.6:[fd00:244::7]:8080").is_ok());
    }

    #[test]
    fn parse_ifindex_accepts_sysfs_newline_and_rejects_garbage_and_zero() {
        assert_eq!(
            parse_ifindex("7\n").unwrap(),
            7,
            "sysfs ends with a newline"
        );
        assert_eq!(parse_ifindex("42").unwrap(), 42);
        for bad in ["", "\n", "eth0", "-1", "0\n", "4294967296"] {
            assert!(
                parse_ifindex(bad).is_err(),
                "{bad:?} must not become an ifindex: attaching to the wrong device is worse than failing"
            );
        }
    }

    #[test]
    fn missing_iface_error_names_the_interface() {
        let err = iface_index("beep-nonexistent0").unwrap_err();
        assert!(
            format!("{err:#}").contains("beep-nonexistent0"),
            "operators need the interface name in the failure: {err:#}"
        );
    }

    #[test]
    fn a_geneve0_without_innerprotoinherit_is_detected_so_it_gets_recreated() {
        // An old Ethernet-framed geneve0 left in place would feed the
        // L3-at-offset-0 dataplane inner Ethernet headers and drop all traffic.
        // Captured from iproute2-6.15.0 `ip -d -j link show`.
        let l3 = r#"[{"ifindex":394,"ifname":"gtest0","flags":["POINTOPOINT","NOARP"],"mtu":65465,"qdisc":"noop","operstate":"DOWN","linkmode":"DEFAULT","group":"default","txqlen":1000,"link_type":"none","promiscuity":0,"allmulti":0,"min_mtu":68,"max_mtu":65465,"linkinfo":{"info_kind":"geneve","info_data":{"external":true,"id":0,"ttl":0,"df":"unset","port":6081,"udp_zero_csum6_rx":true,"inner_proto_inherit":true}},"inet6_addr_gen_mode":"eui64","num_tx_queues":1,"num_rx_queues":1}]"#;
        let l2 = r#"[{"ifindex":395,"ifname":"gtest1","flags":["BROADCAST","MULTICAST"],"mtu":65465,"qdisc":"noop","operstate":"DOWN","linkmode":"DEFAULT","group":"default","txqlen":1000,"link_type":"ether","address":"16:6a:dc:5f:7e:34","broadcast":"ff:ff:ff:ff:ff:ff","promiscuity":0,"allmulti":0,"min_mtu":68,"max_mtu":65465,"linkinfo":{"info_kind":"geneve","info_data":{"external":true,"id":0,"ttl":0,"df":"unset","port":6081,"udp_zero_csum6_rx":true}},"inet6_addr_gen_mode":"eui64","num_tx_queues":1,"num_rx_queues":1}]"#;
        assert!(geneve_is_l3(l3).unwrap());
        assert!(!geneve_is_l3(l2).unwrap());
    }

    #[test]
    fn a_headerless_geneve0_is_l3_even_when_iproute2_omits_innerprotoinherit() {
        // Older iproute2 does not print `inner_proto_inherit`; the kernel's
        // `link_type":"none"` is then the only L3 signal, and missing it would
        // recreate geneve0 on every start. Constructed from the l3 capture
        // above with the `inner_proto_inherit` key removed, not captured.
        let l3_no_key = r#"[{"ifindex":394,"ifname":"gtest0","flags":["POINTOPOINT","NOARP"],"mtu":65465,"link_type":"none","linkinfo":{"info_kind":"geneve","info_data":{"external":true,"id":0,"ttl":0,"df":"unset","port":6081,"udp_zero_csum6_rx":true}}}]"#;
        assert!(geneve_is_l3(l3_no_key).unwrap());
    }

    #[test]
    fn innerprotoinherit_alone_marks_geneve0_l3_so_a_working_device_is_not_rejected() {
        // iproute2 prints `inner_proto_inherit` but the link_type is not
        // "none" (an L2-looking header): the key is the only L3 signal, and
        // ignoring it would make the standalone loader refuse, or the
        // controller recreate, a correct geneve0.
        let key_only = r#"[{"ifindex":394,"ifname":"gtest0","link_type":"ether","linkinfo":{"info_kind":"geneve","info_data":{"external":true,"inner_proto_inherit":true}}}]"#;
        assert!(
            geneve_is_l3(key_only).unwrap(),
            "inner_proto_inherit alone must classify the device as L3"
        );
    }

    #[test]
    fn undeterminable_geneve_state_errors_instead_of_recreating_every_start() {
        // A non-Geneve or unparseable `ip` reply must not read as "L2", or
        // every start would delete and recreate geneve0, churning its ifindex
        // and detaching the tc programs.
        let lo = r#"[{"ifindex":1,"ifname":"lo","link_type":"loopback"}]"#;
        assert!(geneve_is_l3(lo).is_err());
        assert!(geneve_is_l3("").is_err());
    }

    #[test]
    fn fault_env_is_honoured_only_in_fault_hooks_builds() {
        // A release binary that read BEEP_FAULT_* would let anyone who can set
        // the pod environment abort or fail the restore of live map state.
        std::env::set_var("BEEP_FAULT_UNIT_TEST_PROBE", "1");
        assert_eq!(
            fault_set("BEEP_FAULT_UNIT_TEST_PROBE"),
            cfg!(feature = "fault-hooks")
        );
        std::env::remove_var("BEEP_FAULT_UNIT_TEST_PROBE");
        assert!(!fault_set("BEEP_FAULT_UNIT_TEST_PROBE"));
    }

    #[test]
    fn link_pin_of_a_dropped_uplink_is_stale_but_other_pins_are_kept() {
        // A stale pin keeps the classifier attached to an uplink the operator
        // removed, so it keeps rewriting that NIC's traffic after restart.
        let present: Vec<String> = [
            "uplink_ingress-eth0-link",
            "uplink_ingress-eth1-link",
            "uplink_egress_return-eth1-link",
            "uplink_ingress-prog",
            "FRONT_META",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            stale_link_pins(&present, "uplink_ingress", &["eth0"]),
            vec!["uplink_ingress-eth1-link"]
        );
        assert!(stale_link_pins(&present, "uplink_ingress", &["eth0", "eth1"]).is_empty());
    }

    #[test]
    fn geneve_text_in_an_unrelated_field_does_not_make_a_link_l3() {
        // A substring match finds these keys in nested objects and classifies
        // an Ethernet-framed geneve0 as L3, so the loader would accept it and
        // drop every packet.
        let decoy = r#"[{"ifindex":3,"link_type":"ether","other":{"link_type":"none","inner_proto_inherit":true},"linkinfo":{"info_kind":"geneve","info_data":{"external":true}}}]"#;
        assert!(!geneve_is_l3(decoy).unwrap());
        let not_geneve = r#"[{"ifindex":3,"link_type":"none","other":{"info_kind":"geneve"},"linkinfo":{"info_kind":"veth"}}]"#;
        assert!(geneve_is_l3(not_geneve).is_err());
    }

    const _: () = assert!(
        DEFAULT_NODE_ALLOW_MAX_ENTRIES >= 16 * 2,
        "the 17th dual-stack node would be silently unreachable"
    );
    const _: () = assert!(
        DEFAULT_POD_TARGETS_MAX_ENTRIES >= 64 * 2,
        "the 65th dual-stack pod on a node would be silently undeliverable"
    );

    #[test]
    fn capacity_hint_names_the_map_and_the_flag_to_raise() {
        let node = capacity_hint("NODE_ALLOW");
        assert!(
            node.contains("NODE_ALLOW") && node.contains("--node-allow-max-entries"),
            "a full NODE_ALLOW must tell the operator which flag to raise, got {node:?}"
        );
        let pod = capacity_hint("POD_TARGETS");
        assert!(
            pod.contains("POD_TARGETS") && pod.contains("--pod-targets-max-entries"),
            "a full POD_TARGETS must tell the operator which flag to raise, got {pod:?}"
        );
        for (map, flags) in [
            ("FRONT_META", &["--max-fronts"][..]),
            (
                "FRONT_ENDPOINTS",
                &["--max-fronts", "--endpoints-per-front"][..],
            ),
        ] {
            let hint = capacity_hint(map);
            assert!(
                hint.contains(map) && flags.iter().all(|f| hint.contains(f)),
                "a full {map} leaves fronts unrouted; the error must name {flags:?}, got {hint:?}"
            );
            assert!(
                !hint.contains("max-entries"),
                "the raw --*-max-entries flags no longer exist for the front maps: {hint:?}"
            );
        }
        assert!(capacity_hint("FLOW_TABLE").is_empty());
    }

    #[test]
    fn front_map_rows_are_fronts_times_endpoints_times_two_generations() {
        // The x2 is the swap headroom: a front's next generation is written
        // beside the live one, so sizing without it E2BIGs mid-swap.
        assert_eq!(
            front_map_max_entries(DEFAULT_MAX_FRONTS, DEFAULT_ENDPOINTS_PER_FRONT).unwrap(),
            (1024, 8192)
        );
        assert_eq!(front_map_max_entries(100, 3).unwrap(), (100, 600));
    }

    #[test]
    fn front_map_sizing_rejects_zero_and_overflow_instead_of_wrapping() {
        // A wrapped product would silently load a tiny map and leave fronts
        // unrouted; zero would create an unusable one.
        assert!(front_map_max_entries(0, 4).is_err());
        assert!(front_map_max_entries(4, 0).is_err());
        assert!(front_map_max_entries(u32::MAX, 2).is_err());
        assert!(front_map_max_entries(1 << 20, 1 << 12).is_err());
    }

    #[test]
    fn front_maps_are_declared_no_prealloc_in_the_object() {
        // The loader only compares a pin's flags against the object's, so
        // this is what makes a fresh node skip preallocation and an upgraded
        // one recreate its old pin.
        let shapes = requested_shapes(ebpf_object(), &[]).unwrap();
        for (name, shape) in &shapes {
            let expected = if matches!(*name, "FRONT_META" | "FRONT_ENDPOINTS" | "SOURCE_RANGES") {
                BPF_F_NO_PREALLOC
            } else {
                0
            };
            assert_eq!(
                shape.map_flags & COMPARED_MAP_FLAGS,
                expected,
                "{name} map_flags"
            );
        }
    }

    #[test]
    fn resized_array_pin_is_recreated_empty_not_migrated_because_noexist_never_writes_it() {
        // BPF_NOEXIST on an ARRAY slot is always EEXIST: a Migrate fate would
        // report every entry as landed and write none.
        let array = |max_entries| MapShape {
            map_type: aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_ARRAY as u32,
            ..shape(max_entries)
        };
        assert_eq!(pin_fate(&array(1), &array(2)), Fate::RecreateEmpty);
        assert_eq!(pin_fate(&shape(1), &shape(2)), Fate::Migrate);
        let lru = |max_entries| MapShape {
            map_type: aya_obj::generated::bpf_map_type::BPF_MAP_TYPE_LRU_HASH as u32,
            ..shape(max_entries)
        };
        assert_eq!(pin_fate(&lru(1), &lru(2)), Fate::Migrate);
    }

    #[test]
    fn every_cap_sized_map_in_the_object_is_hash_or_lru_hash_so_its_entries_survive_a_resize() {
        let shapes = requested_shapes(ebpf_object(), &[]).unwrap();
        for name in [
            "FWD_PENDING",
            "REV_PENDING",
            "FLOW_TABLE",
            "FRONT_META",
            "FRONT_ENDPOINTS",
            "NODE_ALLOW",
            "POD_TARGETS",
        ] {
            let (_, shape) = shapes.iter().find(|(n, _)| *n == name).unwrap();
            assert!(
                restorable_map_type(shape.map_type),
                "{name} has map_type {}: a resize would drop its entries",
                shape.map_type
            );
        }
    }

    #[test]
    fn map_names_match_the_memory_assertion_script_expected_set() {
        // The memory-regression gate fails on any map set it does not know.
        // If MAP_NAMES drifts from its `expected=(...)` list, CI's memory
        // smoke fails only after a full cluster boot instead of here.
        let script = include_str!("../scripts/assert-ebpf-map-memory.sh");
        let line = script
            .lines()
            .find(|l| l.starts_with("expected=("))
            .expect("assert-ebpf-map-memory.sh must declare `expected=(...)`");
        let mut expected: Vec<&str> = line
            .trim_start_matches("expected=(")
            .trim_end_matches(')')
            .split_whitespace()
            .collect();
        let mut actual: Vec<&str> = MAP_NAMES.to_vec();
        expected.sort_unstable();
        actual.sort_unstable();
        assert_eq!(actual, expected);
    }

    #[test]
    fn map_names_fit_the_kernel_name_limit() {
        // The kernel truncates map names to 15 bytes; a longer name shows up
        // truncated in `bpftool` and fails the memory assertion's exact-name
        // match.
        for name in MAP_NAMES {
            assert!(name.len() <= 15, "{name} exceeds BPF_OBJ_NAME_LEN - 1");
        }
    }

    fn shape(max_entries: u32) -> MapShape {
        MapShape {
            map_type: BPF_MAP_TYPE_HASH,
            key_size: 16,
            value_size: 1,
            max_entries,
            map_flags: 0,
        }
    }

    #[test]
    fn flag_change_is_flagged_so_an_upgrade_does_not_keep_a_preallocated_map() {
        // aya reuses a pin without comparing flags; a pre-upgrade map created
        // without BPF_F_NO_PREALLOC would otherwise keep its full
        // preallocation forever.
        let no_prealloc = MapShape {
            map_flags: BPF_F_NO_PREALLOC,
            ..shape(32)
        };
        assert_eq!(
            map_shape_mismatches(&shape(32), &no_prealloc),
            ["map_flags 0 -> 1"]
        );
    }

    #[test]
    fn kernel_added_flag_bits_do_not_force_a_recreate() {
        // The kernel can report bits beep never set; treating them as a
        // mismatch would recreate the pin (and drop its contents) on every
        // restart.
        let reported = MapShape {
            map_flags: BPF_F_NO_PREALLOC | 1 << 10,
            ..shape(32)
        };
        let requested = MapShape {
            map_flags: BPF_F_NO_PREALLOC,
            ..shape(32)
        };
        assert!(map_shape_mismatches(&reported, &requested).is_empty());
    }

    #[test]
    fn identical_pin_shape_is_reused_so_conntrack_survives_a_restart() {
        assert!(map_shape_mismatches(&shape(32), &shape(32)).is_empty());
    }

    #[test]
    fn smaller_pinned_cap_is_flagged_so_an_upgrade_does_not_keep_the_old_cap() {
        // The old 16/32 caps silently outliving the raised defaults left the
        // 17th node unreachable; aya never notices on its own.
        assert_eq!(
            map_shape_mismatches(&shape(16), &shape(32)),
            ["max_entries 16 -> 32"]
        );
    }

    #[test]
    fn key_value_or_type_change_is_flagged_so_a_stale_layout_is_never_served() {
        let old = shape(32);
        let new = MapShape {
            map_type: 9,
            key_size: 40,
            value_size: 8,
            max_entries: 32,
            map_flags: 0,
        };
        assert_eq!(
            map_shape_mismatches(&old, &new),
            ["map_type 1 -> 9", "key_size 16 -> 40", "value_size 1 -> 8"]
        );
    }

    const BPF_MAP_TYPE_HASH: u32 = 1;

    struct FakePins {
        pins: std::cell::RefCell<std::collections::BTreeMap<String, MapShape>>,
    }

    impl FakePins {
        fn new(pins: &[(&str, MapShape)]) -> Self {
            Self {
                pins: std::cell::RefCell::new(
                    pins.iter().map(|&(n, s)| (n.to_owned(), s)).collect(),
                ),
            }
        }

        fn names(&self) -> Vec<String> {
            self.pins.borrow().keys().cloned().collect()
        }
    }

    impl PinStore for FakePins {
        fn shape(&self, name: &str) -> anyhow::Result<Option<MapShape>> {
            Ok(self.pins.borrow().get(name).copied())
        }
        fn snapshot(&self, name: &str) -> anyhow::Result<Vec<Entry>> {
            Ok(vec![(name.as_bytes().to_vec(), vec![1])])
        }
        fn remove(&self, name: &str) -> anyhow::Result<()> {
            self.pins
                .borrow_mut()
                .remove(name)
                .map(|_| ())
                .ok_or_else(|| anyhow!("no pin {name}"))
        }
        fn repin(&self, from: &str, to: &str) -> anyhow::Result<()> {
            let mut pins = self.pins.borrow_mut();
            let shape = pins.remove(from).ok_or_else(|| anyhow!("no pin {from}"))?;
            pins.insert(to.to_owned(), shape);
            Ok(())
        }
    }

    #[test]
    fn only_mismatched_pins_are_deleted_so_matching_conntrack_survives_an_upgrade() {
        // Deleting a matching pin would drop live flows on every restart;
        // not deleting a mismatched one keeps the stale cap. Dropping the
        // comparison or the remove call fails this test.
        let pins = FakePins::new(&[
            ("NODE_ALLOW", shape(16)),
            ("POD_TARGETS", shape(128)),
            ("FLOW_TABLE", shape(1000)),
        ]);
        let requested = [
            ("NODE_ALLOW", shape(32)),
            ("POD_TARGETS", shape(128)),
            ("FLOW_TABLE", shape(1000)),
            ("FRONT_META", shape(8)),
        ];
        let removed = recreate_mismatched_pins(&pins, &requested).unwrap();
        let names: Vec<_> = removed.iter().map(|r| r.name).collect();
        assert_eq!(names, ["NODE_ALLOW"]);
        assert_eq!(
            pins.names(),
            ["FLOW_TABLE", "NODE_ALLOW_migrating", "POD_TARGETS"]
        );
    }

    #[test]
    fn migrated_pin_is_parked_not_deleted_so_a_crash_before_restore_loses_nothing() {
        // Deleting the old pin up front leaves the only copy of the entries in
        // loader memory; a crash before the restore then leaves an empty map
        // whose shape matches, so the next start keeps it and established
        // front flows pass to the host.
        let pins = FakePins::new(&[("FRONT_META", shape(32)), ("FRONT_ENDPOINTS", shape(64))]);
        let requested = [("FRONT_META", shape(64)), ("FRONT_ENDPOINTS", shape(128))];
        let recreated = recreate_mismatched_pins(&pins, &requested).unwrap();
        assert!(recreated.iter().all(|r| r.parked));
        assert_eq!(
            pins.names(),
            ["FRONT_ENDPOINTS_migrating", "FRONT_META_migrating"],
            "the live names are free for the load; the old maps stay pinned"
        );
    }

    #[test]
    fn leftover_migrating_pin_is_restored_over_the_empty_new_pin_of_the_wanted_shape() {
        // The crashed run created the new (empty) map under the plain name, so
        // shapes match and a plain Keep would serve it empty. The parked pin
        // holds the entries and must win.
        let pins = FakePins::new(&[
            ("FRONT_META", shape(64)),
            ("FRONT_META_migrating", shape(32)),
            ("FRONT_ENDPOINTS", shape(128)),
            ("FRONT_ENDPOINTS_migrating", shape(64)),
        ]);
        let requested = [("FRONT_META", shape(64)), ("FRONT_ENDPOINTS", shape(128))];
        let recreated = recreate_mismatched_pins(&pins, &requested).unwrap();
        assert_eq!(recreated.len(), 2);
        for r in &recreated {
            let snap = r
                .snapshot
                .as_ref()
                .expect("entries come from the parked pin");
            assert_eq!(
                snap[0].0,
                migrating_name(r.name).into_bytes(),
                "{}: snapshot must be read from the _migrating pin, not the empty plain one",
                r.name
            );
            assert!(r.parked);
        }
        assert_eq!(pins.names().len(), 4, "the new plain pins are reused as-is");
    }

    #[test]
    fn leftover_migrating_pin_with_a_matching_shape_still_migrates() {
        // A coupled front map is parked even when its own shape was fine, so
        // its parked shape can equal the request; it must still be restored.
        let pins = FakePins::new(&[
            ("NODE_ALLOW_migrating", shape(16)),
            ("NODE_ALLOW", shape(16)),
        ]);
        let recreated = recreate_mismatched_pins(&pins, &[("NODE_ALLOW", shape(16))]).unwrap();
        assert_eq!(recreated.len(), 1);
        assert!(recreated[0].snapshot.is_some());
    }

    #[test]
    fn crash_between_the_two_front_repins_still_migrates_both_from_their_best_source() {
        // META was parked, ENDPOINTS was not yet: restarting must treat the
        // pair as one migration, or META's rows would point at an empty map.
        let pins = FakePins::new(&[
            ("FRONT_META_migrating", shape(32)),
            ("FRONT_ENDPOINTS", shape(64)),
        ]);
        let requested = [("FRONT_META", shape(64)), ("FRONT_ENDPOINTS", shape(128))];
        let recreated = recreate_mismatched_pins(&pins, &requested).unwrap();
        assert!(recreated.iter().all(|r| r.snapshot.is_some() && r.parked));
        assert_eq!(
            pins.names(),
            ["FRONT_ENDPOINTS_migrating", "FRONT_META_migrating"]
        );
    }

    #[test]
    fn parked_front_meta_with_a_wanted_shape_plain_front_endpoints_still_migrates_both() {
        // FRONT_ENDPOINTS already has the wanted shape (it is live data, not a
        // fresh empty map), yet META restores from its parked pin; the pair
        // must migrate together so ENDPOINTS' rows are parked, not kept
        // alongside a META that is about to be rewritten.
        let pins = FakePins::new(&[
            ("FRONT_META_migrating", shape(32)),
            ("FRONT_ENDPOINTS", shape(128)),
        ]);
        let requested = [("FRONT_META", shape(64)), ("FRONT_ENDPOINTS", shape(128))];
        let recreated = recreate_mismatched_pins(&pins, &requested).unwrap();
        assert!(recreated.iter().all(|r| r.snapshot.is_some() && r.parked));
        assert_eq!(
            pins.names(),
            ["FRONT_ENDPOINTS_migrating", "FRONT_META_migrating"]
        );
    }

    #[test]
    fn leftover_migrating_pin_of_a_changed_layout_is_dropped_not_restored() {
        let wider = MapShape {
            value_size: 99,
            ..shape(32)
        };
        let pins = FakePins::new(&[
            ("NODE_ALLOW_migrating", shape(32)),
            ("NODE_ALLOW", shape(32)),
        ]);
        let recreated = recreate_mismatched_pins(&pins, &[("NODE_ALLOW", wider)]).unwrap();
        assert!(recreated.iter().all(|r| r.snapshot.is_none() && !r.parked));
        assert!(pins.names().is_empty());
    }

    #[test]
    fn parked_pin_wins_over_a_plain_pin_as_the_entry_source() {
        let (source, _, fate) = pin_source(Some(shape(64)), Some(shape(32)), &shape(64)).unwrap();
        assert_eq!((source, fate), (Source::Migrating, Fate::Migrate));
        let (source, _, fate) = pin_source(Some(shape(64)), None, &shape(64)).unwrap();
        assert_eq!((source, fate), (Source::Plain, Fate::Keep));
        assert!(pin_source(None, None, &shape(64)).is_none());
    }

    #[test]
    fn unpark_removes_only_the_parked_pins_after_a_restore() {
        let pins = FakePins::new(&[
            ("NODE_ALLOW", shape(32)),
            ("NODE_ALLOW_migrating", shape(16)),
        ]);
        unpark_migrated(&pins, &["NODE_ALLOW"]).unwrap();
        assert_eq!(pins.names(), ["NODE_ALLOW"]);
    }

    #[test]
    fn cap_or_flag_change_snapshots_entries_so_front_flows_survive_the_recreate() {
        // Recreating a front map empty makes ingress pass its flows to the
        // host until the controller reconciles; a snapshot is what lets the
        // loader refill it before attach.
        let flagged = MapShape {
            map_flags: BPF_F_NO_PREALLOC,
            ..shape(32)
        };
        let pins = FakePins::new(&[("FRONT_META", shape(32)), ("FRONT_ENDPOINTS", shape(64))]);
        let requested = [("FRONT_META", flagged), ("FRONT_ENDPOINTS", shape(128))];
        let recreated = recreate_mismatched_pins(&pins, &requested).unwrap();
        assert_eq!(recreated.len(), 2);
        assert!(recreated.iter().all(|r| r.snapshot.is_some()));
    }

    #[test]
    fn layout_change_recreates_empty_and_resets_the_paired_front_map() {
        // Old rows under a different layout are meaningless, and a META kept
        // without its ENDPOINTS would point at rows that no longer exist.
        let wider = MapShape {
            value_size: 99,
            ..shape(32)
        };
        let pins = FakePins::new(&[("FRONT_META", shape(32)), ("FRONT_ENDPOINTS", shape(32))]);
        let requested = [("FRONT_META", shape(32)), ("FRONT_ENDPOINTS", wider)];
        let recreated = recreate_mismatched_pins(&pins, &requested).unwrap();
        assert_eq!(recreated.len(), 2, "unchanged META is reset with its pair");
        assert!(recreated.iter().all(|r| r.snapshot.is_none()));
    }

    #[test]
    fn requested_shapes_come_from_the_object_with_overrides_applied() {
        // The upgrade check compares pins against these; a wrong source here
        // either recreates every restart or never recreates.
        let default = requested_shapes(ebpf_object(), &[]).unwrap();
        let overridden = requested_shapes(ebpf_object(), &[("NODE_ALLOW", 16)]).unwrap();
        assert_eq!(default.len(), MAP_NAMES.len());
        let get = |v: &[(&str, MapShape)], n: &str| v.iter().find(|(m, _)| *m == n).unwrap().1;
        assert_eq!(get(&overridden, "NODE_ALLOW").max_entries, 16);
        assert_ne!(get(&default, "NODE_ALLOW").max_entries, 16);
        assert_eq!(
            get(&default, "POD_TARGETS"),
            get(&overridden, "POD_TARGETS")
        );
    }

    #[test]
    fn unsupported_uplink_arphrd_fails_naming_iface_type_and_supported_set() {
        let err = uplink_l2_hlen_or_err("ib0", 32).unwrap_err().to_string();
        assert!(err.contains("ib0"), "{err}");
        assert!(err.contains("32 (INFINIBAND)"), "{err}");
        assert!(
            err.contains("1 (ETHER)") && err.contains("65534 (NONE)"),
            "{err}"
        );
        assert_eq!(uplink_l2_hlen_or_err("eth0", 1).unwrap(), 14);
        assert_eq!(uplink_l2_hlen_or_err("wg0", 0xFFFE).unwrap(), 0);
    }

    #[test]
    fn legacy_map_pins_are_removed_so_a_stale_layout_is_never_reused() {
        // aya reuses whatever pin exists; a leftover LB_FRONT_MAP/TARGET_PORTS/REJECT_BUCKET
        // would linger and pin kernel memory after an upgrade.
        let dir = std::env::temp_dir().join(format!("beep-legacy-pins-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("LB_FRONT_MAP"), b"").unwrap();
        std::fs::write(dir.join("TARGET_PORTS"), b"").unwrap();
        std::fs::write(dir.join("REJECT_BUCKET"), b"").unwrap();
        std::fs::write(dir.join("POD_TARGETS"), b"").unwrap();

        let removed = remove_legacy_map_pins(&dir).unwrap();

        assert_eq!(
            removed,
            vec!["LB_FRONT_MAP", "TARGET_PORTS", "REJECT_BUCKET"]
        );
        assert!(
            !dir.join("LB_FRONT_MAP").exists()
                && !dir.join("TARGET_PORTS").exists()
                && !dir.join("REJECT_BUCKET").exists()
        );
        assert!(
            dir.join("POD_TARGETS").exists(),
            "current pins must survive: removing them would drop live state on every restart"
        );
        assert!(remove_legacy_map_pins(&dir).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pod_targets_excludes_pods_backed_by_a_different_node() {
        // POD_TARGETS is the LOCAL serving-set the decap
        // (`decap_forward_pod_admission`) and egress-return
        // (`egress_return_admission`) gates check to answer "is this pod
        // still one of MY backends" -- before this fix, `populate_fixtures`
        // wrote every `--fixture`'s pod_ip into POD_TARGETS on every node
        // regardless of `backend_node_ip`, so both gates' membership check
        // always passed cluster-wide and never caught a misdelivered or
        // drifted packet. If `local_pod_ips` regresses to node-blind
        // filtering, this must fail by including the non-local pod.
        let node_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));
        let other_node_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        let local_fixture = parse_fixture("10.0.0.5:80:tcp:10.0.0.6:10.244.1.7:8080").unwrap();
        let remote_fixture = parse_fixture("10.0.0.5:81:tcp:10.0.0.7:10.244.1.8:8081").unwrap();
        assert_eq!(local_fixture.backend_node_ip, node_ip);
        assert_eq!(remote_fixture.backend_node_ip, other_node_ip);
        let fixtures = [local_fixture, remote_fixture];

        assert_eq!(
            local_pod_ips(&fixtures, node_ip),
            vec![wire_ip_v6(local_fixture.pod_ip)],
            "POD_TARGETS must contain only pods this node's own fixtures back \
             (backend_node_ip == node_ip) -- a pod backed by a different node \
             must never appear, or the decap/egress-return membership gates \
             pass traffic for pods that don't actually live here"
        );
    }

    #[test]
    fn departed_pod_ip_is_pruned_from_pod_targets() {
        // POD_TARGETS is pinned and reused across loader restarts, so a Pod
        // absent from the fresh `--fixture` set is one that's gone away.
        // uplink_egress_return now DROPS on a POD_TARGETS hit with no
        // matching FLOW_TABLE reverse-tagged entry -- an unpruned stale
        // entry would misclassify unrelated traffic that later reuses this
        // address as "ours" and drop it instead of passing it through.
        let departed_pod_ip = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 9)));
        let existing = [departed_pod_ip];
        let live: [[u8; 16]; 0] = [];

        assert_eq!(
            stale_pod_targets(&existing, &live),
            vec![departed_pod_ip],
            "a pod absent from the new fixture set must be pruned from \
             POD_TARGETS, or egress traffic from a future, unrelated owner \
             of that IP gets dropped instead of passed"
        );
    }

    #[test]
    fn live_pod_ip_is_not_pruned_from_pod_targets() {
        // The other side of the same guarantee: a Pod still present in the
        // fixture set must survive the prune, or every reconcile would
        // drop live backends' own egress-return admission.
        let fixture = parse_fixture("10.0.0.5:80:tcp:10.0.0.6:10.244.1.7:8080").unwrap();
        let live = [wire_ip_v6(fixture.pod_ip)];

        assert!(
            stale_pod_targets(&live, &live).is_empty(),
            "a pod still claimed by the local serving-set must not be pruned from POD_TARGETS"
        );
    }

    #[test]
    fn dropped_uplink_row_is_pruned_and_kept_uplinks_survive() {
        // UPLINK_CONFIG is pinned: a row for an uplink dropped from
        // --uplink-iface would otherwise keep admitting ingress on that
        // ifindex after restart.
        assert_eq!(
            stale_uplink_ifindexes(&[2, 7, 9], &[2, 9]),
            vec![7],
            "only the removed uplink's row may be deleted; kept uplinks must stay admitted"
        );
        assert!(
            stale_uplink_ifindexes(&[2, 9], &[2, 9]).is_empty(),
            "an unchanged uplink set must not delete any row"
        );
    }

    fn forward_flow_value_for(pod_ip: [u8; 16]) -> ForwardFlowValue {
        ForwardFlowValue {
            backend: beep_common::LbFrontBackend {
                backend_node_ip: wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6))),
                pod_ip,
            },
            ingress_ifindex: 2,
            target_port: 0,
            flags: 0,
        }
    }

    #[test]
    fn stale_forward_entries_selects_fwd_pending_rows_for_the_departed_pod_only() {
        // FWD_PENDING's key ((client, front, proto)) never carries pod
        // identity -- only the value does. If this filter is reverted to a
        // no-op (e.g. always `true`), a departed pod's pre-promotion
        // FWD_PENDING rows survive eviction and can still be promoted into
        // FLOW_TABLE by a later packet, resurrecting routing to a dead
        // backend.
        let departed_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 9)));
        let other_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10)));
        let departed_key: TcpFlowKey = encode_tcp_flow_key(
            wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2))),
            1,
            wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            80,
            6,
        );
        let other_key: TcpFlowKey = encode_tcp_flow_key(
            wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3))),
            2,
            wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
            81,
            6,
        );
        let entries = [
            (departed_key, forward_flow_value_for(departed_pod)),
            (other_key, forward_flow_value_for(other_pod)),
        ];

        assert_eq!(
            stale_forward_entries(&entries, &HashSet::from([departed_pod])),
            vec![departed_key],
            "only the departed pod's FWD_PENDING row must be selected -- an unrelated pod's \
             pending row must survive"
        );
    }

    #[test]
    fn stale_forward_entries_selects_flow_table_forward_rows_for_the_departed_pod_only() {
        // FLOW_TABLE's Forward-tagged rows share FWD_PENDING's value shape
        // (`ForwardFlowValue`) and the same value-based match, just keyed on
        // the wider `FlowKey`. Same regression as the FWD_PENDING test
        // above, but against the promoted/established tier: a reverted
        // filter here leaves a departed pod's ESTABLISHED forward affinity
        // routing live traffic to a dead backend indefinitely.
        let departed_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 9)));
        let other_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10)));
        let client_ip = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)));
        let front_ip = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
        let departed_key: FlowKey =
            encode_flow_key(client_ip, 1, front_ip, 80, 6, FlowDirection::Forward);
        let other_key: FlowKey =
            encode_flow_key(client_ip, 2, front_ip, 81, 6, FlowDirection::Forward);
        let entries = [
            (departed_key, forward_flow_value_for(departed_pod)),
            (other_key, forward_flow_value_for(other_pod)),
        ];

        assert_eq!(
            stale_forward_entries(&entries, &HashSet::from([departed_pod])),
            vec![departed_key],
            "only the departed pod's FLOW_TABLE Forward-tagged row must be selected -- an \
             unrelated pod's established forward entry must survive"
        );
    }

    #[test]
    fn stale_flow_table_keys_selects_reverse_tagged_rows_for_the_departed_pod_only() {
        // Reverse-tagged rows key on (client, ..., pod_ip, ...) -- pod
        // identity lives in the KEY, the opposite of Forward's value-based
        // match. If this filter is reverted to a no-op, a departed pod's
        // reverse (un-DNAT) conntrack entry survives, and a FUTURE, unrelated
        // owner of that reused pod IP has its return traffic un-DNATed using
        // the departed flow's stale front/ingress-node state.
        let departed_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 9)));
        let other_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10)));
        let client_ip = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)));
        let departed_key: FlowKey =
            encode_flow_key(client_ip, 1, departed_pod, 8080, 6, FlowDirection::Reverse);
        let other_key: FlowKey =
            encode_flow_key(client_ip, 1, other_pod, 8080, 6, FlowDirection::Reverse);

        assert_eq!(
            stale_flow_table_keys(&[departed_key, other_key], &HashSet::from([departed_pod])),
            vec![departed_key],
            "only the departed pod's Reverse-tagged key must be selected -- an unrelated pod's \
             reverse conntrack entry must survive"
        );
    }

    #[test]
    fn stale_flow_table_keys_selects_port_memo_tagged_rows_for_the_departed_pod_only() {
        // PortMemo shares Reverse's exact key shape (pod IP in the key) and
        // the identical pod-IP-reuse hazard: a stale memo for a reused pod
        // IP would feed a stale backend-src-port decision to an unrelated
        // new flow through that IP. Same regression shape as the Reverse
        // test above, proven separately since `evict_pod_flows` calls this
        // function on PortMemo-tagged keys too (a corrected-in-review scope
        // widening past the original design's Forward+Reverse-only sketch).
        let departed_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 9)));
        let other_pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10)));
        let client_ip = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)));
        let departed_key: FlowKey =
            encode_flow_key(client_ip, 1, departed_pod, 8080, 6, FlowDirection::PortMemo);
        let other_key: FlowKey =
            encode_flow_key(client_ip, 1, other_pod, 8080, 6, FlowDirection::PortMemo);

        assert_eq!(
            stale_flow_table_keys(&[departed_key, other_key], &HashSet::from([departed_pod])),
            vec![departed_key],
            "only the departed pod's PortMemo-tagged key must be selected -- an unrelated pod's \
             port-remap memo must survive"
        );
    }

    #[test]
    fn one_batched_selection_covers_every_departed_pod_across_all_three_roles() {
        // A rolling deploy departs several pods in one tick and the sweep
        // walks each map once. If selection only honoured one pod of the
        // set (or one role), the other departed pods' Forward/Reverse/
        // PortMemo rows would be orphaned and keep routing to -- or
        // un-DNATing for -- dead pod IPs.
        let pod = |n: u8| wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, n)));
        let (gone_a, gone_b, live) = (pod(9), pod(10), pod(11));
        let departed = HashSet::from([gone_a, gone_b]);
        let client = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)));
        let front = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
        let fwd = |port| encode_flow_key(client, port, front, 80, 6, FlowDirection::Forward);

        let forward = [
            (fwd(1), forward_flow_value_for(gone_a)),
            (fwd(2), forward_flow_value_for(gone_b)),
            (fwd(3), forward_flow_value_for(live)),
        ];
        assert_eq!(
            stale_forward_entries(&forward, &departed),
            vec![fwd(1), fwd(2)],
            "every departed pod's forward row must be selected and the live pod's kept"
        );

        for role in [FlowDirection::Reverse, FlowDirection::PortMemo] {
            let key = |p| encode_flow_key(client, 1, p, 8080, 6, role);
            assert_eq!(
                stale_flow_table_keys(&[key(gone_a), key(live), key(gone_b)], &departed),
                vec![key(gone_a), key(gone_b)],
                "every departed pod's {role:?} key must be selected and the live pod's kept"
            );
        }
    }

    #[test]
    fn empty_departed_set_selects_nothing() {
        // Guards the no-departures reconcile tick: selecting anything here
        // would evict healthy flows on every tick.
        let pod = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 244, 1, 9)));
        let client = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)));
        let key = encode_flow_key(client, 1, pod, 80, 6, FlowDirection::Reverse);
        let none = HashSet::new();
        assert!(stale_forward_entries(&[(key, forward_flow_value_for(pod))], &none).is_empty());
        assert!(stale_flow_table_keys(&[key], &none).is_empty());
    }

    #[test]
    fn flow_key_direction_reads_the_tag_byte_each_role_was_encoded_with() {
        // The eviction sweep's tag-check-before-union-read guardrail
        // (`FlowValue::as_forward` is an unchecked read) depends entirely on this decode being correct -- a
        // mismatched tag byte here would make the sweep call the wrong
        // union arm's reader on a Forward-tagged row.
        let ip = wire_ip_v6(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
        let fwd_key = encode_flow_key(ip, 1, ip, 2, 6, FlowDirection::Forward);
        let rev_key = encode_flow_key(ip, 1, ip, 2, 6, FlowDirection::Reverse);
        let port_memo_key = encode_flow_key(ip, 1, ip, 2, 6, FlowDirection::PortMemo);

        assert_eq!(flow_key_direction(&fwd_key), Some(FlowDirection::Forward));
        assert_eq!(flow_key_direction(&rev_key), Some(FlowDirection::Reverse));
        assert_eq!(
            flow_key_direction(&port_memo_key),
            Some(FlowDirection::PortMemo)
        );
    }

    #[test]
    fn local_pod_ips_accepts_a_v6_fixture_and_writes_the_raw_v6_octets() {
        // A v6 Service/Pod must populate POD_TARGETS exactly like a v4 one
        // does, or a v6 backend Pod silently gets no local-serving-set entry
        // and every decap/egress-return admission check drops its traffic.
        // Unlike a v4 pod_ip (embedded via `ipv4_mapped_v6`), a genuine v6
        // address needs no embedding -- its own octets already are the
        // `[u8; 16]` wire shape.
        let node_ip: IpAddr = "2001:db8::1".parse().unwrap();
        let fixture =
            parse_fixture("[2001:db8::1]:80:tcp:[2001:db8::1]:[2001:db8::2]:8080").unwrap();
        assert_eq!(fixture.backend_node_ip, node_ip);

        let pod_ip: IpAddr = "2001:db8::2".parse().unwrap();
        let IpAddr::V6(pod_v6) = pod_ip else {
            unreachable!()
        };
        assert_eq!(
            local_pod_ips(&[fixture], node_ip),
            vec![pod_v6.octets()],
            "a v6 fixture's pod_ip must land in POD_TARGETS as its raw octets, not silently \
             dropped or corrupted by v4-only wire-encode logic"
        );
    }

    fn rev_row(client_port: u16, orig_port: u16, proto: u8, flags: u16) -> (FlowKey, FlowValue) {
        let key = encode_flow_key(
            [1; 16],
            client_port,
            [2; 16],
            80,
            proto,
            FlowDirection::Reverse,
        );
        let value = FlowValue::from_reverse(beep_common::RevFlowValue {
            ingress_node_ip: [0; 16],
            front_ip: [3; 16],
            front_port: 80,
            original_client_port: orig_port,
            _pad: 0,
            flags,
        });
        (key, value)
    }

    fn memo_row(client_port: u16, backend_port: u16, proto: u8) -> (FlowKey, FlowValue) {
        let key = encode_flow_key(
            [1; 16],
            client_port,
            [2; 16],
            80,
            proto,
            FlowDirection::PortMemo,
        );
        let value = FlowValue::from_port_memo(beep_common::PortMemoValue {
            backend_src_port: backend_port,
        });
        (key, value)
    }

    // The remap window only frees up if the sweep takes a remapped flow's
    // reverse row AND its memo together; a leftover memo would pin the next
    // connection on that client port to a stale synthetic port.
    #[test]
    fn idle_sweep_deletes_a_stale_reverse_row_with_its_memo_and_keeps_live_ones() {
        let odd = GcParity {
            udp: true,
            tcp: false,
        };
        let live_flags = beep_common::FLOW_FLAG_UDP_PARITY;
        let stale = rev_row(50000, 1234, IPPROTO_UDP, 0);
        let live = rev_row(50001, 1235, IPPROTO_UDP, live_flags);
        let rows = [
            stale,
            live,
            memo_row(1234, 50000, IPPROTO_UDP),
            memo_row(1235, 50001, IPPROTO_UDP),
            // Other class: untouched by a UDP sweep even though its bit differs.
            rev_row(50002, 1236, IPPROTO_TCP, beep_common::FLOW_FLAG_TCP_PARITY),
        ];
        let mut doomed = idle_flow_keys(&rows, IPPROTO_UDP, odd);
        doomed.sort();
        let mut expected = vec![stale.0, rows[2].0];
        expected.sort();
        assert_eq!(doomed, expected);
    }

    // These only classify the errno; that attach_and_pin acts on it is
    // guarded by the GENEVE-RECREATE step in scripts/smoke-remote.sh.
    #[test]
    fn enolink_from_link_update_means_severed_so_the_pod_reattaches_not_crash_loops_after_geneve0_recreation(
    ) {
        assert!(is_severed_link(&std::io::Error::from_raw_os_error(67)));
    }

    #[test]
    fn other_link_update_errors_stay_fatal_so_real_failures_are_not_masked_by_a_reattach() {
        for errno in [1, 2, 13, 22] {
            assert!(
                !is_severed_link(&std::io::Error::from_raw_os_error(errno)),
                "errno {errno} must not trigger unpin+reattach"
            );
        }
    }

    #[test]
    fn affinity_seventh_field_flags_the_fixture_so_clientip_affinity_is_not_silently_off() {
        let plain = parse_fixture("10.0.0.5:80:tcp:10.0.0.6:10.244.1.7:8080").unwrap();
        let flagged = parse_fixture("10.0.0.5:80:tcp:10.0.0.6:10.244.1.7:8080:affinity").unwrap();
        assert!(!plain.client_ip_affinity);
        assert!(flagged.client_ip_affinity);
    }

    #[test]
    fn trailing_cidr_restricts_the_fixture_and_combines_with_affinity() {
        let base = "10.0.0.5:80:tcp:10.0.0.6:10.244.1.7:8080";
        assert!(parse_fixture(base).unwrap().source_range.is_none());
        let both = parse_fixture(&format!("{base}:affinity:192.0.2.0/24")).unwrap();
        assert!(both.client_ip_affinity);
        assert_eq!(both.source_range, parse_source_cidr("192.0.2.0/24"));
        let v6 = parse_fixture(&format!("{base}:[2001:db8::/32]")).unwrap();
        assert_eq!(v6.source_range, parse_source_cidr("2001:db8::/32"));
        for bad in [
            "192.0.2.0/24:10.0.0.0/8",
            "affinity:affinity",
            "192.0.2.0/33",
        ] {
            let s = format!("{base}:{bad}");
            assert!(parse_fixture(&s).is_err(), "`{s}` must be rejected");
        }
    }

    #[test]
    fn any_other_seventh_field_is_rejected_so_a_typo_cannot_drop_affinity_unnoticed() {
        for suffix in ["Affinity", "sticky", "affinity:extra"] {
            let s = format!("10.0.0.5:80:tcp:10.0.0.6:10.244.1.7:8080:{suffix}");
            assert!(parse_fixture(&s).is_err(), "`{s}` must be rejected");
        }
    }

    // A restart that reset the parity to 0 would, with the sweep clock also
    // reset, never let a node restarted more often than the TCP interval run
    // the backstop; the flip state must survive the restart.
    #[test]
    fn restart_keeps_the_pinned_idle_gc_parity() {
        let pinned = Config {
            geneve_ifindex: 3,
            udp_parity: 1,
            tcp_parity: 1,
            node_allow_ready: 1,
            _pad: [0; 1],
            flow_hash_seed: 1,
            pod_cidr_v4: PodCidr::default(),
            pod_cidr_v6: PodCidr::default(),
        };
        let restarted = config_keeping_parity(pinned, 7, 9);
        assert_eq!((restarted.udp_parity, restarted.tcp_parity), (1, 1));
        assert_eq!(
            restarted.node_allow_ready, 0,
            "a restart may recreate NODE_ALLOW empty; the drop must fail open until it is reseeded"
        );
        assert_eq!((restarted.geneve_ifindex, restarted.flow_hash_seed), (7, 9));
    }

    // A dual-stack cluster's v6 pod traffic would be dropped as "external" if
    // the v6 CIDR never reached the dataplane, and two ranges per family are
    // ambiguous.
    #[test]
    fn pod_cidrs_land_in_their_own_family_slot_and_reject_a_second_per_family() {
        let v4 = (IpAddr::V4(Ipv4Addr::new(10, 42, 0, 0)), 16u8);
        let v6 = ("fd00:42::".parse::<IpAddr>().unwrap(), 56u8);
        let (c4, c6) = pod_cidr_pair(&[v4, v6]).unwrap();
        assert!(c4.contains(&wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 42, 9, 9)))));
        assert!(!c4.contains(&wire_ip_v6(IpAddr::V4(Ipv4Addr::new(10, 43, 0, 1)))));
        assert!(c6.contains(&wire_ip_v6("fd00:42:0:0::7".parse().unwrap())));
        assert!(pod_cidr_pair(&[v4, (IpAddr::V4(Ipv4Addr::new(10, 43, 0, 0)), 16)]).is_err());
        let (none4, _) = pod_cidr_pair(&[v6]).unwrap();
        assert_eq!(none4, PodCidr::default());
    }

    // The snapshot is taken before the deletes; on a full table the scan takes
    // long enough for a live flow to be matched meanwhile. Deleting it anyway
    // would drop a live connection's row (and its memo) mid-stream.
    #[test]
    fn idle_sweep_skips_rows_a_packet_refreshed_after_the_snapshot() {
        let odd = GcParity {
            udp: true,
            tcp: false,
        };
        let stale = rev_row(50000, 1234, IPPROTO_UDP, 0);
        let memo = memo_row(1234, 50000, IPPROTO_UDP);
        let rows = [stale, memo];
        assert_eq!(idle_flow_keys(&rows, IPPROTO_UDP, odd).len(), 2);

        let now: std::collections::HashMap<FlowKey, FlowValue> = rows.iter().copied().collect();
        let fresh = |k: &FlowKey| now.get(k).copied();
        assert!(still_idle(&stale.0, IPPROTO_UDP, odd, &fresh));
        assert!(still_idle(&memo.0, IPPROTO_UDP, odd, &fresh));

        let refreshed = rev_row(50000, 1234, IPPROTO_UDP, beep_common::FLOW_FLAG_UDP_PARITY);
        let now: std::collections::HashMap<FlowKey, FlowValue> =
            [refreshed, memo].into_iter().collect();
        let fresh = |k: &FlowKey| now.get(k).copied();
        assert!(
            !still_idle(&stale.0, IPPROTO_UDP, odd, &fresh),
            "a row matched after the snapshot carries the new parity and must survive"
        );
        assert!(
            !still_idle(&memo.0, IPPROTO_UDP, odd, &fresh),
            "the memo of a surviving reverse row must survive with it"
        );
    }

    // A closed TCP row must not wait for the 12 h backstop (it would pin the
    // remap window), and the backstop sweep must not take it mid-linger.
    #[test]
    fn closed_tcp_rows_and_their_memos_go_with_the_short_sweep_only() {
        let odd = GcParity {
            udp: true,
            tcp: false,
        };
        let closed = rev_row(50000, 1234, IPPROTO_TCP, beep_common::FLOW_FLAG_CLOSED);
        let live = rev_row(50001, 1235, IPPROTO_TCP, 0);
        let rows = [
            closed,
            live,
            memo_row(1234, 50000, IPPROTO_TCP),
            memo_row(1235, 50001, IPPROTO_TCP),
        ];
        let mut doomed = idle_flow_keys(&rows, IPPROTO_UDP, odd);
        doomed.sort();
        let mut expected = vec![closed.0, rows[2].0];
        expected.sort();
        assert_eq!(doomed, expected);
        assert!(
            idle_flow_keys(&rows, IPPROTO_TCP, odd).is_empty(),
            "the backstop sweep must leave a closed row to the short sweep"
        );
    }

    // A non-evicting table is full of dead rows unless closed connections go
    // within seconds; an established connection that is merely quiet must
    // never be taken by this pass (the 12 h backstop owns it).
    #[test]
    fn closed_sweep_takes_a_closed_row_on_its_second_pass_and_never_an_established_one() {
        let closed = rev_row(50000, 1234, IPPROTO_TCP, beep_common::FLOW_FLAG_CLOSED);
        let established = rev_row(50001, 1235, IPPROTO_TCP, 0);
        let udp_closed_bit = rev_row(50002, 1236, IPPROTO_UDP, beep_common::FLOW_FLAG_CLOSED);
        let rows = [
            closed,
            established,
            udp_closed_bit,
            memo_row(1234, 50000, IPPROTO_TCP),
        ];
        let (doomed, seen) = closed_flow_keys(&rows, &HashSet::new());
        assert!(
            doomed.is_empty(),
            "a row seen closed for the first time has not lingered a full pass yet"
        );
        assert_eq!(seen, HashSet::from([closed.0]));
        let (mut doomed, seen) = closed_flow_keys(&rows, &seen);
        doomed.sort();
        let mut expected = vec![closed.0, rows[3].0];
        expected.sort();
        assert_eq!(
            doomed, expected,
            "the closed row and its memo go; the established and the UDP row stay"
        );
        assert!(seen.is_empty());
    }

    // A SYN reusing the 4-tuple clears the closed bit; deleting the new live
    // connection would reset it.
    #[test]
    fn closed_sweep_keeps_a_row_reopened_since_the_previous_pass() {
        let closed = rev_row(50000, 1234, IPPROTO_TCP, beep_common::FLOW_FLAG_CLOSED);
        let reopened = rev_row(50000, 1234, IPPROTO_TCP, 0);
        let seen = HashSet::from([closed.0]);
        let (doomed, next_seen) = closed_flow_keys(&[reopened], &seen);
        assert!(doomed.is_empty());
        assert!(next_seen.is_empty());
        assert!(
            !still_doomed(
                &reopened.0,
                &|k, v| closed_tcp_row(k, v) && seen.contains(k),
                &|_| Some(reopened.1)
            ),
            "a row reopened between the snapshot and the delete must survive"
        );
    }

    #[test]
    fn idle_sweep_deletes_an_orphaned_memo_whose_reverse_row_was_evicted() {
        let rows = [memo_row(1234, 50000, IPPROTO_TCP)];
        assert_eq!(
            idle_flow_keys(&rows, IPPROTO_TCP, GcParity::default()),
            vec![rows[0].0]
        );
    }
}
