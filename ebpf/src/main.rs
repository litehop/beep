#![no_std]
#![no_main]
// The `#[classifier]` entry wrapper takes the kernel's raw ctx pointer and is
// not `unsafe`; the macro generates it, so the lint cannot be fixed at source.
// An `#[allow]` on the individual `#[classifier]` fns does not reach the
// generated wrapper (clippy still errors), hence crate-level.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

//! Phase 2 (Geneve encap/decap on the symmetric-return path) plus Phase 3
//! (conntrack full-tuple keying + backend source-port remap on conflict) of
//! the beep eBPF dataplane
//! (`docs/design/ebpf-lb-dataplane.md`'s "Packet flow" and
//! "Conntrack & affinity" sections, `docs/decisions/servicelb-symmetric-geneve-return.md`).
//! Dual-stack inner-packet parsing (v4 and v6, dispatched on EtherType/IP
//! version), one static LB-front-IP:PORT -> backend-node/PodIP:TargetPort
//! mapping populated by the userspace loader at startup -- real Service/
//! EndpointSlice watching is Phase 5. Flow-affinity keys are IPv6-primary
//! (`beep_common`), so a v4 address is embedded as IPv4-mapped IPv6
//! (`ipv4_mapped_v6`) before keying and a genuine v6 address is used as-is;
//! the two families never collide (a real v6 address can't carry the
//! `::ffff:0:0/96` prefix the embedding produces). Every v4-specific
//! function below (`*_v4`/unsuffixed helpers with only a v4 arm) has a `_v6`
//! sibling parsing the analogous IPv6 header shape -- kept as separate
//! functions, not one runtime-branched implementation, because `load_direct`
//! requires every packet-offset argument to be a compile-time constant (see
//! its own doc comment) and the two families' header layouts differ in both
//! width and field offsets.
//!
//! # Wire-value convention (load-bearing, read before editing)
//!
//! Every IPv4 address and port field this file reads off or writes into a
//! *packet* is kept as a "raw wire token": the exact bytes as they appear on
//! the wire, copied verbatim via `TcContext::load`/`store` (which wrap
//! `bpf_skb_load_bytes`/`bpf_skb_store_bytes`, plain memcpy, no byte-swap)
//! into a same-sized native integer. `bpf_l3_csum_replace`/
//! `bpf_l4_csum_replace`'s `from`/`to` arguments and the Geneve option TLVs
//! (raw bytes this code constructs by hand) all require that same
//! representation, so tokens flow between packet, map, and option buffer
//! without any conversion; the map/const boundaries that start from a
//! human-typed host-order value apply `.to_be()` once to enter it.
//!
//! `bpf_tunnel_key`'s `remote_ipv4` is the one field that does NOT follow
//! this convention: the kernel converts it host<->network internally on
//! both `bpf_skb_set_tunnel_key`/`bpf_skb_get_tunnel_key`, confirmed
//! empirically against a live kernel after a wire-token value here came out
//! byte-reversed on the wire (192.168.109.3 encoded as a wire token, put
//! straight into `remote_ipv4`, arrived as outer dst `3.109.168.192`). It
//! must be supplied in plain host-native order -- see
//! `src/main.rs`'s `populate_fixture` for where that
//! conversion happens at the map-population boundary. `tunnel_id` (VNI)
//! also takes plain host order (the kernel applies `cpu_to_be64`
//! internally), consistent with `remote_ipv4` here.

use aya_ebpf::{
    bindings::{
        __sk_buff, bpf_tunnel_key, bpf_tunnel_key__bindgen_ty_1, bpf_tunnel_key__bindgen_ty_2,
        bpf_tunnel_key__bindgen_ty_3, BPF_F_PSEUDO_HDR, BPF_F_TUNINFO_IPV6, TC_ACT_OK,
        TC_ACT_REDIRECT, TC_ACT_SHOT,
    },
    helpers::{
        bpf_redirect, bpf_redirect_neigh, bpf_skb_change_head, bpf_skb_get_tunnel_key,
        bpf_skb_get_tunnel_opt, bpf_skb_set_tunnel_key, bpf_skb_set_tunnel_opt,
    },
    macros::{classifier, map},
    maps::{lpm_trie::Key as LpmKey, Array, HashMap, LpmTrie, LruHashMap, PerCpuArray},
    programs::TcContext,
    EbpfContext,
};
use beep_common::{
    address_rewrite_checksums, backend_port_resolution, decap_forward_pod_admission,
    decode_pod_id_option, egress_fragment_verdict, egress_return_admission, egress_return_outcome,
    encode_flow_key, encode_pod_id_option, encode_tcp_flow_key, flow_step, flow_step_flags,
    forward_admission, front_flow_hash, fwd_pending_affinity_pin, geneve_vni_class, ingress_steer,
    ipv4_fragment, ipv4_mapped_v6, ipv6_is_real_fragment, is_redirected_return_mark,
    node_allow_key, occupant_conflicts, peer_node_admission, pending_client_step,
    pending_return_step, promote_reverse_pair, resolve_backend_src_port, return_authorization,
    reverse_occupant, source_admitted, source_range_prefix_len, tunnel_remote_addr, unmap_ipv4,
    AddressRewriteChecksums, BackendPortDecision, BackendPortResolution, Config,
    DecapForwardPodAdmission, EgressFragmentVerdict, EgressReturnAdmission, EgressReturnOutcome,
    FlowDirection, FlowKey, FlowSide, FlowStep, FlowValue, ForwardAdmission, ForwardFlowValue,
    FrontEndpoint, FrontEndpointKey, FrontMeta, FwdPendingPin, GcParity, GeneveVniClass,
    IngressSteer, Ipv4Fragment, LbFrontBackend, LbFrontKey, PeerNodeAdmission, PendingForwardValue,
    PendingReverseValue, PendingStep, PortMemoValue, ReturnAuthorization, RevFlowValue,
    SourceRangeData, SynAck, TcpFlowKey, UplinkConfig, BPF_F_NO_PREALLOC,
    EGRESS_FRAGMENT_DROP_SLOT, FLOW_TABLE_FULL_REFUSED_SLOT, FLOW_TABLE_NEW_FLOW_SLOT,
    FRONT_MISS_SLOT, FRONT_MISS_SLOTS, GENEVE_OPT_CLASS, IPPROTO_FRAGMENT, IPPROTO_TCP,
    IPPROTO_UDP, POD_ID_OPT_LEN, REDIRECTED_RETURN_MARK, TCP_FLOW_KEY_LEN, VNI_FWD, VNI_RET,
};

// `VNI_FWD`/`VNI_RET` (beep_common) distinguish the two directions;
// `geneve_ingress` dispatches on them in one program, one TCX attachment, so
// two programs never race to terminally-`TC_ACT_OK` the same chain.

/// Return-leg option: `LB_FRONT_IP:LB_FRONT_PORT` echo, captured by the
/// backend before it DNATs and echoed back so the ingress can un-DNAT
/// without its own state lookup racing the encap. Widened the same way as
/// the forward option (`beep_common::GENEVE_OPT_TYPE_POD_ID`): front_ip is
/// the full 16 bytes (opt[4..20]), plus front_port (2 bytes, opt[20..22]) and
/// 2 bytes of padding to round the option's data length up to a 4-byte-word
/// multiple (RFC 8926 SS3.4).
const GENEVE_OPT_TYPE_FRONT_ECHO: u8 = 0x02;

const ETH_HLEN: usize = 14;
const NO_L3_ETHERTYPE: u16 = 0;
const ETH_P_IPV4: u16 = 0x0800u16.to_be();
const ETH_P_IPV6: u16 = 0x86ddu16.to_be();
/// `enum pkt_type` value from `uapi/linux/if_packet.h` -- not exposed as a
/// binding constant by this aya-ebpf version, but a stable kernel uABI value.
/// See `bpf_skb_change_type`'s call sites below for why this is needed.
const PACKET_HOST: u32 = 0;

// IPv4-header-relative offsets (no options: IHL must be 5, checked before use).
const IP_VER_IHL: usize = ETH_HLEN;
const IP_FRAG: usize = ETH_HLEN + 6;
const IP_PROTO: usize = ETH_HLEN + 9;
const IP_CSUM: usize = ETH_HLEN + 10;
const IP_SRC: usize = ETH_HLEN + 12;
const IP_DST: usize = ETH_HLEN + 16;
const IP_HLEN: usize = 20;
const L4_OFF: usize = ETH_HLEN + IP_HLEN;
// TCP and UDP share the same first 4 bytes: src_port(2), dst_port(2).
const L4_SPORT: usize = L4_OFF;
const L4_DPORT: usize = L4_OFF + 2;
const TCP_CSUM: usize = L4_OFF + 16;
const UDP_CSUM: usize = L4_OFF + 6;

// IPv6-header-relative offsets, for the `geneve0`-attached functions below
// that always parse a fixed `ETH_HLEN` (see each one's own doc comment on
// why `geneve0`'s inner frame is always Ethernet-framed regardless of the
// uplink). No extension headers: Next Header must name TCP/UDP directly,
// checked before use -- the same "no options" simplicity the v4 IHL==5
// check above applies. IPv6 has no header checksum field at all (module
// doc), so there is no `IP6_CSUM` analog of `IP_CSUM`.
const IP6_HLEN: usize = 40;
const IP6_NEXT_HDR: usize = ETH_HLEN + 6;
const IP6_SRC: usize = ETH_HLEN + 8;
const IP6_DST: usize = ETH_HLEN + 24;
const L4_OFF_V6: usize = ETH_HLEN + IP6_HLEN;
const L4_SPORT_V6: usize = L4_OFF_V6;
const L4_DPORT_V6: usize = L4_OFF_V6 + 2;
const TCP_CSUM_V6: usize = L4_OFF_V6 + 16;
const UDP_CSUM_V6: usize = L4_OFF_V6 + 6;

/// Per-front live-generation pointer: front tuple -> `{generation, count,
/// flags}` (`beep_common::FrontMeta`). A `BPF_MAP_TYPE_HASH` (not an array)
/// so the controller's single-element replace is the atomic commit of a new
/// endpoint generation; ingress reads this once per packet, then reads
/// `FRONT_ENDPOINTS` at the slot `beep_common::select_endpoint_slot` picks
/// (the node-local prefix `0..local_count` when non-empty, else all slots).
///
/// `max_entries` below is a load-time DEFAULT, not the enforced ceiling: the
/// userspace loader overrides it via `EbpfLoader::map_max_entries`
/// (`src/lib.rs`'s `load_ebpf`) from `--max-fronts`, same pattern as
/// `FWD_PENDING`/`FLOW_TABLE`. The controller's every-node-is-a-front keying
/// (`ebpf-lb-dataplane.md`'s "Packet flow" step 1) makes this map's entry count
/// nodes x Service ports, not just Service ports.
///
/// `BPF_F_NO_PREALLOC`: only the controller writes this map (the dataplane
/// only reads it), so elements are allocated on insert and a small cluster
/// does not pay for the cap. The loader compares the flag on pinned maps, so
/// an upgrade recreates an old preallocated pin.
#[map]
static FRONT_META: HashMap<LbFrontKey, FrontMeta> =
    HashMap::with_max_entries(1024, BPF_F_NO_PREALLOC);

/// Endpoint table: `(front, generation, slot)` -> `{backend_node_ip, pod_ip,
/// target_port}` (`beep_common::FrontEndpoint`). Ingress-only: it takes the
/// Geneve remote and the forward option (pod IP and DNAT target port) from
/// it; the backend node's decap reads both from the option and never
/// touches this map.
/// At most two generations per front are present (`FrontMeta`'s write
/// protocol): the live one, and the next while it is being written or the
/// previous during its short post-commit grace.
///
/// `max_entries` below is a load-time DEFAULT; the loader derives the real
/// ceiling as `--max-fronts x --endpoints-per-front x 2` (the 2 is swap
/// headroom). `BPF_F_NO_PREALLOC` as on `FRONT_META`: unused headroom costs
/// only its bucket slot.
#[map]
static FRONT_ENDPOINTS: HashMap<FrontEndpointKey, FrontEndpoint> =
    HashMap::with_max_entries(8192, BPF_F_NO_PREALLOC);

/// Allowed client prefixes of fronts whose `FrontMeta.flags` carries
/// `FRONT_FLAG_SOURCE_RANGES` (`spec.loadBalancerSourceRanges`). Key: LPM
/// `{prefix_len, SourceRangeData}` -- the 160-bit front tuple matches exactly
/// and the client address by longest prefix (`beep_common::source_range_prefix_len`).
/// Read only to admit a NEW flow of a restricted front (`ingress_backend`);
/// established and pending flows never consult it. The kernel adds
/// `BPF_F_NO_PREALLOC` to every LPM trie; `max_entries` is a fixed cap, one
/// row per front x allowed prefix, written by the controller only.
#[map]
static SOURCE_RANGES: LpmTrie<SourceRangeData, u8> = LpmTrie::with_max_entries(16384, 0);

/// Per-CPU counters. Slot `FRONT_MISS_SLOT`: lookups where `FRONT_META` named
/// a front but its endpoint was missing (or the count was zero). Traffic for
/// that front has no usable endpoint, so the packet is silently dropped
/// (`TC_ACT_SHOT`). Counted on the ingress path only. A non-zero value means
/// the front has no endpoint (no pod is ready anywhere; the controller falls
/// back cluster-wide for `externalTrafficPolicy: Local` without a local pod),
/// or the controller's generation-swap protocol was violated or an endpoint
/// write failed. Slot `FLOW_TABLE_FULL_REFUSED_SLOT`: promotions `FLOW_TABLE`
/// refused because it was full; each dropped its packet. Slot
/// `FLOW_TABLE_NEW_FLOW_SLOT`: forward rows promoted into `FLOW_TABLE`
/// (successful forward promotions; can slightly overcount when two CPUs
/// promote the same flow concurrently).
#[map]
static FRONT_MISSES: PerCpuArray<u64> = PerCpuArray::with_max_entries(FRONT_MISS_SLOTS, 0);

/// Backend-local: which pod IPs are this node's own beep backend Pods,
/// keyed on pod IP alone -- deliberately NOT on target port, unlike
/// `FRONT_ENDPOINTS` above. `try_uplink_egress_return` (hook 3) sees ALL
/// uplink egress traffic, not just beep's, so it probes this cheap
/// membership table BEFORE building the ~38-byte FLOW_TABLE key, to reject
/// unrelated traffic without ever touching the conntrack table.
/// Membership-only is what makes this safe across a rolling update or a
/// targetPort edit: a flow's FLOW_TABLE reverse-tagged entry was written
/// because the forward path found its pod here, so anything still live is
/// admitted regardless of what its target port used to be
/// (`beep_common::egress_return_admission`'s doc comment). Value is a bare
/// existence marker, never read.
///
/// Keyed on `[u8; 16]`, not a bare `u32`: same dual-stack union-key shape as
/// `NODE_ALLOW`/`FRONT_META` -- a v4 pod IP is stored `ipv4_mapped_v6`-
/// embedded, a genuine v6 one as-is. A bare `u32` key could never represent
/// a real v6 backend Pod at all, so that Pod's traffic would silently miss
/// every membership check below and hook 3/4's decap+DNAT would drop it.
///
/// `try_geneve_decap_forward` (hook 4, the opposite direction) reuses this
/// same map and the same pod-IP-only key, not a (front tuple, pod_ip) pair:
/// this map has exactly one membership notion (this node's current backend
/// Pods), and a pod that's still one of this node's own is still one of
/// this node's own regardless of which front named it in the packet --
/// giving both directions of a flow one authoritative membership check
/// instead of two that could disagree.
///
/// One entry per local backend pod IP, so a dual-stack pod costs two: the
/// default 128 covers 64 dual-stack pods per node. `max_entries` below is a
/// load-time DEFAULT, not the enforced ceiling: the userspace loader
/// overrides it via `EbpfLoader::map_max_entries` (`--pod-targets-max-entries`).
#[map]
static POD_TARGETS: HashMap<[u8; 16], u8> = HashMap::with_max_entries(128, 0);

/// Peer-node attestation for the outer Geneve tunnel source
/// (`beep_common::peer_node_admission`'s doc comment for the threat this
/// closes). Keyed on `tunnel_remote`'s `[u8; 16]` -- the outer source
/// `bpf_skb_get_tunnel_key` decap'd, family-aware GET side
/// (`get_tunnel_key`/`tunnel_remote`), deliberately NOT `POD_TARGETS`'
/// raw-wire-token convention, since the two maps key on values read through
/// different paths (a kernel helper vs. a raw packet load). Populated by the
/// controller's Node watch (every known node's address, including this
/// node's own -- a node that is both ingress and backend for the same flow
/// legitimately sees its own address as the outer source) or, in fixture/
/// smoke mode with no controller, by the loader seeding `--node-ip` alone.
/// Same bare-existence-marker value as `POD_TARGETS` above; sized by cluster
/// node count, not Service count: one entry per node underlay address, so a
/// dual-stack node costs two and the default 32 covers 16 dual-stack nodes.
/// `max_entries` below is a load-time DEFAULT, not the enforced ceiling: the
/// userspace loader overrides it via `EbpfLoader::map_max_entries`
/// (`--node-allow-max-entries`). Keyed on
/// `[u8; 16]`, not a bare `u32`: a v4 outer source is embedded via
/// `ipv4_mapped_v6`, a genuine v6 one read as-is, so this map shares
/// `FLOW_TABLE`'s dual-stack union-key shape and admits either underlay
/// family (`beep_common::tunnel_remote_addr`'s doc comment). v1 constraint:
/// one IP per node (the single address `node_ips`/
/// `front_ips` in `controller/src/watch.rs` records) -- a multi-homed or
/// NAT'd node whose actual Geneve outer-source address differs from that
/// recorded address is dropped by this admission check. Symmetric
/// single-IP-per-node addressing is the deployment beep v1 targets; admitting
/// every address a Node reports is tracked separately.
#[map]
static NODE_ALLOW: HashMap<[u8; 16], u8> = HashMap::with_max_entries(32, 0);

/// Ingress-side forward-flow ADMISSION tier, written at stamp time (step
/// 2): every new flow mints here, and ONLY here (`try_uplink_ingress`, on a
/// `FLOW_TABLE` forward-tagged miss) -- so this is the only flood-exposed
/// forward conntrack table. A single floodable table let ~8192 packets from
/// varying source ports evict every established flow's forward entry in
/// milliseconds, since BPF LRU evicts strictly by recency with no notion of
/// "established" (`docs/decisions/servicelb-flow-admission-affinity.md`).
/// Modelled on nf_conntrack's unreplied/assured split: a flow reaches
/// `FLOW_TABLE`'s forward role only once it is confirmed. For UDP that is the
/// pod's first reply (`try_geneve_decap_return`); the pod answering a spoofed
/// source still confirms, so UDP is not spoof-proof. For TCP it is a
/// completed handshake: the pod's SYN-ACK only records its sequence number
/// here, and the client's ACK of exactly that number promotes
/// (`pending_client_step`). A SYN sweep, spoofed or not, never promotes. A
/// pod segment carrying ACK without SYN/RST also promotes
/// (`pending_return_step`), covering a pending row evicted between the
/// SYN-ACK and the client's ACK. A flood can churn `FWD_PENDING` but cannot
/// evict a promoted forward entry out of
/// `FLOW_TABLE`. Kept as its OWN physical map rather than folded into
/// `FLOW_TABLE` as a third tag value, because BPF LRU eviction isn't
/// predicate-aware -- it cannot be told to skip assured entries, so a
/// flood-exposed tier must never share a physical LRU pool with an
/// admission-gated one. Both stay LRU (not plain HASH) so genuine
/// over-capacity degrades gracefully instead of returning E2BIG.
///
/// `max_entries` below is a load-time DEFAULT, not the enforced ceiling: the
/// userspace loader overrides it via `EbpfLoader::map_max_entries`
/// (`src/main.rs`'s `--fwd-pending-max-entries`), so sizing is a DaemonSet
/// config knob, not a value baked into this object.
///
/// Value type is `PendingForwardValue`: a `ForwardFlowValue` (the full
/// backend identity -- `backend_node_ip` + `pod_ip` -- plus the ifindex this
/// flow was admitted on) and the pod's recorded SYN-ACK sequence. The
/// backend identity is the per-flow affinity target. The admitting ifindex
/// rides along so `try_geneve_decap_return`'s multi-uplink symmetric-return
/// redirect can send the reply back out the SAME uplink the client's packet
/// arrived on (`docs/decisions/servicelb-multi-symmetric-uplink.md`).
///
/// Key type: `beep_common::TcpFlowKey`, a flat 37-byte array, not a
/// `#[repr(C)]` struct -- `BPF_MAP_TYPE_*_HASH` compares/hashes a key's raw
/// bytes including any compiler-inserted alignment padding, and a struct's
/// padding gap is left as whatever garbage was already on the call site's
/// stack, differing between independent call sites despite every named
/// field matching (Phase 2 hit exactly this on a live kernel: a byte-
/// identical insert+lookup, microseconds apart, still missed). A byte array
/// has no such gap. `FLOW_TABLE` below widens this same shape by one tag
/// byte rather than reusing it unmodified -- see its own doc comment.
///
/// `LRU_HASH`, not the doc's `LRU_PERCPU_HASH`: a per-CPU map keeps a
/// SEPARATE value per key per CPU, so a write on one CPU is invisible to a
/// read on another -- fatal for a rendezvous table where the write (step 2)
/// and the read (step 7) are different packets of the same flow with no
/// guaranteed same-CPU affinity. Confirmed empirically on this dataplane's
/// own single-VM smoke fixture (8 vCPUs): a plain retransmitted SYN,
/// processed on a different CPU than the original, saw a per-CPU miss and
/// broke the round trip intermittently -- not a churn/eviction edge case,
/// reproducible on the very first connection. `LRU_HASH` is still bounded
/// and evicting (the doc's core requirement over a naive `HashMap`), just
/// with one shared table instead of per-CPU shards.
#[map]
static FWD_PENDING: LruHashMap<TcpFlowKey, PendingForwardValue> =
    LruHashMap::with_max_entries(2048, 0);

/// Backend-side ADMISSION tier for `Reverse` and `PortMemo` rows: the reverse
/// counterpart of `FWD_PENDING`. A backend node writes a reverse row for every
/// forwarded client packet of a new 5-tuple, before the pod has answered, so
/// it must not share `FLOW_TABLE`'s LRU pool: one client sweeping source ports
/// would otherwise evict every idle established flow's reverse row, and the
/// pod's replies would leave with the pod IP as source. Rows live here until
/// confirmed (UDP: the pod's reply, TCP: the client's ACK of the pod's
/// SYN-ACK, or a pod ACK segment; see `FWD_PENDING`) and then move to
/// `FLOW_TABLE` under the same key. Same shape and default size as
/// `FWD_PENDING`; the loader sizes it with `--rev-pending-max-entries` and
/// sweeps it on pod eviction.
#[map]
static REV_PENDING: LruHashMap<FlowKey, PendingReverseValue> =
    LruHashMap::with_max_entries(2048, 0);

/// Unified forward(established)+reverse conntrack table, replacing the
/// former separate `FWD_MAIN`/`REV_FLOW` maps. Both roles key on the
/// identical 5-tuple shape for a given flow -- front tuple for forward,
/// backend tuple for reverse -- so `beep_common::FlowKey`'s explicit
/// `FlowDirection` tag byte, NOT front-vs-pod-CIDR address disjointness, is
/// what keeps the two from aliasing the same slot (that disjointness
/// invariant does not hold for a hostNetwork Pod, whose IP can equal a
/// front -- the tag is the fix for that exact misdelivery class). Value is
/// `FlowValue`, sized to the larger of the two prior maps (12 bytes,
/// `RevFlowValue`'s shape) -- see its own doc comment.
///
/// A node serving BOTH roles at once (common at small/single-digit endpoint
/// counts) shares one capacity pool between them. Both roles are
/// admission-gated: forward rows enter only from `FWD_PENDING`, reverse and
/// `PortMemo` rows only from `REV_PENDING`, each on a confirmed flow, so
/// only flows that completed a handshake (TCP) or got a pod reply (UDP)
/// compete for this pool. A remapped flow spends a third slot in this same
/// pool -- its `PortMemo` entry -- so it costs more than the two slots a
/// plain forward+reverse flow already occupies.
///
/// `max_entries` below is a load-time DEFAULT, not the enforced ceiling
/// (`src/main.rs`'s `--flow-table-max-entries`), same as `FWD_PENDING`.
/// 16384, not 8192: bpftool-measured bytes_memlock shows unifying at 8192
/// would halve today's combined FWD_MAIN+REV_FLOW capacity for a
/// single-role node while still halving worst-case capacity for a
/// dual-role one, whereas 16384 costs only ~64 KiB more than the 8192+8192
/// pair it replaces and gives back the full combined capacity as one
/// flexible pool -- strictly dominates 8192 for both node shapes.
///
/// Non-evicting: a plain hash, so a flood can never push out an established
/// flow. A promotion into a full table is refused (counted in
/// `FLOW_TABLE_FULL_REFUSED_SLOT`, the promoting packet dropped, the pending
/// row kept for the retransmit) and the controller's sweeps free slots, so
/// size it above the expected concurrent established flows (about 144 B of
/// locked kernel memory per entry).
#[map]
static FLOW_TABLE: HashMap<FlowKey, FlowValue> = HashMap::with_max_entries(16384, 0);

/// `FLOW_TABLE.get` plus the union-field read for the caller's own role,
/// each wrapped so every call site names which role it expects instead of
/// repeating the `unsafe` union read inline. `#[inline(always)]` for the
/// same reason `try_geneve_decap_forward`/`_return` are (module doc):
/// several call sites, no downside to forcing inlining, and it sidesteps
/// this toolchain's non-inlined-BPF-to-BPF-call miscompile risk outright.
///
/// The per-map accessors below all copy the value out of the `get_ptr`
/// pointer at once. The union reads copy one `Copy` arm of plain integer
/// data, so any bit pattern is valid.
#[inline(always)]
fn flow_table_get_forward(key: FlowKey) -> Option<ForwardFlowValue> {
    // SAFETY: `get_ptr` yields a non-null pointer into the map element,
    // copied before any other helper call. A row's identity bytes change only
    // through map `insert`/`remove` (a whole-element replace), so a reader
    // never sees a torn identity. Invariant: the only in-place writer is the
    // `flags` u16 store (`flow_table_set_flags`, `commit_reverse_row`), which
    // an aligned 2-byte store makes atomic; a reader sees the old or the new
    // flags, and the doc'd race on them is benign. Any other field must keep
    // going through `insert`.
    FLOW_TABLE.get_ptr(&key).map(|p| unsafe { (*p).forward })
}

#[inline(always)]
fn flow_table_get_reverse(key: &FlowKey) -> Option<RevFlowValue> {
    // SAFETY: as `flow_table_get_forward`.
    FLOW_TABLE.get_ptr(key).map(|p| unsafe { (*p).reverse })
}

#[inline(always)]
fn front_meta_get(front: LbFrontKey) -> Option<FrontMeta> {
    // SAFETY: as `flow_table_get_forward`.
    FRONT_META.get_ptr(&front).map(|p| unsafe { *p })
}

#[inline(always)]
fn client_in_source_ranges(front: LbFrontKey, client: [u8; 16]) -> bool {
    let key = LpmKey::new(
        source_range_prefix_len(128),
        SourceRangeData { front, client },
    );
    SOURCE_RANGES.get(&key).is_some()
}

#[inline(always)]
fn front_endpoints_get(key: FrontEndpointKey) -> Option<FrontEndpoint> {
    // SAFETY: as `flow_table_get_forward`.
    FRONT_ENDPOINTS.get_ptr(&key).map(|p| unsafe { *p })
}

#[inline(always)]
fn fwd_pending_get(key: TcpFlowKey) -> Option<PendingForwardValue> {
    // SAFETY: as `flow_table_get_forward`.
    FWD_PENDING.get_ptr(&key).map(|p| unsafe { *p })
}

#[inline(always)]
fn fwd_pending_flow(key: TcpFlowKey) -> Option<(ForwardFlowValue, SynAck)> {
    // SAFETY: as `flow_table_get_forward`.
    FWD_PENDING
        .get_ptr(&key)
        .map(|p| unsafe { ((*p).flow, (*p).synack) })
}

/// Stores the pod's SYN-ACK sequence in an existing pending row in place. A
/// pending map, unlike `FLOW_TABLE`, may take this in-place write: only
/// `SynAck` changes, and a reader racing it sees either the old or the new
/// sequence, at worst failing to confirm one handshake until the SYN-ACK is
/// retransmitted.
#[inline(always)]
fn record_fwd_synack(key: TcpFlowKey, seq: u32) {
    if let Some(p) = FWD_PENDING.get_ptr_mut(&key) {
        // SAFETY: `get_ptr_mut` yields a non-null, aligned pointer into the
        // map element.
        unsafe { (*p).synack = SynAck::recorded(seq) };
    }
}

/// As `record_fwd_synack`, for `REV_PENDING`.
#[inline(always)]
fn record_rev_synack(key: &FlowKey, seq: u32) {
    if let Some(p) = REV_PENDING.get_ptr_mut(key) {
        // SAFETY: as `record_fwd_synack`.
        unsafe { (*p).synack = SynAck::recorded(seq) };
    }
}

/// The `Reverse` row of a pending entry.
#[inline(always)]
fn rev_pending_reverse(key: &FlowKey) -> Option<RevFlowValue> {
    // SAFETY: as `flow_table_get_forward`; a `Reverse`-tagged key's pending
    // row holds the reverse arm.
    REV_PENDING
        .get_ptr(key)
        .map(|p| unsafe { (*p).row.reverse })
}

/// A `Reverse` row from either tier: `FLOW_TABLE` first, else `REV_PENDING`.
/// The remap probe and the egress hook must see unconfirmed rows too, or a
/// pending row's key would look free to a second flow.
#[inline(always)]
fn reverse_row_get(key: &FlowKey) -> Option<RevFlowValue> {
    match flow_table_get_reverse(key) {
        Some(row) => Some(row),
        None => rev_pending_reverse(key),
    }
}

/// A `PortMemo` row from either tier, as `reverse_row_get`.
#[inline(always)]
fn port_memo_get(key: &FlowKey) -> Option<PortMemoValue> {
    // SAFETY: as `flow_table_get_forward`; a `PortMemo`-tagged key holds the
    // memo arm in either tier.
    match FLOW_TABLE.get_ptr(key) {
        // SAFETY: as above.
        Some(p) => Some(unsafe { (*p).port_memo }),
        // SAFETY: as above.
        None => REV_PENDING
            .get_ptr(key)
            .map(|p| unsafe { (*p).row.port_memo }),
    }
}

/// Persists a remap decision next to the reverse row it belongs to: in
/// `FLOW_TABLE` if that row is already confirmed, else in `REV_PENDING`, from
/// where `promote_reverse_row` moves it along with the row. `false` means the
/// memo was not stored (a full `FLOW_TABLE` is counted) and the caller drops
/// the packet: a remapped flow without its memo would be mis-NATed.
#[inline(always)]
fn insert_port_memo(rev_key: &FlowKey, memo_key: &FlowKey, backend_src_port: u16) -> bool {
    let memo = FlowValue::from_port_memo(PortMemoValue { backend_src_port });
    if FLOW_TABLE.get_ptr(rev_key).is_some() {
        let stored = FLOW_TABLE.insert(memo_key, &memo, 0).is_ok();
        if !stored {
            count_flow_table_refused();
        }
        stored
    } else {
        let row = PendingReverseValue {
            row: memo,
            synack: SynAck::default(),
        };
        REV_PENDING.insert(memo_key, &row, 0).is_ok()
    }
}

/// Moves a confirmed pending `Reverse` row, and the pending `PortMemo` row of
/// a remapped flow, into `FLOW_TABLE`, all or nothing
/// (`beep_common::promote_reverse_pair`). `false`: `FLOW_TABLE` was full; the
/// refusal is counted, the pending rows stay for the retransmit to retry, and
/// the caller drops the packet. Inlined: a real call would stack its frame on
/// `geneve_ingress`'s and exceed the 512-byte BPF stack.
#[inline(always)]
fn promote_reverse_row(key: &FlowKey, row: &RevFlowValue) -> bool {
    // The memo shares the reverse key's client, pod, target port and protocol,
    // keyed on the flow's original client port.
    let remapped = key[32..34] != row.original_client_port.to_ne_bytes();
    let mut memo_key = *key;
    memo_key[32..34].copy_from_slice(&row.original_client_port.to_ne_bytes());
    memo_key[TCP_FLOW_KEY_LEN] = FlowDirection::PortMemo as u8;
    let value = FlowValue::from_reverse(*row);
    let promoted = promote_reverse_pair(
        remapped,
        || FLOW_TABLE.insert(key, &value, 0).is_ok(),
        || match REV_PENDING.get_ptr(&memo_key) {
            // SAFETY: a non-null pointer to a whole map element, passed
            // straight to the update helper.
            Some(p) => FLOW_TABLE
                .insert(&memo_key, unsafe { &(*p).row }, 0)
                .is_ok(),
            None => true,
        },
        || {
            let _ = FLOW_TABLE.remove(key);
        },
    );
    if !promoted {
        count_flow_table_refused();
        return false;
    }
    let _ = REV_PENDING.remove(key);
    if remapped {
        let _ = REV_PENDING.remove(&memo_key);
    }
    true
}

#[inline(always)]
fn is_node_allowed(addr: [u8; 16]) -> bool {
    NODE_ALLOW.get_ptr(&addr).is_some()
}

#[inline(always)]
fn is_pod_target(addr: [u8; 16]) -> bool {
    POD_TARGETS.get_ptr(&addr).is_some()
}

#[inline(always)]
fn flow_table_insert(key: FlowKey, value: FlowValue) -> Result<(), i32> {
    FLOW_TABLE.insert(&key, &value, 0)
}

/// Stores `flags` into an existing `Forward` or `Reverse` row in place (they
/// share the offset). Never allocates, so a full table cannot refuse it.
#[inline(always)]
fn flow_table_set_flags(key: &FlowKey, flags: u16) {
    if let Some(p) = FLOW_TABLE.get_ptr_mut(key) {
        // SAFETY: `get_ptr_mut` yields a non-null pointer to a whole element;
        // `flags` is an aligned `u16` the arms agree on
        // (`FlowValue::flags`'s layout asserts).
        unsafe { (*p).forward.flags = flags };
    }
}

/// The controller's current idle-GC parities (`Config::udp_parity`/
/// `tcp_parity`); both false if `CONFIG` cannot be read.
#[inline(always)]
fn gc_parity() -> GcParity {
    match CONFIG.get(0) {
        Some(c) => GcParity {
            udp: c.udp_parity != 0,
            tcp: c.tcp_parity != 0,
        },
        None => GcParity::default(),
    }
}

/// Refreshes the parity/FIN/closed flags of a matched forward row; rows are
/// never deleted here. The caller still forwards the current packet from its
/// own copy of `value`. A `flags`-only in-place store (`flow_table_set_flags`),
/// not a whole-value `insert`: a refresh must never need a free slot. A lost
/// race with another writer of the same row costs at most one early parity
/// refresh or a missed FIN bit, never a wrong forwarding decision.
#[inline(always)]
fn touch_forward_row(
    key: FlowKey,
    value: ForwardFlowValue,
    proto: u8,
    tcp_flags: u8,
    side: FlowSide,
) {
    match flow_step(Some(value.flags), proto, tcp_flags, side, gc_parity()) {
        FlowStep::Keep | FlowStep::Skip => {}
        FlowStep::Write(flags) => flow_table_set_flags(&key, flags),
    }
}

/// Moves a confirmed pending forward pin into `FLOW_TABLE` and drops the
/// pending copy. `None`: `FLOW_TABLE` is full; the refusal is counted, the
/// pending copy stays for the retransmit to retry, and the caller drops the
/// packet. Called only for a non-RST packet, so the row is never skipped.
#[inline(always)]
fn promote_forward(
    fwd_key: FlowKey,
    flow_key: TcpFlowKey,
    mut value: ForwardFlowValue,
    proto: u8,
    tcp_flags: u8,
    side: FlowSide,
) -> Option<ForwardFlowValue> {
    if let FlowStep::Write(flags) = flow_step(None, proto, tcp_flags, side, gc_parity()) {
        value.flags = flags;
    }
    if flow_table_insert(fwd_key, FlowValue::from_forward(value)).is_err() {
        count_flow_table_refused();
        return None;
    }
    count_slot(FLOW_TABLE_NEW_FLOW_SLOT);
    let _ = FWD_PENDING.remove(&flow_key);
    Some(value)
}

/// The `TCP` flags byte of the packet at `l4_off`; `0` for any other
/// protocol, whose bytes there are payload.
#[inline(always)]
fn tcp_flags_direct(ctx: &TcContext, proto: u8, l4_off: usize) -> Option<u8> {
    if proto == IPPROTO_TCP {
        ctx.load::<u8>(l4_off + 13).ok()
    } else {
        Some(0)
    }
}

#[inline(always)]
fn uplink_config_get(ifindex: u32) -> Option<UplinkConfig> {
    // SAFETY: as `flow_table_get_forward`.
    UPLINK_CONFIG.get_ptr(&ifindex).map(|p| unsafe { *p })
}

#[inline(always)]
fn count_slot(slot: u32) {
    if let Some(counter) = FRONT_MISSES.get_ptr_mut(slot) {
        // SAFETY: `FRONT_MISSES` is a `PerCpuArray`, so the slot is private
        // to this CPU and the non-atomic increment cannot race.
        unsafe { *counter += 1 };
    }
}

#[inline(always)]
fn count_front_miss() {
    count_slot(FRONT_MISS_SLOT);
}

#[inline(never)]
fn count_flow_table_refused() {
    count_slot(FLOW_TABLE_FULL_REFUSED_SLOT);
}

/// Ingress backend for one packet of a front: the flow's existing pin
/// (`FLOW_TABLE` forward, else `FWD_PENDING`) if any, else a seeded hash over
/// the front's endpoints, pinned into `FWD_PENDING` only (a new flow never
/// writes `FLOW_TABLE`; see `forward_admission`). `Err` is the verdict to
/// return instead of tunnelling.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn ingress_backend(
    front: LbFrontKey,
    client_ip: [u8; 16],
    client_port: u16,
    flow_key: TcpFlowKey,
    fwd_key: FlowKey,
    ingress_ifindex: u32,
    tcp_flags: u8,
    tcp_ack: u32,
) -> Result<(LbFrontBackend, u16), i32> {
    let Some(meta) = front_meta_get(front) else {
        return Err(TC_ACT_OK);
    };
    let Some(seed) = CONFIG.get(0).map(|c| c.flow_hash_seed) else {
        return Err(TC_ACT_OK);
    };
    let established = flow_table_get_forward(fwd_key);
    if let Some(value) = established {
        touch_forward_row(fwd_key, value, front.proto, tcp_flags, FlowSide::Client);
    }
    let pending_row = if established.is_some() {
        None
    } else {
        fwd_pending_get(flow_key)
    };
    let pending = pending_row.map(|p| p.flow);
    // Only a flow with no pin is new; an admitted flow keeps going after its
    // range is tightened, until its rows expire.
    if established.is_none()
        && pending.is_none()
        && !source_admitted(meta.flags, || client_in_source_ranges(front, client_ip))
    {
        return Err(TC_ACT_SHOT);
    }
    if let Some(row) = pending_row {
        if let PendingStep::Promote =
            pending_client_step(front.proto, tcp_flags, tcp_ack, row.synack)
        {
            if promote_forward(
                fwd_key,
                flow_key,
                row.flow,
                front.proto,
                tcp_flags,
                FlowSide::Client,
            )
            .is_none()
            {
                return Err(TC_ACT_SHOT);
            }
        }
    }
    let steer = ingress_steer(
        meta,
        established,
        pending,
        front_flow_hash(seed, client_ip, client_port, &front, &meta),
        front,
        front_endpoints_get,
    );
    match steer {
        IngressSteer::Forward {
            backend,
            target_port,
        } => {
            if let ForwardAdmission::MintPending = forward_admission(established.is_some()) {
                let admitted = ForwardFlowValue {
                    backend,
                    ingress_ifindex,
                    target_port,
                    flags: 0,
                };
                if let FwdPendingPin::Insert(candidate) =
                    fwd_pending_affinity_pin(pending, admitted)
                {
                    let row = PendingForwardValue {
                        flow: candidate,
                        synack: SynAck::default(),
                    };
                    if FWD_PENDING.insert(&flow_key, &row, 0).is_err() {
                        return Err(TC_ACT_OK);
                    }
                }
            }
            Ok((backend, target_port))
        }
        IngressSteer::Drop => {
            count_front_miss();
            Err(TC_ACT_SHOT)
        }
    }
}

/// The program's `__sk_buff` context for plain field reads. Callers read the
/// field immediately; no reference is held across a helper that rewrites the
/// skb.
#[inline(always)]
fn skb_ctx(ctx: &TcContext) -> &__sk_buff {
    // SAFETY: `ctx.as_ptr()` is the program's live, non-null `__sk_buff`
    // context for the whole invocation.
    unsafe { &*ctx.as_ptr().cast() }
}

/// Host-specific runtime config the loader fills in after attach (an
/// ifindex isn't known until then). Single entry, `Config` (`beep_common`).
/// `geneve_ingress`'s parsing keeps using the compile-time `ETH_HLEN`
/// unconditionally -- `geneve0` is always a real (Ethernet-framed) netdev
/// regardless of what the uplink is.
#[map]
static CONFIG: Array<Config> = Array::with_max_entries(1, 0);

/// Per-uplink admission + L2 header length, keyed by ifindex
/// (`beep_common::UplinkConfig`) -- `try_uplink_ingress`'s hit-is-admission
/// gate for multi-uplink client traffic
/// (`docs/decisions/servicelb-multi-symmetric-uplink.md`). One entry per
/// configured `--uplink-iface`, written once by the loader at load time.
/// Bounded to a realistic per-node uplink count, not a raw-ifindex-sized
/// array -- ifindex values the host assigns aren't guaranteed contiguous.
/// Map name kept at 13 bytes: BPF_OBJ_NAME_LEN is 16 incl. NUL, and a
/// 17-char map name has been confirmed to truncate silently in `bpftool`.
#[map]
static UPLINK_CONFIG: HashMap<u32, UplinkConfig> = HashMap::with_max_entries(8, 0);

/// `TcContext::load`'s underlying helper (`bpf_skb_load_bytes`) is a
/// per-field helper call; `try_uplink_ingress`/`try_uplink_egress_return`
/// see every packet crossing the node's uplink, not just beep's, and pay
/// that cost on each header field before either hook can even reject
/// non-beep traffic. `ctx.data()`/`ctx.data_end()` expose the skb's linear
/// head directly, so a single bounds check against `data_end` is enough for
/// the verifier to accept a raw pointer read in its place. Linear-head-only
/// (no `bpf_skb_pull_data`), which is what both callers' headers are in
/// practice. Same raw-wire-token semantics as `TcContext::load` (module
/// doc): an unaligned copy of the bytes as they sit on the wire, no
/// byte-swap.
///
/// `offset` must be a compile-time constant at every call site, and NEVER
/// literally 0 -- confirmed against a live 6.8 kernel. A register-sourced
/// offset (even one the verifier can prove is a single exact value via
/// branch narrowing or a bitmask) never gets the bounds check's safe-range
/// credit; `try_uplink_ingress`/`try_uplink_egress_return` dispatch on a
/// const generic for exactly this reason (their doc comments). A literal
/// `0` offset fails too, for a different reason: `start + 0` optimizes away
/// the add entirely, so the pointer being checked is byte-for-byte the same
/// register `ctx.data()` produced, and that specific case never gets the
/// same credit a nonzero literal offset does either. Both are read as
/// "the verifier only credits a packet pointer that carries a nonzero
/// constant delta from `ctx.data()`" -- callers needing offset 0 must use
/// `TcContext::load` instead.
#[inline(always)]
fn load_direct<T: AnyBitPattern>(ctx: &TcContext, offset: usize) -> Option<T> {
    let start = ctx.data();
    let end = ctx.data_end();
    if start + offset + core::mem::size_of::<T>() > end {
        return None;
    }
    // SAFETY: the bounds check above keeps `size_of::<T>()` bytes from
    // `start + offset` inside the linear head, `read_unaligned` needs no
    // alignment, and `T: AnyBitPattern` makes any wire bytes a valid `T`.
    Some(unsafe { core::ptr::read_unaligned((start + offset) as *const T) })
}

/// Types `load_direct` may read straight off the wire.
///
/// # Safety
/// Every bit pattern of `Self` must be a valid value.
unsafe trait AnyBitPattern: Copy {}

macro_rules! any_bit_pattern {
    ($($t:ty),+) => {
        $(
            // SAFETY: plain integer, every bit pattern is valid.
            unsafe impl AnyBitPattern for $t {}
        )+
    };
}
any_bit_pattern!(u8, u16, u32);

// SAFETY: an array of `u8` has no invalid bit patterns.
unsafe impl<const N: usize> AnyBitPattern for [u8; N] {}

/// Sets `tkey`'s Geneve tunnel remote from a `beep_common`-shaped dual-
/// stack node address (`LbFrontBackend::backend_node_ip`/
/// `RevFlowValue::ingress_node_ip`), returning the `flags`
/// `bpf_skb_set_tunnel_key` must be called with. A v4-mapped address goes
/// into `remote_ipv4` in the kernel's host-native convention (module doc,
/// confirmed empirically against a live kernel). A genuine v6 address has
/// no such host/wire distinction -- an IPv6 address's wire representation
/// IS its octets, there's no separate "host-order integer" form the way a
/// v4 address's `u32` has -- so its own bytes go into `remote_ipv6` as-is
/// (reinterpreted per 4-byte word, no swap) and `BPF_F_TUNINFO_IPV6` is set.
/// UNLIKE `remote_ipv4`'s convention, the v6 arm is reasoned from
/// `net/core/filter.c`'s `bpf_skb_set_tunnel_key` (its v6 arm does a raw
/// `struct in6_addr` memcpy with no host<->network conversion, unlike the
/// v4 arm's explicit `cpu_to_be32`) rather than confirmed against a live
/// kernel -- no v6-underlay rig exists yet to confirm it against.
#[inline(always)]
fn set_tunnel_remote(tkey: &mut bpf_tunnel_key, node_ip: &[u8; 16]) -> u64 {
    match unmap_ipv4(node_ip) {
        Some(v4) => {
            tkey.__bindgen_anon_1.remote_ipv4 = v4;
            0
        }
        None => {
            let mut words = [0u32; 4];
            for (i, word) in words.iter_mut().enumerate() {
                *word = u32::from_ne_bytes(node_ip[i * 4..i * 4 + 4].try_into().unwrap());
            }
            tkey.__bindgen_anon_1.remote_ipv6 = words;
            BPF_F_TUNINFO_IPV6 as u64
        }
    }
}

// The kernel reads and writes `bpf_tunnel_key` as raw bytes, so every byte of
// the zeroed key must be initialised; that holds only while the struct has no
// padding (4 + 16 + 1 + 1 + 2 + 4 + 16) and each union literal below uses its
// largest arm.
const _: () = assert!(core::mem::size_of::<bpf_tunnel_key>() == 44);

#[inline(always)]
fn zeroed_tunnel_key() -> bpf_tunnel_key {
    bpf_tunnel_key {
        tunnel_id: 0,
        __bindgen_anon_1: bpf_tunnel_key__bindgen_ty_1 {
            remote_ipv6: [0; 4],
        },
        tunnel_tos: 0,
        tunnel_ttl: 0,
        __bindgen_anon_2: bpf_tunnel_key__bindgen_ty_2 { tunnel_ext: 0 },
        tunnel_label: 0,
        __bindgen_anon_3: bpf_tunnel_key__bindgen_ty_3 { local_ipv6: [0; 4] },
    }
}

/// GET-side counterpart of `set_tunnel_remote`: `bpf_skb_get_tunnel_key`
/// errors outright (`-EPROTO`, `net/core/filter.c`) when its `flags`
/// argument doesn't match the tunnel's actual family, so a single flags=0
/// call -- the only kind `geneve_ingress` ever made before this -- silently
/// drops every packet on a v6 underlay instead of just mis-attesting it.
/// Tries v4 (flags=0) first: the exact call every existing v4-underlay
/// deployment already makes, completely unaffected by this fallback, since
/// it only ever fires once that first call has already failed. Returns
/// which arm succeeded alongside `tkey` so callers can pick the matching
/// union field (`tunnel_remote` below).
#[inline(always)]
fn get_tunnel_key(ctx: &TcContext) -> Option<(bpf_tunnel_key, bool)> {
    let mut tkey = zeroed_tunnel_key();
    let size = core::mem::size_of::<bpf_tunnel_key>() as u32;
    // SAFETY: `ctx.as_ptr()` is the live skb; `tkey` is a stack local of
    // exactly `size` bytes.
    if unsafe { bpf_skb_get_tunnel_key(ctx.as_ptr().cast(), &mut tkey, size, 0) } == 0 {
        return Some((tkey, false));
    }
    // SAFETY: as above.
    if unsafe {
        bpf_skb_get_tunnel_key(
            ctx.as_ptr().cast(),
            &mut tkey,
            size,
            BPF_F_TUNINFO_IPV6 as u64,
        )
    } == 0
    {
        return Some((tkey, true));
    }
    None
}

/// The union-read every peer-attestation/`ingress_node_ip` site below needs
/// instead of reaching into `tkey.__bindgen_anon_1.remote_ipv4` directly --
/// `used_ipv6` (from `get_tunnel_key`) says which arm is actually valid;
/// the decision itself is `beep_common::tunnel_remote_addr`, unit-tested
/// there without a live kernel.
#[inline(always)]
fn tunnel_remote(tkey: &bpf_tunnel_key, used_ipv6: bool) -> [u8; 16] {
    // SAFETY: both arms are plain integer data, so reading either is valid;
    // `tunnel_remote_addr` picks the arm the kernel actually filled.
    let (v4, v6) = unsafe {
        (
            tkey.__bindgen_anon_1.remote_ipv4,
            tkey.__bindgen_anon_1.remote_ipv6,
        )
    };
    tunnel_remote_addr(used_ipv6, v4, v6)
}

/// Stamps Geneve metadata (remote, VNI, option bytes) on the skb and redirects
/// it to `geneve0`; the verdict to return. `l3_ethertype` is non-zero for an
/// L3-only (WireGuard) uplink, which never gave this skb a MAC header, but
/// geneve0 is always Ethernet-type: dev_queue_xmit's redirect path drops
/// any skb with mac_len==0 targeting an Ethernet device (confirmed via a
/// live kfree_skb trace, __bpf_redirect, reason NOT_SPECIFIED).
/// bpf_skb_change_head resets both mac_header and mac_len, satisfying
/// that contract; the zeroed 14 bytes it inserts become the Geneve
/// inner frame's L2 header, which decap's hard-coded ETH_HLEN skip
/// already expects (see try_geneve_decap_forward/_return). The inserted
/// bytes are otherwise zero, so the EtherType field must be stamped
/// explicitly -- decap's own EtherType check (unconditional, since
/// geneve0's inner frame is always "real" Ethernet from its point of
/// view) would otherwise silently no-op on a live-captured all-zero
/// EtherType (confirmed via a raw packet capture on the peer's wg0).
///
/// `opt`'s length is const so the option helper's size argument stays a
/// compile-time constant for the verifier. Helper-call order matters:
/// `change_head` invalidates packet pointers, so nothing reads the packet
/// after it except the const-offset `ctx.store`.
///
/// `l3_ethertype` is a `NO_L3_ETHERTYPE` sentinel, not an `Option`: the
/// `Option<u16>` parameter cost ~1.2 KB across the inlined sites. The
/// `Option<i32>` return (always `Some`) is kept because the verifier rejects
/// the plain `i32` shape ("R8 pointer arithmetic with <<= operator
/// prohibited").
#[inline(always)]
fn redirect_to_geneve<const N: usize>(
    ctx: &TcContext,
    geneve_ifindex: u32,
    remote: &[u8; 16],
    vni: u32,
    mut opt: [u8; N],
    l3_ethertype: u16,
) -> Option<i32> {
    let mut tkey = zeroed_tunnel_key();
    let tkey_flags = set_tunnel_remote(&mut tkey, remote);
    tkey.tunnel_id = vni;
    tkey.tunnel_ttl = 64;
    // SAFETY: `ctx.as_ptr()` is the live skb of this program invocation;
    // `tkey` is a stack local of exactly the `size_of` passed.
    if unsafe {
        bpf_skb_set_tunnel_key(
            ctx.as_ptr().cast(),
            &mut tkey,
            core::mem::size_of::<bpf_tunnel_key>() as u32,
            tkey_flags,
        )
    } != 0
    {
        return Some(TC_ACT_SHOT);
    }

    // SAFETY: `ctx.as_ptr()` is the live skb; `opt` is a stack array of
    // exactly `opt.len()` bytes.
    if unsafe {
        bpf_skb_set_tunnel_opt(
            ctx.as_ptr().cast(),
            opt.as_mut_ptr().cast(),
            opt.len() as u32,
        )
    } != 0
    {
        return Some(TC_ACT_SHOT);
    }

    if l3_ethertype != NO_L3_ETHERTYPE {
        let ethertype = l3_ethertype;
        // SAFETY: `ctx.as_ptr()` is the live skb; no argument is a pointer.
        if unsafe { bpf_skb_change_head(ctx.as_ptr().cast(), ETH_HLEN as u32, 0) } != 0 {
            return Some(TC_ACT_SHOT);
        }
        // `ethertype` is a stack local, not a const reference: referencing
        // the const promotes it into a shared `.rodata` allocation, which
        // bpftool's map-discovery walk (and the CI memory-smoke gate) counts
        // as a 9th "map".
        if ctx.store(12, &ethertype, 0).is_err() {
            return Some(TC_ACT_SHOT);
        }
    }

    // SAFETY: no pointer arguments.
    if unsafe { bpf_redirect(geneve_ifindex, 0) } as i32 != TC_ACT_REDIRECT {
        return Some(TC_ACT_SHOT);
    }
    Some(TC_ACT_REDIRECT)
}

/// Hook 1: ingress classifier on the physical uplink, every node (forward
/// leg). Classifies LB-front-IP:PORT traffic, stamps Geneve metadata, redirects to
/// `geneve0`. Everything else passes through untouched -- this hook sees
/// all uplink traffic, not just beep's.
#[classifier]
pub fn uplink_ingress(ctx: TcContext) -> i32 {
    try_uplink_ingress(&ctx).unwrap_or(TC_ACT_OK)
}

fn try_uplink_ingress(ctx: &TcContext) -> Option<i32> {
    // A plain `__sk_buff` context-struct field read, not packet-data access
    // -- not subject to `load_direct`'s compile-time-offset constraint
    // below, and confirmed verifier-clean against a live kernel. At this
    // hook the packet's ingress ifindex IS the physical uplink it just
    // arrived on (this classifier is attached directly to that device's
    // ingress, before any redirect).
    let ingress_ifindex = skb_ctx(ctx).ingress_ifindex;
    // A per-uplink map hit is simultaneously admission (this ifindex is a
    // configured `--uplink-iface`) and the L2 header length to parse with --
    // a miss means an unconfigured interface, passed through untouched like
    // any other non-beep traffic
    // (`docs/decisions/servicelb-multi-symmetric-uplink.md`). The uplink can
    // be a real NIC/veth (14-byte Ethernet header) or an L3-only overlay
    // like WireGuard (no L2 header at all) -- resolved once by the loader
    // (`UplinkConfig`'s doc comment) since this no_std program has no
    // syscall of its own to tell the two apart.
    let l2_hlen = uplink_config_get(ingress_ifindex)?.l2_hlen as usize;
    // Dispatch on a const generic rather than threading `l2_hlen` through as
    // a runtime header-relative offset: this kernel's verifier never
    // re-establishes a packet pointer's safe range after a bounds check once
    // a register-sourced value has gone into the pointer arithmetic, even
    // when that register is provably a single constant (confirmed
    // empirically -- narrowing the value via an equality branch, and via a
    // bitmask, both still left `load_direct`'s read rejected as "offset is
    // outside of the packet"). Every `load_direct` offset in
    // `try_uplink_ingress_headers` needs to fold to a literal at compile
    // time, which only a const generic guarantees.
    let flow = match l2_hlen {
        0 => try_uplink_ingress_headers::<0>(ctx),
        ETH_HLEN => try_uplink_ingress_headers::<ETH_HLEN>(ctx),
        _ => None,
    };
    // The steering/encap tail takes only register/stack values (no packet
    // pointers), so it is inlined once here instead of once per
    // family x L2 parse variant.
    match flow {
        Some(flow) if flow.first_fragment => Some(if front_meta_get(flow.front).is_some() {
            TC_ACT_SHOT
        } else {
            TC_ACT_OK
        }),
        Some(flow) => uplink_ingress_encap(ctx, ingress_ifindex, flow, l2_hlen == 0),
        None => Some(TC_ACT_OK),
    }
}

/// What the per-family parse hands the shared steering/encap tail.
#[derive(Clone, Copy)]
struct IngressFlow {
    front: LbFrontKey,
    client_ip: [u8; 16],
    client_port: u16,
    ethertype: u16,
    tcp_flags: u8,
    /// TCP acknowledgement number, host order; 0 for UDP.
    tcp_ack: u32,
    /// IPv4 first fragment: its ports are valid, but a fragmented datagram is
    /// never steered, so the flow is only used to recognise a front.
    first_fragment: bool,
}

/// Steers `flow` to a backend and Geneve-encapsulates toward it. `l3_only`
/// uplinks (no MAC header) get a synthesized one stamped with
/// `flow.ethertype`.
#[inline(always)]
fn uplink_ingress_encap(
    ctx: &TcContext,
    ingress_ifindex: u32,
    flow: IngressFlow,
    l3_only: bool,
) -> Option<i32> {
    let key = flow.front;
    let flow_key = encode_tcp_flow_key(
        flow.client_ip,
        flow.client_port,
        key.front_ip,
        key.front_port,
        key.proto,
    );
    let fwd_key = encode_flow_key(
        flow.client_ip,
        flow.client_port,
        key.front_ip,
        key.front_port,
        key.proto,
        FlowDirection::Forward,
    );
    let (backend, target_port) = match ingress_backend(
        key,
        flow.client_ip,
        flow.client_port,
        flow_key,
        fwd_key,
        ingress_ifindex,
        flow.tcp_flags,
        flow.tcp_ack,
    ) {
        Ok(chosen) => chosen,
        Err(verdict) => return Some(verdict),
    };

    let geneve_ifindex = CONFIG.get(0)?.geneve_ifindex;

    redirect_to_geneve(
        ctx,
        geneve_ifindex,
        &backend.backend_node_ip,
        VNI_FWD,
        encode_pod_id_option(&backend.pod_ip, target_port),
        if l3_only {
            flow.ethertype
        } else {
            NO_L3_ETHERTYPE
        },
    )
}

/// Dispatches on the inner packet's own address family before parsing any
/// family-specific header field -- an Ethernet-framed uplink has an
/// EtherType to read (offset 12); an L3-only uplink (L2_HLEN==0) has none,
/// so the IP-version nibble at offset 0 is the only signal. Two siblings,
/// not one runtime-branched body: `load_direct`'s offsets must be compile-
/// time literals (its own doc comment), and v4/v6 header layouts differ in
/// both width and field offsets.
#[inline(always)]
fn try_uplink_ingress_headers<const L2_HLEN: usize>(ctx: &TcContext) -> Option<IngressFlow> {
    if L2_HLEN == ETH_HLEN {
        match load_direct::<u16>(ctx, 12)? {
            ETH_P_IPV4 => try_uplink_ingress_headers_v4::<L2_HLEN>(ctx),
            ETH_P_IPV6 => try_uplink_ingress_headers_v6::<L2_HLEN>(ctx),
            _ => None,
        }
    } else {
        let ver: u8 = ctx.load(0).ok()?;
        match ver >> 4 {
            4 => try_uplink_ingress_headers_v4::<L2_HLEN>(ctx),
            6 => try_uplink_ingress_headers_v6::<L2_HLEN>(ctx),
            _ => None,
        }
    }
}

#[inline(always)]
fn try_uplink_ingress_headers_v4<const L2_HLEN: usize>(ctx: &TcContext) -> Option<IngressFlow> {
    // `load_direct`'s doc comment: offset 0 (the L3-only/WireGuard branch,
    // L2_HLEN==0) can't go through it, so this one field on that branch
    // stays on the helper call; every other read on both branches has a
    // nonzero literal offset and gets direct access.
    let ver_ihl: u8 = if L2_HLEN == 0 {
        ctx.load(0).ok()?
    } else {
        load_direct(ctx, L2_HLEN)?
    };
    if ver_ihl >> 4 != 4 || ver_ihl & 0x0f != 5 {
        return None;
    }
    let ip_proto = L2_HLEN + 9;
    let ip_src = L2_HLEN + 12;
    let ip_dst = L2_HLEN + 16;
    let l4_off = L2_HLEN + IP_HLEN;
    let l4_sport = l4_off;
    let l4_dport = l4_off + 2;

    let proto: u8 = load_direct(ctx, ip_proto)?;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return None;
    }
    let frag = ipv4_fragment(u16::from_be(load_direct(ctx, L2_HLEN + 6)?));
    if frag == Ipv4Fragment::NonFirst {
        return None;
    }

    let dst_ip: u32 = load_direct(ctx, ip_dst)?;
    let dst_port: u16 = load_direct(ctx, l4_dport)?;
    let src_ip: u32 = load_direct(ctx, ip_src)?;
    let src_port: u16 = load_direct(ctx, l4_sport)?;
    let tcp_flags: u8 = if proto == IPPROTO_TCP {
        load_direct(ctx, l4_off + 13)?
    } else {
        0
    };
    let tcp_ack: u32 = if proto == IPPROTO_TCP {
        u32::from_be(load_direct(ctx, l4_off + 8)?)
    } else {
        0
    };
    Some(IngressFlow {
        front: LbFrontKey {
            front_ip: ipv4_mapped_v6(dst_ip),
            front_port: dst_port,
            proto,
            _pad: 0,
        },
        client_ip: ipv4_mapped_v6(src_ip),
        client_port: src_port,
        ethertype: ETH_P_IPV4,
        tcp_flags,
        tcp_ack,
        first_fragment: frag == Ipv4Fragment::First,
    })
}

/// IPv6 sibling of `try_uplink_ingress_headers_v4` -- same steps, IPv6
/// header shape (module doc): a 16-byte address at a different offset, no
/// IHL/options check (v6's base header is always exactly `IP6_HLEN`), Next
/// Header instead of Protocol. `front_ip_v6`/`client_ip_v6` need no
/// `ipv4_mapped_v6` embedding -- a genuine v6 address's own octets already
/// are the dual-stack `[u8; 16]` shape every map below keys on.
#[inline(always)]
fn try_uplink_ingress_headers_v6<const L2_HLEN: usize>(ctx: &TcContext) -> Option<IngressFlow> {
    let ver: u8 = if L2_HLEN == 0 {
        ctx.load(0).ok()?
    } else {
        load_direct(ctx, L2_HLEN)?
    };
    if ver >> 4 != 6 {
        return None;
    }
    let ip6_next_hdr = L2_HLEN + 6;
    let ip6_src = L2_HLEN + 8;
    let ip6_dst = L2_HLEN + 24;
    let l4_off = L2_HLEN + IP6_HLEN;
    let l4_sport = l4_off;
    let l4_dport = l4_off + 2;

    let proto: u8 = load_direct(ctx, ip6_next_hdr)?;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return None;
    }

    let front_ip_v6: [u8; 16] = load_direct(ctx, ip6_dst)?;
    let dst_port: u16 = load_direct(ctx, l4_dport)?;
    let client_ip_v6: [u8; 16] = load_direct(ctx, ip6_src)?;
    let src_port: u16 = load_direct(ctx, l4_sport)?;
    let tcp_flags: u8 = if proto == IPPROTO_TCP {
        load_direct(ctx, l4_off + 13)?
    } else {
        0
    };
    let tcp_ack: u32 = if proto == IPPROTO_TCP {
        u32::from_be(load_direct(ctx, l4_off + 8)?)
    } else {
        0
    };
    Some(IngressFlow {
        front: LbFrontKey {
            front_ip: front_ip_v6,
            front_port: dst_port,
            proto,
            _pad: 0,
        },
        client_ip: client_ip_v6,
        client_port: src_port,
        ethertype: ETH_P_IPV6,
        tcp_flags,
        tcp_ack,
        first_fragment: false,
    })
}

/// Hook 2+4 merged: ingress classifier on `geneve0`, dispatched by the
/// stamped VNI into the backend's forward-decap role or the ingress node's
/// return-decap role. A node that is both roles at once is exactly the case
/// Phase 1's review flagged: two `TC_ACT_OK`-terminal TCX programs on the
/// same ingress chain permanently shadow one another once either carries
/// real logic. Merging into one program keyed on the flow (here, the VNI)
/// removes the ambiguity outright instead of ordering it away with
/// `TC_ACT_UNSPEC` hand-off, which would still depend on attach order.
///
/// `try_geneve_decap_forward`/`_return` are `#[inline(always)]`, not
/// `#[inline(never)]`: the bpf-linker/LLVM combination in this toolchain
/// miscompiles a real (non-inlined) BPF-to-BPF call whose callee returns
/// `Option<i32>` -- the caller reads the discriminant back out of a
/// scratch argument register (R2) instead of the return register (R0),
/// which the verifier correctly rejects as a read of an uninitialized,
/// call-clobbered register (confirmed on a live kernel: `bpf_link_create`
/// EPERM, verifier trace pinpoints `R2 !read_ok` immediately after the
/// call instruction). Since each of these helpers has exactly one call
/// site, forcing inlining has no downside and sidesteps the bug entirely.
#[classifier]
pub fn geneve_ingress(ctx: TcContext) -> i32 {
    let (tkey, used_ipv6) = match get_tunnel_key(&ctx) {
        Some(result) => result,
        None => return TC_ACT_OK,
    };

    match geneve_vni_class(tkey.tunnel_id) {
        GeneveVniClass::Forward => {
            try_geneve_decap_forward(&ctx, &tkey, used_ipv6).unwrap_or(TC_ACT_SHOT)
        }
        GeneveVniClass::Return => {
            try_geneve_decap_return(&ctx, &tkey, used_ipv6).unwrap_or(TC_ACT_SHOT)
        }
        GeneveVniClass::Drop => TC_ACT_SHOT,
    }
}

/// Records (or refreshes, or marks closed) the backend node's reverse row for
/// a client->pod packet. The row can legitimately change under the SAME key
/// (e.g. the ingress node for the flow changes), so a write is skipped only
/// when it would be a byte-for-byte no-op. A live row held by a different
/// `(front, original port)` identity is never taken from under its owner; a
/// closed one is replaced.
///
/// A row not yet in `FLOW_TABLE` lives in `REV_PENDING` and moves to
/// `FLOW_TABLE` on the client ACK of the pod's recorded SYN-ACK
/// (`pending_client_step`); a new row is only ever created pending. Returns
/// `false` when `FLOW_TABLE` refused the packet's write (counted); the caller
/// drops the packet and the pending row stays for the retransmit.
#[inline(always)]
fn commit_reverse_row(
    ctx: &TcContext,
    l4_off: usize,
    rev_key: &FlowKey,
    mut rev_value: RevFlowValue,
    proto: u8,
    tcp_flags: u8,
) -> Option<bool> {
    // Rows are read in place through the map-value pointers: copies of the
    // 40-byte row (and the 48-byte pending value) on top of this function's
    // other locals exceed the 512-byte BPF stack. No map write happens before
    // the last read through them.
    let in_table = FLOW_TABLE.get_ptr_mut(rev_key);
    let in_pending = if in_table.is_none() {
        REV_PENDING.get_ptr(rev_key)
    } else {
        None
    };
    // `get_ptr` pointers are non-null and point at a whole map element; the
    // `reverse` arm is the one a `Reverse`-tagged key holds, and any bit
    // pattern is a valid `RevFlowValue`.
    let stored: Option<*const RevFlowValue> = match (in_table, in_pending) {
        // SAFETY: as above.
        (Some(p), _) => Some(unsafe { core::ptr::addr_of!((*p).reverse) }),
        // SAFETY: as above.
        (None, Some(p)) => Some(unsafe { core::ptr::addr_of!((*p).row.reverse) }),
        (None, None) => None,
    };
    let mine = match stored {
        Some(p) => {
            // SAFETY: as above.
            let v = unsafe { &*p };
            if occupant_conflicts(
                Some(((v.front_ip, v.front_port), v.original_client_port)),
                (rev_value.front_ip, rev_value.front_port),
                rev_value.original_client_port,
            ) {
                None
            } else {
                Some(v.flags)
            }
        }
        None => None,
    };
    let mine_flags = mine.unwrap_or(0);
    let step = flow_step_flags(
        mine.is_some(),
        mine_flags,
        proto,
        tcp_flags,
        FlowSide::Client,
        gc_parity(),
    );
    if let FlowStep::Skip = step {
        return Some(true);
    }
    rev_value.flags = match step {
        FlowStep::Write(flags) => flags,
        _ => mine_flags,
    };
    let unchanged = match stored {
        // SAFETY: as above.
        Some(p) => unsafe { *p == rev_value },
        None => false,
    };
    if let Some(p) = in_table {
        if !unchanged {
            // SAFETY: as above.
            let flags_only = unsafe {
                RevFlowValue {
                    flags: (*p).reverse.flags,
                    ..rev_value
                } == (*p).reverse
            };
            if flags_only {
                // SAFETY: as above; the aligned `flags` store needs no slot.
                unsafe { (*p).reverse.flags = rev_value.flags };
            } else if FLOW_TABLE
                .insert(rev_key, &FlowValue::from_reverse(rev_value), 0)
                .is_err()
            {
                count_flow_table_refused();
                return Some(false);
            }
        }
        return Some(true);
    }
    let synack = match in_pending {
        // SAFETY: as above.
        Some(p) if mine.is_some() => unsafe { (*p).synack },
        _ => SynAck::default(),
    };
    if synack.seq().is_some() {
        let ack = if proto == IPPROTO_TCP {
            u32::from_be(ctx.load(l4_off + 8).ok()?)
        } else {
            0
        };
        if let PendingStep::Promote = pending_client_step(proto, tcp_flags, ack, synack) {
            return Some(promote_reverse_row(rev_key, &rev_value));
        }
    }
    if !unchanged {
        let row = PendingReverseValue {
            row: FlowValue::from_reverse(rev_value),
            synack,
        };
        REV_PENDING.insert(rev_key, &row, 0).ok()?;
    }
    Some(true)
}

/// Backend role (step 4): gate the Geneve option's stamped pod_ip on
/// POD_TARGETS membership -- this node, not a possibly-lagging ingress, is
/// the authoritative consistency point for whether that pod is still one of
/// its own -- read `LB_FRONT_IP:LB_FRONT_PORT` off the still-untouched inner dst
/// BEFORE rewriting anything, record the reverse-flow entry, DNAT dst to
/// `PodIP:TargetPort` (src untouched -- the Pod must see the real client IP
/// at L3), then hand the packet to the normal receive path: `TC_ACT_OK` on
/// an inbound decap leaves the now-foreign-dst'd packet to the kernel's own
/// routing, which is flannel's job from here, not ours.
#[inline(always)]
fn try_geneve_decap_forward(
    ctx: &TcContext,
    tkey: &bpf_tunnel_key,
    used_ipv6: bool,
) -> Option<i32> {
    // Peer-node attestation, checked before anything else this hook does
    // (`beep_common::peer_node_admission`'s doc comment): with rp_filter=0
    // node-wide, the outer tunnel source is the only thing standing between
    // a spoofed decap-forward and delivery. NODE_ALLOW is empty until the
    // controller's Node LIST fully completes (`reconcile::DesiredEntries::
    // node_allow`'s doc comment) -- a strictly cold-start-only, wider window
    // than the pre-existing POD_TARGETS check below alone required; accepted
    // as the cost of not reintroducing a restart-wipe risk on this map.
    let is_known_peer = is_node_allowed(tunnel_remote(tkey, used_ipv6));
    if let PeerNodeAdmission::Drop = peer_node_admission(is_known_peer) {
        return Some(TC_ACT_SHOT);
    }

    // The Geneve option and the POD_TARGETS membership gate it feeds are
    // both family-agnostic (module doc's option-widening: the pod-id TLV is
    // always the full dual-stack `[u8; 16]` shape) -- read and check them
    // once here, before the inner packet's own family is even known, so
    // `_v4`/`_v6` below don't each need their own copy of this block.
    let mut opt = [0u8; POD_ID_OPT_LEN];
    // SAFETY: `ctx.as_ptr()` is the live skb; `opt` is a stack array of
    // exactly `opt.len()` bytes.
    let opt_len = unsafe {
        bpf_skb_get_tunnel_opt(
            ctx.as_ptr().cast(),
            opt.as_mut_ptr().cast(),
            opt.len() as u32,
        )
    };
    // The helper returns the option's actual length: anything but the exact
    // forward-option length (e.g. a pre-widening 20-byte option, zero-padded
    // into `opt`) would yield a bogus target port.
    if opt_len != POD_ID_OPT_LEN as i64 {
        return Some(TC_ACT_SHOT);
    }
    let Some((pod_ip_v6, target_port)) = decode_pod_id_option(&opt) else {
        return Some(TC_ACT_SHOT);
    };

    // Membership gate: this node, not a possibly-lagging ingress, is the
    // authority on whether the stamped pod_ip -- possibly stale under
    // cross-node convergence drift -- is still one of its own pods. Same
    // pod-IP-only POD_TARGETS membership `try_uplink_egress_return` gates
    // its own direction on (`egress_return_admission`'s doc comment).
    let is_local_pod = is_pod_target(pod_ip_v6);
    if let DecapForwardPodAdmission::Drop = decap_forward_pod_admission(is_local_pod) {
        return Some(TC_ACT_SHOT);
    }

    match ctx.load::<u16>(12).ok()? {
        ETH_P_IPV4 => try_geneve_decap_forward_v4(ctx, tkey, used_ipv6, pod_ip_v6, target_port),
        ETH_P_IPV6 => try_geneve_decap_forward_v6(ctx, tkey, used_ipv6, pod_ip_v6, target_port),
        _ => Some(TC_ACT_OK),
    }
}

#[inline(always)]
fn try_geneve_decap_forward_v4(
    ctx: &TcContext,
    tkey: &bpf_tunnel_key,
    used_ipv6: bool,
    pod_ip_v6: [u8; 16],
    target_port: u16,
) -> Option<i32> {
    if ctx.load::<u8>(IP_VER_IHL).ok()? & 0x0f != 5 {
        return Some(TC_ACT_OK);
    }
    let proto: u8 = ctx.load(IP_PROTO).ok()?;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Some(TC_ACT_OK);
    }
    if ipv4_fragment(u16::from_be(ctx.load(IP_FRAG).ok()?)) != Ipv4Fragment::Whole {
        return Some(TC_ACT_SHOT);
    }

    let client_ip: u32 = ctx.load(IP_SRC).ok()?;
    let client_port: u16 = ctx.load(L4_SPORT).ok()?;
    let front_ip: u32 = ctx.load(IP_DST).ok()?; // captured before rewrite
    let front_port: u16 = ctx.load(L4_DPORT).ok()?; // captured before rewrite

    let client_ip_v6 = ipv4_mapped_v6(client_ip);
    let front_ip_v6 = ipv4_mapped_v6(front_ip);
    // Keyed on the flow's natural (real client port, never a remapped one)
    // tuple, so it's the same key on every packet of this flow regardless of
    // whether the flow ends up remapped -- see
    // `beep_common::backend_port_resolution`'s doc comment for why
    // re-deriving the port from `resolve_backend_src_port`'s probe on every
    // packet is unsafe under LRU eviction.
    let port_memo_key = encode_flow_key(
        client_ip_v6,
        client_port,
        pod_ip_v6,
        target_port,
        proto,
        FlowDirection::PortMemo,
    );
    let memoized_port = port_memo_get(&port_memo_key).map(|v| v.backend_src_port);

    let (rev_key, backend_src_port) = match backend_port_resolution(memoized_port) {
        BackendPortResolution::Memoized(port) => (
            encode_flow_key(
                client_ip_v6,
                port,
                pod_ip_v6,
                target_port,
                proto,
                FlowDirection::Reverse,
            ),
            port,
        ),
        BackendPortResolution::Probe => {
            // Decision 3 (`ebpf-lb-dataplane.md`): two Services with different front
            // addresses sharing this backend Pod:targetPort, hit by a client
            // reusing one source port across both, would otherwise write this same
            // reverse key twice. Check whether a DIFFERENT (front, original client
            // port) identity already holds it before trusting the natural key -- a
            // matching identity (or no entry at all) means this is the same flow
            // refreshing, or the first writer. Front alone isn't enough: a distinct
            // flow through this same front whose real source port happens to equal
            // another flow's already-committed synthetic port would otherwise be
            // misread as that flow's own state and clobber its reverse-tagged entry.
            // `RevFlowValue::front_ip` and `resolve_backend_src_port`'s `new_front` are
            // both `[u8; 16]`, so this compares the full dual-stack shape directly --
            // no `unmap_ipv4` round-trip needed (that round-trip used to be required
            // because this probe was `u32`-only; widened once a genuine, non-mapped
            // v6 front became possible to parse at all).
            let mut candidate_key = encode_flow_key(
                client_ip_v6,
                client_port,
                pod_ip_v6,
                target_port,
                proto,
                FlowDirection::Reverse,
            );
            let existing_occupant =
                reverse_row_get(&candidate_key).and_then(|v| reverse_occupant(&v));
            let new_front = (front_ip_v6, front_port);
            // The probe's occupancy check: FLOW_TABLE's reverse-tagged entries are
            // the source of truth for which candidate ports are actually free, not
            // a derived guess -- a single low-entropy hash of the front address only
            // guaranteed uniqueness for exactly 2 conflicting fronts. An occupant
            // matching both our own front and our own original client port is a
            // prior packet of this exact flow's already-committed remap, not a
            // conflict -- without that full comparison the flow (or an unrelated
            // flow reusing its synthetic port as a real source port) reads state
            // back as "taken"/"mine" incorrectly and either churns ports until
            // PROBE_LIMIT is exhausted, or silently clobbers another flow's entry.
            //
            // `candidate_key` is built ONCE (with the natural client port, which
            // `existing_occupant` above looked up) and patched in place per
            // candidate: its address escapes into `bpf_map_lookup_elem` on every
            // probe call, so the compiler can't hoist the build itself, and
            // PROBE_LIMIT's constant trip count means this loop very likely fully
            // unrolls -- re-encoding all 38 bytes per iteration would put 16
            // copies of that build into program text for the sake of the 2 bytes
            // (the port) that actually change. Reusing it for the natural key
            // too keeps one 38-byte key off the stack.
            let is_reverse_key_taken = |candidate_port: u16| {
                candidate_key[32..34].copy_from_slice(&candidate_port.to_ne_bytes());
                let occupant = reverse_row_get(&candidate_key).and_then(|v| reverse_occupant(&v));
                occupant_conflicts(occupant, new_front, client_port)
            };
            match resolve_backend_src_port(
                existing_occupant,
                new_front,
                client_port,
                is_reverse_key_taken,
            ) {
                BackendPortDecision::NoRemap => {
                    candidate_key[32..34].copy_from_slice(&client_port.to_ne_bytes());
                    (candidate_key, client_port)
                }
                BackendPortDecision::Remap(synthetic_port) => {
                    // Persist so every later packet of this flow reuses this
                    // exact port instead of re-probing. Never written for
                    // NoRemap: that outcome is already stable across any
                    // table churn (it never depends on other occupants), so
                    // it needs no memo.
                    if !insert_port_memo(&candidate_key, &port_memo_key, synthetic_port) {
                        return Some(TC_ACT_SHOT);
                    }
                    // The probe's last iteration already patched
                    // `candidate_key` to exactly this winning port -- reuse
                    // it instead of re-encoding.
                    (candidate_key, synthetic_port)
                }
                // Every candidate in the bounded probe window was already taken --
                // drop rather than reuse an occupied reverse key, which would
                // silently reproduce the exact clobbering bug Decision 3 closes.
                BackendPortDecision::Exhausted => return Some(TC_ACT_SHOT),
            }
        }
    };

    let rev_value = RevFlowValue {
        ingress_node_ip: tunnel_remote(tkey, used_ipv6),
        front_ip: front_ip_v6,
        front_port,
        original_client_port: client_port,
        _pad: 0,
        flags: 0,
    };
    if !commit_reverse_row(
        ctx,
        L4_OFF,
        &rev_key,
        rev_value,
        proto,
        tcp_flags_direct(ctx, proto, L4_OFF)?,
    )? {
        return Some(TC_ACT_SHOT);
    }

    // Remap only touches the backend<->Pod segment: the client's real src
    // port is restored by the egress classifier before the packet re-enters
    // the Geneve tunnel (see RevFlowValue's doc comment). A no-op when this
    // flow wasn't remapped.
    rewrite_l4_port(ctx, L4_OFF, L4_SPORT, client_port, backend_src_port, proto)?;

    // `?`, not a fallback: this front is v4 (dispatched here on ETH_P_IPV4),
    // so its Service must pair a v4 pod_ip too, or there is no v4 IP_DST
    // width to DNAT into at all -- a v6-pod-behind-a-v4-front fixture is a
    // misconfiguration this drops rather than corrupts.
    rewrite_ip_port(
        ctx,
        IP_DST,
        front_ip,
        unmap_ipv4(&pod_ip_v6)?,
        L4_DPORT,
        front_port,
        target_port,
        proto,
    )?;

    // A decap'd skb inherits the tunneled inner Ethernet header UNCHANGED
    // from the encapsulating end (`bpf_skb_set_tunnel_key`/`_opt` stamp
    // metadata alongside the packet, they never touch its data), so its dst
    // MAC is still whatever real NIC address received it there -- never
    // this node's `geneve0`. `ip_rcv_core()` silently drops any inbound skb
    // classified `PACKET_OTHERHOST` before routing/delivery ever runs
    // (confirmed on a live kernel via the `kfree_skb` tracepoint:
    // `location=ip_rcv_core+.. reason: OTHERHOST`); `bpf_skb_change_type`
    // is the kernel's own escape hatch for exactly this class of
    // encap/decap mismatch, forcing local-delivery eligibility so routing
    // keys off the (correct, just-rewritten) IP destination instead.
    if ctx.change_type(PACKET_HOST).is_err() {
        return Some(TC_ACT_SHOT);
    }

    Some(TC_ACT_OK)
}

/// IPv6 sibling of `try_geneve_decap_forward_v4` -- same steps (Decision 3's
/// port-remap probe now works identically for either family, since
/// `resolve_backend_src_port`'s front tuple is `[u8; 16]`), IPv6 header
/// shape (module doc), and `rewrite_ipv6_port` in place of `rewrite_ip_port`
/// for the final DNAT (no IP-header checksum to fix up, pseudo-header fixup
/// done 4 words at a time).
#[inline(always)]
fn try_geneve_decap_forward_v6(
    ctx: &TcContext,
    tkey: &bpf_tunnel_key,
    used_ipv6: bool,
    pod_ip_v6: [u8; 16],
    target_port: u16,
) -> Option<i32> {
    let proto: u8 = ctx.load(IP6_NEXT_HDR).ok()?;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Some(TC_ACT_OK);
    }

    let client_ip_v6: [u8; 16] = ctx.load(IP6_SRC).ok()?;
    let client_port: u16 = ctx.load(L4_SPORT_V6).ok()?;
    let front_ip_v6: [u8; 16] = ctx.load(IP6_DST).ok()?; // captured before rewrite
    let front_port: u16 = ctx.load(L4_DPORT_V6).ok()?; // captured before rewrite

    let port_memo_key = encode_flow_key(
        client_ip_v6,
        client_port,
        pod_ip_v6,
        target_port,
        proto,
        FlowDirection::PortMemo,
    );
    let memoized_port = port_memo_get(&port_memo_key).map(|v| v.backend_src_port);

    let (rev_key, backend_src_port) = match backend_port_resolution(memoized_port) {
        BackendPortResolution::Memoized(port) => (
            encode_flow_key(
                client_ip_v6,
                port,
                pod_ip_v6,
                target_port,
                proto,
                FlowDirection::Reverse,
            ),
            port,
        ),
        BackendPortResolution::Probe => {
            let mut candidate_key = encode_flow_key(
                client_ip_v6,
                client_port,
                pod_ip_v6,
                target_port,
                proto,
                FlowDirection::Reverse,
            );
            let existing_occupant =
                reverse_row_get(&candidate_key).and_then(|v| reverse_occupant(&v));
            let new_front = (front_ip_v6, front_port);
            let is_reverse_key_taken = |candidate_port: u16| {
                candidate_key[32..34].copy_from_slice(&candidate_port.to_ne_bytes());
                let occupant = reverse_row_get(&candidate_key).and_then(|v| reverse_occupant(&v));
                occupant_conflicts(occupant, new_front, client_port)
            };
            match resolve_backend_src_port(
                existing_occupant,
                new_front,
                client_port,
                is_reverse_key_taken,
            ) {
                BackendPortDecision::NoRemap => {
                    candidate_key[32..34].copy_from_slice(&client_port.to_ne_bytes());
                    (candidate_key, client_port)
                }
                BackendPortDecision::Remap(synthetic_port) => {
                    if !insert_port_memo(&candidate_key, &port_memo_key, synthetic_port) {
                        return Some(TC_ACT_SHOT);
                    }
                    (candidate_key, synthetic_port)
                }
                BackendPortDecision::Exhausted => return Some(TC_ACT_SHOT),
            }
        }
    };

    let rev_value = RevFlowValue {
        ingress_node_ip: tunnel_remote(tkey, used_ipv6),
        front_ip: front_ip_v6,
        front_port,
        original_client_port: client_port,
        _pad: 0,
        flags: 0,
    };
    if !commit_reverse_row(
        ctx,
        L4_OFF_V6,
        &rev_key,
        rev_value,
        proto,
        tcp_flags_direct(ctx, proto, L4_OFF_V6)?,
    )? {
        return Some(TC_ACT_SHOT);
    }

    rewrite_l4_port(
        ctx,
        L4_OFF_V6,
        L4_SPORT_V6,
        client_port,
        backend_src_port,
        proto,
    )?;

    rewrite_ipv6_port(
        ctx,
        IP6_DST,
        front_ip_v6,
        pod_ip_v6,
        L4_DPORT_V6,
        front_port,
        target_port,
        proto,
        if proto == IPPROTO_TCP {
            TCP_CSUM_V6
        } else {
            UDP_CSUM_V6
        },
        UDP_CSUM_V6,
    )?;

    if ctx.change_type(PACKET_HOST).is_err() {
        return Some(TC_ACT_SHOT);
    }

    Some(TC_ACT_OK)
}

/// Ingress role (step 7): read `CLIENT_IP:SRC_PORT` off the inner dst and
/// `LB_FRONT_IP:LB_FRONT_PORT` off the Geneve echo, confirm this return answers a flow
/// this node actually forwarded (drop otherwise -- an echo with no matching
/// forward entry is stale or spoofed), then un-DNAT src back to the front and
/// let normal routing carry it out to the client.
#[inline(always)]
fn try_geneve_decap_return(ctx: &TcContext, tkey: &bpf_tunnel_key, used_ipv6: bool) -> Option<i32> {
    // Same peer-node attestation as `try_geneve_decap_forward` above -- this
    // branch used to take `tkey` unused, relying entirely on the FLOW_TABLE
    // reverse-key match with no outer-source check of its own.
    let is_known_peer = is_node_allowed(tunnel_remote(tkey, used_ipv6));
    if let PeerNodeAdmission::Drop = peer_node_admission(is_known_peer) {
        return Some(TC_ACT_SHOT);
    }

    // The Geneve front-echo option is family-agnostic (module doc's option-
    // widening), same as forward-decap's pod-id option -- read it once here
    // before the inner packet's own family is known.
    let mut opt = [0u8; 24];
    // SAFETY: `ctx.as_ptr()` is the live skb; `opt` is a stack array of
    // exactly `opt.len()` bytes.
    if unsafe {
        bpf_skb_get_tunnel_opt(
            ctx.as_ptr().cast(),
            opt.as_mut_ptr().cast(),
            opt.len() as u32,
        )
    } < 0
    {
        return Some(TC_ACT_SHOT);
    }
    if opt[0..2] != GENEVE_OPT_CLASS.to_ne_bytes() || opt[2] != GENEVE_OPT_TYPE_FRONT_ECHO {
        return Some(TC_ACT_SHOT);
    }
    let front_ip_v6: [u8; 16] = opt[4..20].try_into().ok()?;
    let front_port = u16::from_ne_bytes(opt[20..22].try_into().ok()?);

    match ctx.load::<u16>(12).ok()? {
        ETH_P_IPV4 => try_geneve_decap_return_v4(ctx, front_ip_v6, front_port),
        ETH_P_IPV6 => try_geneve_decap_return_v6(ctx, front_ip_v6, front_port),
        _ => Some(TC_ACT_OK),
    }
}

/// Shared tail of `try_geneve_decap_return_v4`/`_v6`'s final client-bound
/// redirect. The packet just arrived off `geneve0`'s L3-only tunnel decap,
/// which leaves an all-zero synthetic L2 header in place -- fine for
/// carrying straight back onto another L3-only uplink (a tunnel device has
/// no L2 to check), but a real Ethernet uplink's peer runs `eth_type_trans`
/// on receipt and classifies that all-zero destination MAC
/// `PACKET_OTHERHOST`, dropping it before IP delivery. `UPLINK_CONFIG`
/// already carries the signal needed to tell the two apart -- `l2_hlen`,
/// the same field `try_uplink_ingress`'s parsing branch above keys on --
/// so an Ethernet egress (`l2_hlen == ETH_HLEN`) resolves L2 via
/// `bpf_redirect_neigh` (FIB + neighbor lookup, done by the kernel) instead
/// of the plain `bpf_redirect` a tunnel egress still uses unchanged.
/// Chosen over a manual `bpf_fib_lookup` + `bpf_skb_store_bytes` header
/// write: it's a straight swap for the existing `bpf_redirect` call, with
/// no new map lookups or hand-built header bytes on this side.
#[inline(always)]
fn redirect_client_bound(ingress_ifindex: u32) -> Option<i32> {
    let l2_hlen = uplink_config_get(ingress_ifindex)?.l2_hlen as usize;
    let redirect = if l2_hlen == ETH_HLEN {
        // SAFETY: a null `params` with `plen` 0 is the helper's documented
        // "resolve the neighbour from the route" form.
        unsafe { bpf_redirect_neigh(ingress_ifindex, core::ptr::null_mut(), 0, 0) }
    } else {
        // SAFETY: no pointer arguments.
        unsafe { bpf_redirect(ingress_ifindex, 0) }
    };
    if redirect as i32 != TC_ACT_REDIRECT {
        return Some(TC_ACT_SHOT);
    }
    Some(TC_ACT_REDIRECT)
}

/// The forward pin a pod->client packet resolves to on the ingress node.
/// `None` drops: no row in either tier means the packet answers no flow this
/// node forwarded, or a promotion the full `FLOW_TABLE` refused. A `FLOW_TABLE` hit skips the pending lookup (steady state
/// is one lookup). A pending hit authorizes the packet; whether it also moves
/// the pin into `FLOW_TABLE` is `pending_return_step`'s call, and a pod
/// SYN-ACK is recorded in the pending row instead.
#[inline(always)]
fn forward_row_for_return(
    ctx: &TcContext,
    l4_off: usize,
    key: TcpFlowKey,
    fwd_key: FlowKey,
    proto: u8,
    tcp_flags: u8,
) -> Option<ForwardFlowValue> {
    if let Some(value) = flow_table_get_forward(fwd_key) {
        touch_forward_row(fwd_key, value, proto, tcp_flags, FlowSide::Pod);
        return Some(value);
    }
    let pending = fwd_pending_flow(key);
    match return_authorization(false, pending.is_some()) {
        ReturnAuthorization::Pending => {
            let (flow, synack) = pending?;
            let seq = if proto == IPPROTO_TCP {
                u32::from_be(ctx.load(l4_off + 4).ok()?)
            } else {
                0
            };
            match pending_return_step(proto, tcp_flags, seq, synack) {
                PendingStep::Keep => {}
                PendingStep::RecordSynAck(seq) => record_fwd_synack(key, seq),
                PendingStep::Promote => {
                    return promote_forward(fwd_key, key, flow, proto, tcp_flags, FlowSide::Pod);
                }
            }
            Some(flow)
        }
        // Unreachable: `return_authorization`'s first argument is `false`, and
        // it answers `Established` only for `true`. Dropping rather than
        // panicking keeps this fail-closed if that invariant ever changes.
        ReturnAuthorization::Drop | ReturnAuthorization::Established => None,
    }
}

#[inline(always)]
fn try_geneve_decap_return_v4(
    ctx: &TcContext,
    front_ip_v6: [u8; 16],
    front_port: u16,
) -> Option<i32> {
    if ctx.load::<u8>(IP_VER_IHL).ok()? & 0x0f != 5 {
        return Some(TC_ACT_OK);
    }
    let proto: u8 = ctx.load(IP_PROTO).ok()?;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Some(TC_ACT_OK);
    }
    if ipv4_fragment(u16::from_be(ctx.load(IP_FRAG).ok()?)) != Ipv4Fragment::Whole {
        return Some(TC_ACT_SHOT);
    }

    let pod_ip: u32 = ctx.load(IP_SRC).ok()?;
    let target_port: u16 = ctx.load(L4_SPORT).ok()?;
    let client_ip: u32 = ctx.load(IP_DST).ok()?;
    let client_port: u16 = ctx.load(L4_DPORT).ok()?;

    let client_ip_v6 = ipv4_mapped_v6(client_ip);
    // Untagged: only FWD_PENDING (never merged into FLOW_TABLE, see its doc
    // comment) uses this shape.
    let key = encode_tcp_flow_key(client_ip_v6, client_port, front_ip_v6, front_port, proto);
    let fwd_key = encode_flow_key(
        client_ip_v6,
        client_port,
        front_ip_v6,
        front_port,
        proto,
        FlowDirection::Forward,
    );
    // Admission control (`forward_row_for_return`): a FLOW_TABLE forward-tagged
    // hit is already established; a PENDING hit is translated but promoted
    // only once confirmed; a miss in both is stale or spoofed and drops.
    //
    // `forward_value` is also this multi-uplink redirect's only source of
    // truth for which physical uplink to send the reply back out: unlike
    // the old single-uplink `CONFIG.get(0).uplink_ifindex`, there is no
    // longer one uplink to fall back on, so the ifindex the flow was
    // admitted on (stamped by `try_uplink_ingress_headers` at mint time)
    // MUST already be sitting in this same lookup
    // (`docs/decisions/servicelb-multi-symmetric-uplink.md`).
    let tcp_flags = tcp_flags_direct(ctx, proto, L4_OFF)?;
    let forward_value = forward_row_for_return(ctx, L4_OFF, key, fwd_key, proto, tcp_flags);
    let ingress_ifindex = forward_value?.ingress_ifindex;

    // `?`: this front is v4 (dispatched here on ETH_P_IPV4), so the echoed
    // front_ip must unmap to a v4 wire token -- see
    // `try_geneve_decap_forward_v4`'s matching comment.
    rewrite_ip_port(
        ctx,
        IP_SRC,
        pod_ip,
        unmap_ipv4(&front_ip_v6)?,
        L4_SPORT,
        target_port,
        front_port,
        proto,
    )?;

    // Unlike the forward decap, this can't hand off with TC_ACT_OK: `src` is
    // now the front -- an address THIS node genuinely owns -- and the kernel's
    // normal receive-side routing decision (`ip_rcv_finish_core`) unconditionally
    // martian-drops any packet whose source is one of the node's own local
    // addresses arriving for forwarding rather than local origination
    // (confirmed on a live kernel via the `kfree_skb` tracepoint:
    // `reason: IP_LOCAL_SOURCE`, independent of rp_filter, which does NOT
    // gate this check). `bpf_redirect` straight to the uplink transmits the
    // skb directly, bypassing that receive-side routing decision entirely --
    // the same "receive on one device, redirect for transmit on another"
    // pattern `uplink_ingress` already uses for the forward leg's geneve0
    // redirect, just in the opposite direction.
    //
    // That same redirect re-enters the uplink's OWN egress pipeline, so
    // `try_uplink_egress_return` (hook 3) sees this already-un-DNAT'd,
    // client-bound packet a second time with src == front_ip. Stamp it before
    // redirecting so hook 3 can recognize and skip its own redirected-back
    // packet: without this, front_ip == pod_ip -- a hostNetwork Service
    // fronted by a same-node backend's own address -- fools hook 3's
    // POD_TARGETS admission into misreading this packet as the pod's raw
    // reply and dropping it.
    ctx.set_mark(REDIRECTED_RETURN_MARK);
    // `ingress_ifindex` here is the FLOW_TABLE-stored value resolved above,
    // NOT `skb->ingress_ifindex` read fresh at this call site: this
    // hook runs on `geneve0`'s ingress (the packet just arrived there via
    // its own tunnel decap), so a fresh read would resolve to `geneve0`
    // itself, not the client's uplink. See `redirect_client_bound`'s doc
    // comment for why this isn't a plain `bpf_redirect` call.
    redirect_client_bound(ingress_ifindex)
}

/// IPv6 sibling of `try_geneve_decap_return_v4`.
#[inline(always)]
fn try_geneve_decap_return_v6(
    ctx: &TcContext,
    front_ip_v6: [u8; 16],
    front_port: u16,
) -> Option<i32> {
    let proto: u8 = ctx.load(IP6_NEXT_HDR).ok()?;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Some(TC_ACT_OK);
    }

    let pod_ip_v6: [u8; 16] = ctx.load(IP6_SRC).ok()?;
    let target_port: u16 = ctx.load(L4_SPORT_V6).ok()?;
    let client_ip_v6: [u8; 16] = ctx.load(IP6_DST).ok()?;
    let client_port: u16 = ctx.load(L4_DPORT_V6).ok()?;

    let key = encode_tcp_flow_key(client_ip_v6, client_port, front_ip_v6, front_port, proto);
    let fwd_key = encode_flow_key(
        client_ip_v6,
        client_port,
        front_ip_v6,
        front_port,
        proto,
        FlowDirection::Forward,
    );
    let tcp_flags = tcp_flags_direct(ctx, proto, L4_OFF_V6)?;
    let forward_value = forward_row_for_return(ctx, L4_OFF_V6, key, fwd_key, proto, tcp_flags);
    let ingress_ifindex = forward_value?.ingress_ifindex;

    rewrite_ipv6_port(
        ctx,
        IP6_SRC,
        pod_ip_v6,
        front_ip_v6,
        L4_SPORT_V6,
        target_port,
        front_port,
        proto,
        if proto == IPPROTO_TCP {
            TCP_CSUM_V6
        } else {
            UDP_CSUM_V6
        },
        UDP_CSUM_V6,
    )?;

    // See try_geneve_decap_return_v4's matching comment.
    ctx.set_mark(REDIRECTED_RETURN_MARK);
    redirect_client_bound(ingress_ifindex)
}

/// Refreshes or marks closed the reverse row a pod->client packet just
/// matched; rows are never deleted here. The caller still un-DNATs and
/// encapsulates the packet from the copy it already holds.
#[inline(always)]
fn touch_return_row(key: FlowKey, rev: RevFlowValue, proto: u8, tcp_flags: u8) {
    match flow_step(
        Some(rev.flags),
        proto,
        tcp_flags,
        FlowSide::Pod,
        gc_parity(),
    ) {
        FlowStep::Keep | FlowStep::Skip => {}
        FlowStep::Write(flags) => flow_table_set_flags(&key, flags),
    }
}

/// The reverse row a pod->client packet resolves to on the backend node, or
/// `None` if neither tier holds one (not provably a beep reply). A
/// `FLOW_TABLE` row is refreshed. A `REV_PENDING` row still translates the
/// reply; `pending_return_step` then records the pod's SYN-ACK or promotes the
/// row (and, for a remapped flow, its `PortMemo` row) into `FLOW_TABLE`.
/// `Err`: the full `FLOW_TABLE` refused that promotion, so the caller drops the
/// reply; passing it through would leak the pod's address as the source.
#[inline(always)]
fn egress_reverse_row(
    ctx: &TcContext,
    l4_off: usize,
    key: &FlowKey,
    proto: u8,
) -> Result<Option<RevFlowValue>, ()> {
    if let Some(rev) = flow_table_get_reverse(key) {
        let Some(tcp_flags) = tcp_flags_direct(ctx, proto, l4_off) else {
            return Ok(None);
        };
        touch_return_row(*key, rev, proto, tcp_flags);
        return Ok(Some(rev));
    }
    let Some(rev) = rev_pending_reverse(key) else {
        return Ok(None);
    };
    match advance_pending_reverse(ctx, l4_off, key, &rev, proto) {
        Some(true) => Ok(Some(rev)),
        Some(false) => Err(()),
        None => Ok(None),
    }
}

/// Applies `pending_return_step` to a `REV_PENDING` row. A real call, not
/// inlined: the egress hook is instantiated once per family and L2 layout, and
/// this cold tail would otherwise be duplicated into each. The caller keeps
/// `rev` (the translation needs it after promotion removes the row). `false`:
/// a promotion was refused.
#[inline(never)]
fn advance_pending_reverse(
    ctx: &TcContext,
    l4_off: usize,
    key: &FlowKey,
    rev: &RevFlowValue,
    proto: u8,
) -> Option<bool> {
    // SAFETY: as `flow_table_get_forward`.
    let synack = REV_PENDING.get_ptr(key).map(|p| unsafe { (*p).synack })?;
    let tcp_flags = tcp_flags_direct(ctx, proto, l4_off)?;
    let seq = if proto == IPPROTO_TCP {
        u32::from_be(ctx.load(l4_off + 4).ok()?)
    } else {
        0
    };
    match pending_return_step(proto, tcp_flags, seq, synack) {
        PendingStep::Keep => {}
        PendingStep::RecordSynAck(seq) => record_rev_synack(key, seq),
        PendingStep::Promote => return Some(promote_pending_reverse(key, rev, proto, tcp_flags)),
    }
    Some(true)
}

/// `promote_reverse_row` for a pod reply, with the row's flags stepped for
/// that packet. Inlined into `advance_pending_reverse`.
#[inline(always)]
fn promote_pending_reverse(key: &FlowKey, rev: &RevFlowValue, proto: u8, tcp_flags: u8) -> bool {
    let mut row = *rev;
    if let FlowStep::Write(flags) = flow_step(
        Some(row.flags),
        proto,
        tcp_flags,
        FlowSide::Pod,
        gc_parity(),
    ) {
        row.flags = flags;
    }
    promote_reverse_row(key, &row)
}

/// Hook 3: egress classifier on the physical uplink, backend node (return
/// leg). Every non-matching packet -- i.e. everything that isn't a
/// beep backend Pod's reply -- passes through untouched; this hook
/// sees all uplink egress traffic, not just beep's.
#[classifier]
pub fn uplink_egress_return(ctx: TcContext) -> i32 {
    try_uplink_egress_return(&ctx).unwrap_or(TC_ACT_OK)
}

fn try_uplink_egress_return(ctx: &TcContext) -> Option<i32> {
    // `try_geneve_decap_return`'s final redirect re-enters this same uplink's
    // egress pipeline, so this hook sees that already-processed,
    // already-un-DNAT'd client-bound packet a SECOND time before the
    // POD_TARGETS admission below ever runs. When front_ip == pod_ip -- a
    // hostNetwork Service fronted by a same-node backend's own address --
    // that second pass spuriously matches POD_TARGETS and gets misread as
    // the pod's raw reply, then dropped. Recognize and pass it through
    // untouched instead. Cleared rather than left stamped: nothing else in
    // this datapath reads skb->mark today, but leaving a stale internal
    // marker on a packet leaving the node is a needless landmine for any
    // future mark-based tc/iptables rule on this uplink.
    let mark = skb_ctx(ctx).mark;
    if is_redirected_return_mark(mark) {
        ctx.set_mark(0);
        return Some(TC_ACT_OK);
    }
    // This classifier is attached to EVERY configured uplink's egress, same
    // as `uplink_ingress` is to their ingress -- but at egress, a locally
    // routed packet's OWN `ingress_ifindex` is unset (it was never received
    // on any device), so unlike `try_uplink_ingress`, the per-uplink lookup
    // here keys on `ifindex`: at a TC egress attachment this is already the
    // device this classifier instance is transmitting on, i.e. exactly
    // which configured uplink this invocation is running for. See
    // `try_uplink_ingress`'s matching comment for why the L2 header length
    // is resolved once by the loader, not assumed to be Ethernet's 14 bytes.
    let ifindex = skb_ctx(ctx).ifindex;
    let l2_hlen = uplink_config_get(ifindex)?.l2_hlen as usize;
    // See `try_uplink_ingress`'s matching comment: dispatches on a const
    // generic so every `load_direct` offset below is a compile-time literal.
    match l2_hlen {
        0 => try_uplink_egress_return_headers::<0>(ctx),
        ETH_HLEN => try_uplink_egress_return_headers::<ETH_HLEN>(ctx),
        _ => Some(TC_ACT_OK),
    }
}

/// Dispatches on the inner packet's own address family -- see
/// `try_uplink_ingress_headers`'s matching comment (same reasoning, same
/// two-siblings-not-one-runtime-branch structure).
#[inline(always)]
fn try_uplink_egress_return_headers<const L2_HLEN: usize>(ctx: &TcContext) -> Option<i32> {
    if L2_HLEN == ETH_HLEN {
        match load_direct::<u16>(ctx, 12)? {
            ETH_P_IPV4 => try_uplink_egress_return_headers_v4::<L2_HLEN>(ctx),
            ETH_P_IPV6 => try_uplink_egress_return_headers_v6::<L2_HLEN>(ctx),
            _ => Some(TC_ACT_OK),
        }
    } else {
        let ver: u8 = ctx.load(0).ok()?;
        match ver >> 4 {
            4 => try_uplink_egress_return_headers_v4::<L2_HLEN>(ctx),
            6 => try_uplink_egress_return_headers_v6::<L2_HLEN>(ctx),
            _ => Some(TC_ACT_OK),
        }
    }
}

#[inline(always)]
fn try_uplink_egress_return_headers_v4<const L2_HLEN: usize>(ctx: &TcContext) -> Option<i32> {
    // See `try_uplink_ingress_headers_v4`'s matching comment: offset 0 can't
    // go through `load_direct`.
    let ver_ihl: u8 = if L2_HLEN == 0 {
        ctx.load(0).ok()?
    } else {
        load_direct(ctx, L2_HLEN)?
    };
    if ver_ihl >> 4 != 4 || ver_ihl & 0x0f != 5 {
        return Some(TC_ACT_OK);
    }
    let ip_proto = L2_HLEN + 9;
    let ip_src = L2_HLEN + 12;
    let ip_dst = L2_HLEN + 16;
    let l4_off = L2_HLEN + IP_HLEN;
    let l4_sport = l4_off;
    let l4_dport = l4_off + 2;

    let proto: u8 = load_direct(ctx, ip_proto)?;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Some(TC_ACT_OK);
    }
    if ipv4_fragment(u16::from_be(load_direct(ctx, L2_HLEN + 6)?)) != Ipv4Fragment::Whole {
        return egress_fragment::<L2_HLEN, false>(ctx);
    }

    // This is the Pod's own raw reply: src=PodIP:TargetPort, dst=CLIENT_IP:SRC_PORT
    // (or Decision 3's remapped synthetic port -- see RevFlowValue's doc comment).
    let pod_ip: u32 = load_direct(ctx, ip_src)?;

    // Reject before the remaining fields are even loaded, let alone the
    // ~38-byte FLOW_TABLE key built: POD_TARGETS is a cheap membership
    // table, far cheaper to probe than this hook's own conntrack table, and
    // most packets crossing this hook (ALL uplink egress, not just
    // beep's) take this branch.
    let is_backend_pod = is_pod_target(ipv4_mapped_v6(pod_ip));
    if let EgressReturnAdmission::NotBackendTraffic = egress_return_admission(is_backend_pod) {
        return Some(TC_ACT_OK);
    }

    let target_port: u16 = load_direct(ctx, l4_sport)?;
    let client_ip: u32 = load_direct(ctx, ip_dst)?;
    let backend_dst_port: u16 = load_direct(ctx, l4_dport)?;

    let key = encode_flow_key(
        ipv4_mapped_v6(client_ip),
        backend_dst_port,
        ipv4_mapped_v6(pod_ip),
        target_port,
        proto,
        FlowDirection::Reverse,
    );
    let Ok(rev_lookup) = egress_reverse_row(ctx, l4_off, &key, proto) else {
        return Some(TC_ACT_SHOT);
    };
    if let EgressReturnOutcome::PassThrough = egress_return_outcome(rev_lookup.is_some()) {
        // Not provably a beep reply (a hostNetwork backend's own address is
        // in POD_TARGETS, so the node's own egress lands here too).
        return Some(TC_ACT_OK);
    }
    let rev = rev_lookup?;

    // Un-remap: restore the client's real port before this packet re-enters
    // the Geneve tunnel -- the ingress node's return-decap step rebuilds its
    // own lookup key from this inner dst and has no knowledge of any
    // backend-local remap. A no-op when this flow was never remapped.
    rewrite_l4_port(
        ctx,
        l4_off,
        l4_dport,
        backend_dst_port,
        rev.original_client_port,
        proto,
    )?;

    let geneve_ifindex = CONFIG.get(0)?.geneve_ifindex;

    let mut opt = [0u8; 24];
    opt[0..2].copy_from_slice(&GENEVE_OPT_CLASS.to_ne_bytes());
    opt[2] = GENEVE_OPT_TYPE_FRONT_ECHO;
    opt[3] = 5; // opt_data length in 4-byte words (16 + 2 + 2 padding bytes).
    opt[4..20].copy_from_slice(&rev.front_ip);
    opt[20..22].copy_from_slice(&rev.front_port.to_ne_bytes());

    redirect_to_geneve(
        ctx,
        geneve_ifindex,
        &rev.ingress_node_ip,
        VNI_RET,
        opt,
        if L2_HLEN == 0 {
            ETH_P_IPV4
        } else {
            NO_L3_ETHERTYPE
        },
    )
}

/// Verdict for a TCP/UDP fragment leaving the uplink, called with a v4
/// fragment or an IPv6 Fragment next-header. No L4 ports are read: a
/// fragment's "L4 header" is payload.
///
/// Addresses are read with `ctx.load` (a helper call), not `load_direct`: a
/// packet pointer live across this path's early returns is merged with the
/// `Option<i32>` tag by this toolchain and rejected by the verifier. The map
/// work is a real call taking plain values: a `&TcContext` argument is
/// promoted to packet pointers, which the verifier rejects.
#[inline(always)]
fn egress_fragment<const L2_HLEN: usize, const V6: bool>(ctx: &TcContext) -> Option<i32> {
    let (src, dst, inner_is_tcp_udp): ([u8; 16], [u8; 16], bool) = if V6 {
        let inner: u8 = ctx.load(L2_HLEN + IP6_HLEN).ok()?;
        let offset_flags = u16::from_be(ctx.load::<u16>(L2_HLEN + IP6_HLEN + 2).ok()?);
        if !ipv6_is_real_fragment(offset_flags) {
            return Some(TC_ACT_OK);
        }
        (
            ctx.load(L2_HLEN + 8).ok()?,
            ctx.load(L2_HLEN + 24).ok()?,
            inner == IPPROTO_TCP || inner == IPPROTO_UDP,
        )
    } else {
        (
            ipv4_mapped_v6(ctx.load(L2_HLEN + 12).ok()?),
            ipv4_mapped_v6(ctx.load(L2_HLEN + 16).ok()?),
            true,
        )
    };
    Some(egress_fragment_action(src, dst, inner_is_tcp_udp))
}

#[inline(never)]
fn egress_fragment_action(src: [u8; 16], dst: [u8; 16], inner_is_tcp_udp: bool) -> i32 {
    if !is_pod_target(src) {
        return TC_ACT_OK;
    }
    let Some(config) = CONFIG.get(0) else {
        return TC_ACT_OK;
    };
    let dst_in_pod_cidr = config.pod_cidr_v4.contains(&dst) || config.pod_cidr_v6.contains(&dst);
    match egress_fragment_verdict(
        inner_is_tcp_udp,
        config.node_allow_ready != 0,
        true,
        is_node_allowed(node_allow_key(src)),
        dst_in_pod_cidr,
        is_node_allowed(node_allow_key(dst)),
    ) {
        EgressFragmentVerdict::Pass => TC_ACT_OK,
        EgressFragmentVerdict::Drop => {
            count_slot(EGRESS_FRAGMENT_DROP_SLOT);
            TC_ACT_SHOT
        }
    }
}

/// IPv6 sibling of `try_uplink_egress_return_headers_v4`.
#[inline(always)]
fn try_uplink_egress_return_headers_v6<const L2_HLEN: usize>(ctx: &TcContext) -> Option<i32> {
    let ver: u8 = if L2_HLEN == 0 {
        ctx.load(0).ok()?
    } else {
        load_direct(ctx, L2_HLEN)?
    };
    if ver >> 4 != 6 {
        return Some(TC_ACT_OK);
    }
    let ip6_next_hdr = L2_HLEN + 6;
    let ip6_src = L2_HLEN + 8;
    let ip6_dst = L2_HLEN + 24;
    let l4_off = L2_HLEN + IP6_HLEN;
    let l4_sport = l4_off;
    let l4_dport = l4_off + 2;

    let proto: u8 = load_direct(ctx, ip6_next_hdr)?;
    if proto == IPPROTO_FRAGMENT {
        // Only a Fragment header directly after the base header is seen: one
        // behind other extension headers is out of reach and passes.
        return egress_fragment::<L2_HLEN, true>(ctx);
    }
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Some(TC_ACT_OK);
    }

    let pod_ip_v6: [u8; 16] = load_direct(ctx, ip6_src)?;

    let is_backend_pod = is_pod_target(pod_ip_v6);
    if let EgressReturnAdmission::NotBackendTraffic = egress_return_admission(is_backend_pod) {
        return Some(TC_ACT_OK);
    }

    let target_port: u16 = load_direct(ctx, l4_sport)?;
    let client_ip_v6: [u8; 16] = load_direct(ctx, ip6_dst)?;
    let backend_dst_port: u16 = load_direct(ctx, l4_dport)?;

    let key = encode_flow_key(
        client_ip_v6,
        backend_dst_port,
        pod_ip_v6,
        target_port,
        proto,
        FlowDirection::Reverse,
    );
    let Ok(rev_lookup) = egress_reverse_row(ctx, l4_off, &key, proto) else {
        return Some(TC_ACT_SHOT);
    };
    if let EgressReturnOutcome::PassThrough = egress_return_outcome(rev_lookup.is_some()) {
        return Some(TC_ACT_OK);
    }
    let rev = rev_lookup?;

    rewrite_l4_port(
        ctx,
        l4_off,
        l4_dport,
        backend_dst_port,
        rev.original_client_port,
        proto,
    )?;

    let geneve_ifindex = CONFIG.get(0)?.geneve_ifindex;

    let mut opt = [0u8; 24];
    opt[0..2].copy_from_slice(&GENEVE_OPT_CLASS.to_ne_bytes());
    opt[2] = GENEVE_OPT_TYPE_FRONT_ECHO;
    opt[3] = 5; // opt_data length in 4-byte words (16 + 2 + 2 padding bytes).
    opt[4..20].copy_from_slice(&rev.front_ip);
    opt[20..22].copy_from_slice(&rev.front_port.to_ne_bytes());

    redirect_to_geneve(
        ctx,
        geneve_ifindex,
        &rev.ingress_node_ip,
        VNI_RET,
        opt,
        if L2_HLEN == 0 {
            ETH_P_IPV6
        } else {
            NO_L3_ETHERTYPE
        },
    )
}

/// Rewrites one address:port pair in place (dst for forward DNAT, src for
/// return un-DNAT) and incrementally fixes up the IP and L4 checksums to
/// match, all in the raw-wire-token representation the checksum helpers
/// require (module doc). UDP's checksum is optional in IPv4 (0 means
/// disabled) -- a 0 is left alone rather than "fixed up" into a real one.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn rewrite_ip_port(
    ctx: &TcContext,
    ip_off: usize,
    old_ip: u32,
    new_ip: u32,
    port_off: usize,
    old_port: u16,
    new_port: u16,
    proto: u8,
) -> Option<()> {
    let l4_csum_off = if proto == IPPROTO_TCP {
        TCP_CSUM
    } else {
        UDP_CSUM
    };
    let is_udp = proto == IPPROTO_UDP;
    let udp_csum_disabled = is_udp && ctx.load::<u16>(UDP_CSUM).ok()? == 0;

    // This function only ever rewrites a v4 header (`rewrite_ipv6_port` is
    // v6's own sibling), so this always resolves to `Ipv4HeaderAndL4Pseudo`
    // -- consulting the shared decision (rather than calling
    // `l3_csum_replace` unconditionally) keeps this arm and `rewrite_ipv6_port`'s
    // in lockstep with the one tested source of truth for which fixup a
    // given family needs.
    if let AddressRewriteChecksums::Ipv4HeaderAndL4Pseudo = address_rewrite_checksums(false) {
        ctx.l3_csum_replace(IP_CSUM, old_ip as u64, new_ip as u64, 4)
            .ok()?;
    }
    if !udp_csum_disabled {
        ctx.l4_csum_replace(
            l4_csum_off,
            old_ip as u64,
            new_ip as u64,
            (BPF_F_PSEUDO_HDR | 4) as u64,
        )
        .ok()?;
        ctx.l4_csum_replace(l4_csum_off, old_port as u64, new_port as u64, 2)
            .ok()?;
    }

    ctx.store(ip_off, &new_ip, 0).ok()?;
    ctx.store(port_off, &new_port, 0).ok()?;
    Some(())
}

/// IPv6 sibling of `rewrite_ip_port`: no IP-header checksum field exists on
/// a v6 header at all (`address_rewrite_checksums(true)` resolves to
/// `L4PseudoOnly` -- the missing `l3_csum_replace` call below, compared to
/// `rewrite_ip_port`'s, IS that arm), so only the L4 pseudo-header fixup
/// runs, one 32-bit word at a time: `bpf_l4_csum_replace`'s `flags` low
/// bits select a `from`/`to` width of 0, 2, or 4 bytes -- never 8
/// (`net/core/filter.c`'s `bpf_l4_csum_replace` has no larger case) -- so a
/// 16-byte v6 address needs 4 calls where v4's 4-byte address needed 1.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn rewrite_ipv6_port(
    ctx: &TcContext,
    ip_off: usize,
    old_ip: [u8; 16],
    new_ip: [u8; 16],
    port_off: usize,
    old_port: u16,
    new_port: u16,
    proto: u8,
    l4_csum_off: usize,
    udp_csum_off: usize,
) -> Option<()> {
    let is_udp = proto == IPPROTO_UDP;
    let udp_csum_disabled = is_udp && ctx.load::<u16>(udp_csum_off).ok()? == 0;

    if !udp_csum_disabled {
        let mut i = 0;
        while i < 4 {
            let old_word = u32::from_ne_bytes(old_ip[i * 4..i * 4 + 4].try_into().unwrap());
            let new_word = u32::from_ne_bytes(new_ip[i * 4..i * 4 + 4].try_into().unwrap());
            ctx.l4_csum_replace(
                l4_csum_off,
                old_word as u64,
                new_word as u64,
                (BPF_F_PSEUDO_HDR | 4) as u64,
            )
            .ok()?;
            i += 1;
        }
        ctx.l4_csum_replace(l4_csum_off, old_port as u64, new_port as u64, 2)
            .ok()?;
    }

    ctx.store(ip_off, &new_ip, 0).ok()?;
    ctx.store(port_off, &new_port, 0).ok()?;
    Some(())
}

/// Rewrites a TCP/UDP port in place with no IP change -- no L3 checksum
/// involved, only the L4 one. Backs Decision 3's backend source-port remap
/// (forward leg) and its un-remap (return leg); a no-op when
/// `old_port == new_port`, so callers can invoke it unconditionally.
///
/// `l4_off` is the caller's own L4-header base offset, not the module's
/// `L4_OFF` const: `try_uplink_egress_return`'s call site resolves it at
/// runtime from `UplinkConfig::l2_hlen` (an L3-only WireGuard uplink has no
/// 14-byte Ethernet header to add), while `try_geneve_decap_forward`'s
/// (always on `geneve0`, always Ethernet-framed) passes the compile-time
/// `L4_OFF`.
#[inline(always)]
fn rewrite_l4_port(
    ctx: &TcContext,
    l4_off: usize,
    port_off: usize,
    old_port: u16,
    new_port: u16,
    proto: u8,
) -> Option<()> {
    if old_port == new_port {
        return Some(());
    }
    let udp_csum_off = l4_off + 6;
    let l4_csum_off = if proto == IPPROTO_TCP {
        l4_off + 16
    } else {
        udp_csum_off
    };
    if proto == IPPROTO_UDP && ctx.load::<u16>(udp_csum_off).ok()? == 0 {
        ctx.store(port_off, &new_port, 0).ok()?;
        return Some(());
    }
    ctx.l4_csum_replace(l4_csum_off, old_port as u64, new_port as u64, 2)
        .ok()?;
    ctx.store(port_off, &new_port, 0).ok()?;
    Some(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

// The kernel verifier gates several helpers (e.g. bpf_skb_set_tunnel_key,
// needed from Phase 2 onward) on a GPL-compatible LICENSE section. This is a
// property of the compiled eBPF object the kernel loads, independent of this
// crate's own Apache-2.0 Cargo.toml license.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
