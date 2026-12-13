//! Pure-Rust conntrack key encode/decode + backend source-port remap logic
//! for the beep eBPF dataplane, extracted out of `beep-ebpf` so it
//! is unit-testable outside a kernel (a conntrack keying bug is not
//! verifiable by inspection alone). Shared by `beep-ebpf` as a no_std
//! dependency; `cargo test` here runs natively with `std`'s test harness
//! (see `Cargo.toml`).
//!
//! Design settled in `docs/design/ebpf-lb-dataplane.md`'s "Conntrack
//! & affinity" section and its "Settled wire-format decisions".
#![cfg_attr(not(test), no_std)]

/// `BPF_F_NO_PREALLOC`: allocate hash elements on insert instead of reserving
/// `max_entries` up front. `beep-ebpf` sets it on the controller-written front
/// maps and the loader compares it on pinned maps, so one definition keeps
/// both sides agreeing.
pub const BPF_F_NO_PREALLOC: u32 = 1;

/// TCP/UDP flow-affinity key: IPv6-primary, 37 bytes (16+16+2+2+1), no
/// padding. A flat byte array rather than a `#[repr(C)]` struct: the kernel
/// hashes/compares a `BPF_MAP_TYPE_*_HASH` key's raw bytes, and a padded
/// struct leaves compiler-inserted alignment gaps as uninitialized garbage
/// that differs between independent call sites even when every named field
/// matches (the exact bug `beep-ebpf`'s old `FlowKey` hit on a live
/// kernel). A byte array has no such gap by construction.
pub const TCP_FLOW_KEY_LEN: usize = 37;
pub type TcpFlowKey = [u8; TCP_FLOW_KEY_LEN];

/// Embeds an IPv4 address (already in the wire-token representation --
/// exact bytes as read off the packet, see `beep-ebpf`'s module doc)
/// as an IPv4-mapped IPv6 address (RFC 4291 SS2.5.5.2: `::ffff:a.b.c.d`),
/// so one 37-byte key shape covers both address families -- IPv4 flows and
/// real IPv6 flows never collide, since a genuine IPv6 address can't carry
/// the `::ffff:0:0/96` prefix this produces.
pub fn ipv4_mapped_v6(wire_ip: u32) -> [u8; 16] {
    let mut v6 = [0u8; 16];
    v6[10] = 0xff;
    v6[11] = 0xff;
    v6[12..16].copy_from_slice(&wire_ip.to_ne_bytes());
    v6
}

/// Inverse of `ipv4_mapped_v6`: recovers the original wire-token IPv4
/// address if `v6` carries the `::ffff:0:0/96` prefix, `None` if it's a
/// genuine (non-mapped) IPv6 address.
pub fn unmap_ipv4(v6: &[u8; 16]) -> Option<u32> {
    if v6[0..10] == [0u8; 10] && v6[10..12] == [0xff, 0xff] {
        Some(u32::from_ne_bytes(v6[12..16].try_into().unwrap()))
    } else {
        None
    }
}

/// Whether the stamped pod address has the same family as the inner packet
/// (`ip_version`, the IP header's version nibble): an IPv4 front needs a
/// mapped pod, an IPv6 front a genuine one. Any other version is not ours to
/// judge and agrees trivially (the caller passes it through untouched).
pub fn family_agrees(ip_version: u8, pod_ip_v6: &[u8; 16]) -> bool {
    match ip_version {
        4 => unmap_ipv4(pod_ip_v6).is_some(),
        6 => unmap_ipv4(pod_ip_v6).is_none(),
        _ => true,
    }
}

/// The GET-side decision every peer-attestation / `ingress_node_ip` read in
/// `beep-ebpf`'s `geneve_ingress` needs (`peer_node_admission`'s doc comment
/// for the threat this closes): `bpf_skb_get_tunnel_key` populates exactly
/// one union arm of `bpf_tunnel_key`, `remote_ipv4` or `remote_ipv6`,
/// depending on which `flags` argument the GET call actually succeeded with
/// (`used_ipv6` -- the kernel errors outright if `flags` doesn't match the
/// tunnel's real family, so the caller must have already discovered this by
/// probing). Reading the wrong arm silently produces garbage instead of the
/// outer tunnel source, mis-attesting every genuine peer on that underlay --
/// this function existing separately from `beep-ebpf`'s call sites is the
/// regression backstop: a caller that hardcodes `used_ipv6 = false` (the bug
/// this closed) is testable here without a live kernel. A genuine v6
/// address's `remote_ipv6` words go in with no byte-swap, one word per
/// 4-byte chunk (`beep-ebpf`'s module doc: unlike `remote_ipv4`, an IPv6
/// address has no separate host/wire representation to convert between); a
/// v4 address is embedded `ipv4_mapped_v6` so both arms land in the same
/// dual-stack `[u8; 16]` shape every map here keys on.
pub fn tunnel_remote_addr(used_ipv6: bool, remote_ipv4: u32, remote_ipv6: [u32; 4]) -> [u8; 16] {
    if used_ipv6 {
        let mut addr = [0u8; 16];
        for (i, word) in remote_ipv6.iter().enumerate() {
            addr[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        addr
    } else {
        ipv4_mapped_v6(remote_ipv4)
    }
}

/// Packs a TCP/UDP flow key. `client_port`/`other_port` are wire tokens
/// (see module doc); `other` is the front on the forward/ingress role or the
/// backend Pod on the reverse/backend role (`ebpf-lb-dataplane.md`).
pub fn encode_tcp_flow_key(
    client_ip: [u8; 16],
    client_port: u16,
    other_ip: [u8; 16],
    other_port: u16,
    proto: u8,
) -> TcpFlowKey {
    let mut key = [0u8; TCP_FLOW_KEY_LEN];
    key[0..16].copy_from_slice(&client_ip);
    key[16..32].copy_from_slice(&other_ip);
    key[32..34].copy_from_slice(&client_port.to_ne_bytes());
    key[34..36].copy_from_slice(&other_port.to_ne_bytes());
    key[36] = proto;
    key
}

/// Unpacks a TCP/UDP flow key; the exact inverse of `encode_tcp_flow_key`.
pub fn decode_tcp_flow_key(key: &TcpFlowKey) -> ([u8; 16], u16, [u8; 16], u16, u8) {
    let client_ip: [u8; 16] = key[0..16].try_into().unwrap();
    let other_ip: [u8; 16] = key[16..32].try_into().unwrap();
    let client_port = u16::from_ne_bytes(key[32..34].try_into().unwrap());
    let other_port = u16::from_ne_bytes(key[34..36].try_into().unwrap());
    let proto = key[36];
    (client_ip, client_port, other_ip, other_port, proto)
}

/// Discriminates entries in `beep-ebpf`'s unified flow table
/// (`FLOW_TABLE`): forward-role (ingress-node, established-affinity),
/// reverse-role (backend-node, un-DNAT conntrack), and port-memo-role
/// (backend-node, persisted backend-src-port remap decision) entries share
/// one physical `LRU_HASH` keyed on the same 5-tuple shape for a given flow,
/// so this explicit tag byte is the only thing keeping the roles from
/// colliding -- deliberately NOT front-vs-pod-CIDR address disjointness, which
/// does not hold for a hostNetwork Pod (`docs/design/ebpf-lb-dataplane.md`'s
/// disjointness correction; a hostNetwork Pod's IP can equal a front, which is
/// the exact misdelivery this tag exists to prevent). The same disjointness
/// gap is why `PortMemo` needs its own tag rather than reusing `Reverse`'s:
/// address-based aliasing avoidance was never sound, and the port-memo key
/// (client, real client port, pod, target port) is a legitimate 5-tuple a
/// `Reverse`-tagged entry could also carry for a different flow.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowDirection {
    Forward = 0,
    Reverse = 1,
    /// Persists `resolve_backend_src_port`'s decision for a flow keyed on
    /// its natural (client, real client port, pod, target port) tuple --
    /// see `backend_port_resolution`'s doc comment for why re-deriving the
    /// port from scratch on every packet is unsafe under LRU eviction.
    PortMemo = 2,
}

/// `encode_tcp_flow_key`'s 37 bytes plus one `FlowDirection` tag byte. Only
/// `FLOW_TABLE` (the merged forward+reverse table) uses this wider key --
/// `FWD_PENDING` (the flood-exposed admission tier, never merged: eviction
/// there must never reach an established entry) keeps the plain,
/// untagged `TcpFlowKey`. Free: BPF pads an `LRU_HASH` element's key size up
/// to a multiple of 8 regardless, so 37->38 costs the same bytes_memlock as
/// 37, confirmed by measuring both against a live kernel.
pub const FLOW_KEY_LEN: usize = TCP_FLOW_KEY_LEN + 1;
pub type FlowKey = [u8; FLOW_KEY_LEN];

/// Packs a `FlowKey` for `FLOW_TABLE`: `encode_tcp_flow_key`'s bytes plus the
/// direction tag that keeps a forward-role and reverse-role entry for the
/// same 5-tuple from aliasing each other in the shared table.
pub fn encode_flow_key(
    client_ip: [u8; 16],
    client_port: u16,
    other_ip: [u8; 16],
    other_port: u16,
    proto: u8,
    direction: FlowDirection,
) -> FlowKey {
    let mut key = [0u8; FLOW_KEY_LEN];
    key[0..TCP_FLOW_KEY_LEN].copy_from_slice(&encode_tcp_flow_key(
        client_ip,
        client_port,
        other_ip,
        other_port,
        proto,
    ));
    key[TCP_FLOW_KEY_LEN] = direction as u8;
    key
}

/// Linux ARPHRD_* value (`uapi/linux/if_arp.h`) for a real Ethernet-framed
/// device -- the only uplink type `beep-ebpf`'s uplink hooks treat as
/// carrying a 14-byte L2 header.
pub const ARPHRD_ETHER: u16 = 1;

/// Linux ARPHRD_* values (`uapi/linux/if_arp.h`) of devices that deliver a
/// bare IP packet with no L2 header: PPP, RAWIP, IPIP/IP6IP6, SIT, GRE/IP6GRE
/// and `ARPHRD_NONE` (WireGuard, tun).
pub const L3_ONLY_ARPHRD: [u16; 8] = [512, 519, 768, 769, 776, 778, 823, 0xFFFE];

/// How many L2 header bytes `beep-ebpf`'s uplink hooks (`try_uplink_ingress`,
/// `try_uplink_egress_return`) must skip before the IP header starts, given
/// the uplink interface's ARPHRD type -- resolved once by the userspace
/// loader at load time (the no_std eBPF program has no syscall to query this
/// itself) and written into `UPLINK_CONFIG`. A real NIC/veth (`ARPHRD_ETHER`,
/// which includes VLAN sub-interfaces) carries a 14-byte Ethernet header; an
/// `L3_ONLY_ARPHRD` uplink delivers the raw IP packet with none at all --
/// treating it as 14 anyway reads into the middle of the real IP header and
/// the dataplane silently no-ops on every packet on that uplink.
///
/// `None` for any other type: the eBPF side only parses 0 or 14 (anything
/// else is passed through untouched), so guessing 0 for e.g. an
/// FDDI/InfiniBand/IEEE 802 device would silently misparse its frames.
pub fn uplink_l2_header_len(arphrd_type: u16) -> Option<u32> {
    if arphrd_type == ARPHRD_ETHER {
        Some(14)
    } else if L3_ONLY_ARPHRD.contains(&arphrd_type) {
        Some(0)
    } else {
        None
    }
}

/// Converts a host-order value (e.g. `u32::from(Ipv4Addr)`) into the "raw
/// wire token" representation `beep-ebpf` compares packet bytes against
/// verbatim (see `beep-ebpf`'s module doc for why this conversion exists
/// and why it's applied exactly once, at the map-population boundary).
pub fn wire_ip(ip: u32) -> u32 {
    ip.to_be()
}

pub fn wire_port(port: u16) -> u16 {
    port.to_be()
}

/// Loader-populated LB-front-IP:PORT(+proto) front-tuple key -- the key of
/// `beep-ebpf`'s `FRONT_META` and the front part of `FrontEndpointKey`.
/// `#[repr(C)]`, byte-identical on both sides of the
/// kernel boundary is the whole point: aya's userspace `HashMap<K, V>`
/// requires `K: Pod`, and the kernel's `BPF_MAP_TYPE_HASH` hashes/compares
/// this struct's raw bytes.
///
/// `front_ip` is `[u8; 16]`, not a bare `u32`: dual-stack support reuses the
/// same `ipv4_mapped_v6` union shape `FLOW_TABLE`'s conntrack key already
/// proved, so a v4 front (stored as v4-mapped-v6) and a genuine v6 front
/// share this one key type instead of two disjoint map layouts.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LbFrontKey {
    pub front_ip: [u8; 16],
    pub front_port: u16,
    pub proto: u8,
    pub _pad: u8,
}

/// `FrontEndpoint`/`FWD_PENDING` value part: the backend identity a front
/// resolves to. Both address fields are `[u8; 16]` for the same dual-stack
/// reason as `LbFrontKey.front_ip` above -- a v4 value is stored as
/// v4-mapped-v6 via `ipv4_mapped_v6`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LbFrontBackend {
    /// Geneve remote for the forward leg -- the node hosting the chosen Pod.
    pub backend_node_ip: [u8; 16],
    /// Pod-identifier stamped as the forward-leg Geneve option.
    pub pod_ip: [u8; 16],
}

/// `FRONT_META` value: which endpoint generation of a front is live, and how
/// many endpoints it holds. `FRONT_META` is a `BPF_MAP_TYPE_HASH`, not an
/// array, on purpose: replacing one element is atomic for concurrent
/// readers, so a single `FRONT_META` update is the commit point of the
/// generation-swap write protocol. A reader looks `FRONT_META` up once per
/// packet and then reads `(front, generation, slot)` from `FRONT_ENDPOINTS`,
/// so it can never observe a half-written endpoint set.
///
/// Write protocol (controller, per front): a new generation is minted only
/// when the front's endpoint set changes. With `g` the live generation:
/// (1) delete every endpoint generation other than `g`, (2) write every slot
/// under `g+1`, (3) replace this value with `{g+1, count, flags, local_count}`. At most
/// two generations of a front's endpoints exist at any time; a reader that
/// loaded generation `g` just before step 3 still finds it. Deleting a front
/// drops its `FRONT_META` entry first, then its endpoints. After the commit
/// `g` stays as `g-1` for a short grace and is then deleted, as is anything
/// else that is not the live generation (e.g. crash leftovers).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrontMeta {
    pub generation: u32,
    /// Number of live endpoints under `generation` (slots `0..count`).
    pub count: u16,
    /// `FRONT_FLAG_*` bits.
    pub flags: u16,
    /// Slots `0..local_count` are this node's own pods (`ENDPOINT_FLAG_IS_LOCAL`).
    /// Must not exceed `count`; `select_endpoint_slot` fails closed if it does.
    pub local_count: u16,
    pub _pad: u16,
}

/// `FrontMeta::flags`: the Service asked for `sessionAffinity: ClientIP`. New
/// flows of the front hash on the client IP alone (`front_flow_hash`), so every
/// connection from one client lands on the same endpoint slot.
pub const FRONT_FLAG_CLIENT_IP_AFFINITY: u16 = 1;

/// `FrontMeta::flags`: the Service sets `spec.loadBalancerSourceRanges`. A NEW
/// flow of the front is admitted only if its client address matches a
/// `SOURCE_RANGES` row of this front; with no row the front admits no
/// new flow (a restricted front never fails open).
pub const FRONT_FLAG_SOURCE_RANGES: u16 = 2;

/// `SOURCE_RANGES` (LPM trie) key data: the front tuple, then the client
/// address, both in the dual-stack 16-byte shape. The kernel key is
/// `{prefix_len: u32, data}` with `prefix_len = SOURCE_RANGE_FRONT_BITS +
/// client prefix bits`, so the front part must match exactly and the client
/// part by longest prefix. `front._pad` must be zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SourceRangeData {
    pub front: LbFrontKey,
    pub client: [u8; 16],
}

/// Bits of `SourceRangeData::front`: the exact-match head of every trie key.
pub const SOURCE_RANGE_FRONT_BITS: u32 = 160;

/// The trie `prefix_len` of a range of `client_bits` bits (0..=128) over the
/// dual-stack client address.
pub fn source_range_prefix_len(client_bits: u8) -> u32 {
    SOURCE_RANGE_FRONT_BITS + client_bits as u32
}

/// `addr` with every bit past the first `bits` cleared. Ranges are stored
/// canonical so `10.0.0.1/8` and `10.0.0.0/8` are one row.
pub fn mask_prefix(addr: [u8; 16], bits: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, byte) in addr.iter().enumerate() {
        let covered = (bits as usize).saturating_sub(i * 8).min(8);
        out[i] = if covered == 0 {
            0
        } else {
            byte & (0xffu8 << (8 - covered))
        };
    }
    out
}

/// One parsed `loadBalancerSourceRanges` entry in the dual-stack key space:
/// `addr` already masked to `bits` bits, a v4 `a.b.c.d/n` held as the
/// v4-mapped `/96+n`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceCidr {
    pub addr: [u8; 16],
    pub bits: u8,
    pub v4: bool,
}

impl SourceCidr {
    /// The trie row admitting this range to `front`, or `None` when the
    /// range's family differs from the front's: a v6 `::/0` must not match a
    /// v4 front's clients through the v4-mapped space.
    pub fn row(&self, front: LbFrontKey) -> Option<(SourceRangeData, u32)> {
        (self.v4 == unmap_ipv4(&front.front_ip).is_some()).then(|| {
            (
                SourceRangeData {
                    front,
                    client: self.addr,
                },
                source_range_prefix_len(self.bits),
            )
        })
    }
}

/// Parses `addr/len` (a CIDR, so a bare address is refused) into a
/// `SourceCidr`.
pub fn parse_source_cidr(s: &str) -> Option<SourceCidr> {
    use core::net::IpAddr;
    let (addr, bits) = s.trim().split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    let (octets, bits, v4) = match addr {
        IpAddr::V4(a) if bits <= 32 => (a.to_ipv6_mapped().octets(), bits + 96, true),
        IpAddr::V6(a) if bits <= 128 => (a.octets(), bits, false),
        _ => return None,
    };
    Some(SourceCidr {
        addr: mask_prefix(octets, bits),
        bits,
        v4,
    })
}

/// Whether a new flow of a front with `flags` may be admitted. `in_ranges` is
/// only evaluated for a restricted front, so an unrestricted front pays one
/// flag test and no trie lookup.
pub fn source_admitted(flags: u16, in_ranges: impl FnOnce() -> bool) -> bool {
    flags & FRONT_FLAG_SOURCE_RANGES == 0 || in_ranges()
}

/// `FRONT_ENDPOINTS` key: one endpoint slot of one generation of a front.
/// `_pad` keeps the struct free of compiler-inserted bytes: the kernel
/// hashes the raw key bytes, so every byte must be deterministic.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FrontEndpointKey {
    pub front: LbFrontKey,
    pub generation: u32,
    pub slot: u16,
    pub _pad: u16,
}

/// `FRONT_ENDPOINTS` value: where one slot of a front sends traffic.
/// `target_port` is wire-order (`wire_port`) and is what the backend node's
/// decap DNATs to; it lives with the endpoint because a named port can
/// resolve to a different number per backend.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrontEndpoint {
    pub backend: LbFrontBackend,
    pub target_port: u16,
    /// `ENDPOINT_FLAG_*` bits. Distinct from `FrontMeta::flags`, whose bits
    /// describe the front, not one endpoint.
    pub flags: u16,
    pub _pad: [u8; 4],
}

/// `FrontEndpoint::flags`: the pod runs on the node holding this map. Local
/// endpoints occupy the first `FrontMeta::local_count` slots.
pub const ENDPOINT_FLAG_IS_LOCAL: u16 = 1;

/// Geneve option class for every TLV this dataplane defines. `0xffff` is
/// IANA's "Experimental" class (RFC 8926 SS3.1). Wire order.
pub const GENEVE_OPT_CLASS: u16 = 0xffffu16.to_be();
/// Forward-leg option type: the pod the backend delivers to plus the port it
/// DNATs to.
pub const GENEVE_OPT_TYPE_POD_ID: u8 = 0x01;
/// Return-leg option type: the `LB_FRONT_IP:LB_FRONT_PORT` the backend
/// captured before DNAT, echoed so the ingress node can un-DNAT.
pub const GENEVE_OPT_TYPE_FRONT_ECHO: u8 = 0x02;
/// IPv6 address-option total length: 4-byte TLV header, 16-byte address,
/// 2-byte wire-order port, 2 bytes of padding (RFC 8926 SS3.4 word multiple).
/// Both option types use this shape for IPv6 pods/fronts.
pub const ADDR_OPT_V6_LEN: usize = 24;
/// IPv4 address-option total length: 4-byte TLV header, 4-byte address,
/// 2-byte wire-order port, 2 bytes of padding. The type is shared with the
/// 24-byte form; the TLV length word (2 vs 5) and the length the kernel
/// reports for the whole option tell the decoder which one it has.
pub const ADDR_OPT_V4_LEN: usize = 12;

const ADDR_OPT_V6_LEN_WORD: u8 = (ADDR_OPT_V6_LEN as u8 - 4) / 4;
const ADDR_OPT_V4_LEN_WORD: u8 = (ADDR_OPT_V4_LEN as u8 - 4) / 4;

/// Builds an IPv6 address option of type `opt_type`. `port` is wire-order
/// (`wire_port`).
#[inline(always)]
pub fn encode_addr_option_v6(opt_type: u8, ip: &[u8; 16], port: u16) -> [u8; ADDR_OPT_V6_LEN] {
    let mut opt = [0u8; ADDR_OPT_V6_LEN];
    opt[0..2].copy_from_slice(&GENEVE_OPT_CLASS.to_ne_bytes());
    opt[2] = opt_type;
    opt[3] = ADDR_OPT_V6_LEN_WORD;
    opt[4..20].copy_from_slice(ip);
    opt[20..22].copy_from_slice(&port.to_ne_bytes());
    opt
}

/// Builds an IPv4 address option of type `opt_type`. `wire_ip` is the
/// wire-token IPv4 address (`ipv4_mapped_v6`'s input), `port` wire-order.
#[inline(always)]
pub fn encode_addr_option_v4(opt_type: u8, wire_ip: u32, port: u16) -> [u8; ADDR_OPT_V4_LEN] {
    let mut opt = [0u8; ADDR_OPT_V4_LEN];
    opt[0..2].copy_from_slice(&GENEVE_OPT_CLASS.to_ne_bytes());
    opt[2] = opt_type;
    opt[3] = ADDR_OPT_V4_LEN_WORD;
    opt[4..8].copy_from_slice(&wire_ip.to_ne_bytes());
    opt[8..10].copy_from_slice(&port.to_ne_bytes());
    opt
}

/// An address option in the shortest form its family allows. An enum rather
/// than a length-tagged buffer because the BPF option helpers need a
/// compile-time size per call site.
pub enum AddrOption {
    V4([u8; ADDR_OPT_V4_LEN]),
    V6([u8; ADDR_OPT_V6_LEN]),
}

impl AddrOption {
    /// 12 bytes for an IPv4-mapped `ip`, 24 otherwise.
    #[inline(always)]
    pub fn new(opt_type: u8, ip: &[u8; 16], port: u16) -> Self {
        match unmap_ipv4(ip) {
            Some(wire_ip) => Self::V4(encode_addr_option_v4(opt_type, wire_ip, port)),
            None => Self::V6(encode_addr_option_v6(opt_type, ip, port)),
        }
    }
}

/// Reads `(address, port)` back out of an address option. `opt_len` is the
/// option length `bpf_skb_get_tunnel_opt` returned (negative on error);
/// `opt` is the 24-byte buffer it filled. `None` unless class, type, the
/// length word and `opt_len` form one of exactly two valid combinations
/// (24 B with word 5, 12 B with word 2). An IPv4 address comes back
/// IPv4-mapped, matching every map key.
#[inline(always)]
pub fn decode_addr_option(
    opt_type: u8,
    opt: &[u8; ADDR_OPT_V6_LEN],
    opt_len: i64,
) -> Option<([u8; 16], u16)> {
    if opt[0..2] != GENEVE_OPT_CLASS.to_ne_bytes() || opt[2] != opt_type {
        return None;
    }
    if opt_len == ADDR_OPT_V6_LEN as i64 && opt[3] == ADDR_OPT_V6_LEN_WORD {
        let ip: [u8; 16] = opt[4..20].try_into().ok()?;
        Some((ip, u16::from_ne_bytes([opt[20], opt[21]])))
    } else if opt_len == ADDR_OPT_V4_LEN as i64 && opt[3] == ADDR_OPT_V4_LEN_WORD {
        let wire_ip = u32::from_ne_bytes([opt[4], opt[5], opt[6], opt[7]]);
        Some((
            ipv4_mapped_v6(wire_ip),
            u16::from_ne_bytes([opt[8], opt[9]]),
        ))
    } else {
        None
    }
}

/// Bytes a Geneve-encapsulated inner L3 packet grows by on the underlay: the
/// outer IP, UDP, the 8-byte Geneve header, and the options (geneve0 is an L3
/// device: no inner Ethernet header). The kernel's tunnel PMTU check
/// admits inner L3 packets up to `underlay_mtu - geneve_overhead(..)`; the
/// loader sets no `geneve0` MTU (an external device defaults to ~64 KiB), so
/// this is the only size budget. The pod MTU must hold for the largest option
/// the node can send: `ADDR_OPT_V6_LEN` if any pod or front is IPv6,
/// `ADDR_OPT_V4_LEN` on an IPv4-only node.
pub const fn geneve_overhead(outer_ipv6: bool, opt_len: usize) -> usize {
    let outer_ip = if outer_ipv6 { 40 } else { 20 };
    outer_ip + 8 + 8 + opt_len
}

/// The only slot a front has until multi-endpoint selection exists.
pub const FRONT_SLOT_FIRST: u16 = 0;

/// The `FRONT_ENDPOINTS` key to read for a packet whose front resolved to
/// `meta`: slot 0 of the live generation. `None` when `count == 0`, so a
/// front with no endpoints fails closed instead of reading a slot that
/// belongs to no generation.
pub fn front_endpoint_key(front: LbFrontKey, meta: FrontMeta) -> Option<FrontEndpointKey> {
    if meta.count == 0 {
        return None;
    }
    Some(FrontEndpointKey {
        front,
        generation: meta.generation,
        slot: FRONT_SLOT_FIRST,
        _pad: 0,
    })
}

/// Host-specific runtime config the loader fills in after attach (an
/// ifindex isn't known until then). Single entry (`CONFIG` map). Per-uplink
/// data (ifindex, L2 header length) lives in `UplinkConfig`/`UPLINK_CONFIG`
/// instead, since a node can admit client traffic on more than one uplink
/// at once (`docs/decisions/servicelb-multi-symmetric-uplink.md`) --
/// `geneve0` stays the single Geneve relay device this dataplane targets
/// regardless of how many uplinks are configured.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    pub geneve_ifindex: u32,
    /// Current idle-GC parity of UDP `FLOW_TABLE` rows (`GcParity`); written
    /// only by the controller's sweep, which flips it after deleting every row
    /// whose `FLOW_FLAG_UDP_PARITY` bit differs.
    pub udp_parity: u8,
    /// Same as `udp_parity`, for the TCP backstop sweep.
    pub tcp_parity: u8,
    /// Nonzero once `NODE_ALLOW` holds the cluster's node addresses; until
    /// then the egress fragment drop passes everything.
    pub node_allow_ready: u8,
    pub _pad: [u8; 1],
    /// Cluster-wide secret keying `flow_hash`; every node must hold the same
    /// value or backend selection disagrees across ingress nodes. Never log.
    pub flow_hash_seed: u64,
    /// Cluster pod CIDR per family; unset (`PodCidr::default()`) when the
    /// operator configured none for that family.
    pub pod_cidr_v4: PodCidr,
    pub pod_cidr_v6: PodCidr,
}

/// `UPLINK_CONFIG`'s value, keyed by ifindex: a hit is simultaneously
/// admission (this ifindex is a configured `--uplink-iface`) and the L2
/// header length to parse that uplink's packets with
/// (`uplink_l2_header_len`'s result for its ARPHRD type) --
/// `docs/decisions/servicelb-multi-symmetric-uplink.md`. Bounded to N
/// configured uplinks, not a raw-ifindex-sized array: ifindex values the
/// host assigns aren't guaranteed contiguous or small.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkConfig {
    pub l2_hlen: u32,
}

/// `FWD_PENDING`/`FLOW_TABLE`'s forward-tagged value: the backend identity
/// `FRONT_ENDPOINTS` resolved for this flow, plus which physical uplink
/// admitted it. The multi-uplink symmetric-return redirect
/// (`try_geneve_decap_return`) needs this to send the reply back out the
/// SAME uplink the client's packet arrived on -- `CONFIG` no longer names a
/// single uplink to fall back on (`docs/decisions/
/// servicelb-multi-symmetric-uplink.md`). Deliberately NOT a field added
/// onto `LbFrontBackend` itself: that type is also part of `FrontEndpoint`,
/// a Service->Pod mapping the controller reconciles with no notion of which
/// uplink admitted any given packet, so folding a per-packet runtime field
/// into it would force the controller's Service-watching code to carry and
/// diff a value that's meaningless there.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardFlowValue {
    pub backend: LbFrontBackend,
    pub ingress_ifindex: u32,
    /// Wire-order port the backend node DNATs to, pinned with the pod so a
    /// flow keeps its target port when its front is re-pointed or drained.
    pub target_port: u16,
    /// `FLOW_FLAG_*` bits. Sits at the same offset as `RevFlowValue::flags`
    /// so `FlowValue::flags` reads either role.
    pub flags: u16,
}

/// Union of the three roles `FLOW_TABLE` stores, discriminated by the
/// `FlowDirection` tag in its key. `forward` is the promoted,
/// established-affinity value `FWD_MAIN` used to store; `reverse` is the
/// backend-side un-DNAT conntrack value `REV_FLOW` used to store;
/// `port_memo` persists a backend-src-port remap decision so it survives
/// unrelated LRU churn instead of being re-derived per packet.
/// Callers must only ever read the field matching the key's own tag -- the
/// other field's bytes are whatever the last write to that slot happened to
/// leave there, exactly like reading the wrong arm of any tagged union.
#[repr(C)]
#[derive(Clone, Copy)]
pub union FlowValue {
    pub forward: ForwardFlowValue,
    pub reverse: RevFlowValue,
    pub port_memo: PortMemoValue,
}

/// Constructors are the only sanctioned way to build a `FlowValue`: each starts
/// from all-zero bytes, so no uninitialized eBPF stack reaches the map when
/// the chosen arm is smaller than the union.
impl FlowValue {
    const fn zeroed() -> Self {
        Self {
            forward: ForwardFlowValue {
                backend: LbFrontBackend {
                    backend_node_ip: [0; 16],
                    pod_ip: [0; 16],
                },
                ingress_ifindex: 0,
                target_port: 0,
                flags: 0,
            },
        }
    }

    /// The `FLOW_FLAG_*` word of a `Forward` or `Reverse` row (not a
    /// `PortMemo` row, which has none). Both arms keep it at offset 38; the
    /// asserts below pin that.
    pub fn flags(&self) -> u16 {
        // SAFETY: every arm is padding-free plain data, so any bytes are a
        // valid `u16`; the layout asserts below make the `forward` arm's
        // `flags` the same bytes as the `reverse` arm's.
        unsafe { self.forward.flags }
    }

    pub const fn from_forward(forward: ForwardFlowValue) -> Self {
        let mut v = Self::zeroed();
        v.forward = forward;
        v
    }

    pub const fn from_reverse(reverse: RevFlowValue) -> Self {
        let mut v = Self::zeroed();
        v.reverse = reverse;
        v
    }

    pub const fn from_port_memo(port_memo: PortMemoValue) -> Self {
        let mut v = Self::zeroed();
        v.port_memo = port_memo;
        v
    }
}

// `zeroed` initialises only the `forward` arm; every byte of the union is
// zeroed only if that arm spans it, so uninitialised stack never reaches
// FLOW_TABLE through a smaller arm.
const _: () = assert!(size_of::<ForwardFlowValue>() == size_of::<FlowValue>());
const _: () = assert!(size_of::<FlowValue>() == 40);
const _: () = assert!(
    core::mem::offset_of!(ForwardFlowValue, flags) == core::mem::offset_of!(RevFlowValue, flags)
);

/// Backend-side reverse-flow: captured at decap+DNAT time (step 4, BEFORE
/// the dst rewrite) so the egress classifier (step 6) can recover the
/// ingress node and the original front to echo, since by the time it runs the
/// packet's own header no longer carries the front -- DNAT already overwrote
/// it (`ebpf-lb-dataplane.md`, Conntrack & affinity).
///
/// `original_client_port` backs Decision 3's un-remap: when the forward
/// decap below remapped the backend-facing source port to keep this key
/// unique (two Services sharing a backend Pod:targetPort, client reusing
/// one source port across both), the egress classifier restores the
/// client's real port here before the packet leaves this node -- the
/// ingress node's own return-decap step has no knowledge of any backend-
/// local remap and must see the true client port in the inner dst.
///
/// `ingress_node_ip`/`front_ip` are `[u8; 16]`, not bare `u32`: `ingress_node_ip`
/// is `set_tunnel_remote`'s dual-stack node address (v4-mapped or genuine v6);
/// `front_ip` is the inner packet's own front address, genuine v6 for a v6 flow,
/// `ipv4_mapped_v6`-embedded for a v4 one -- both share `FLOW_TABLE`'s
/// dual-stack key/value shape throughout, unmapped back with `unmap_ipv4`
/// only at the specific sites that need the v4 wire-token form (e.g. a v4
/// `rewrite_ip_port` call).
#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
pub struct RevFlowValue {
    pub ingress_node_ip: [u8; 16],
    pub front_ip: [u8; 16],
    pub front_port: u16,
    pub original_client_port: u16,
    pub _pad: u16,
    /// `FLOW_FLAG_*` bits.
    pub flags: u16,
}

/// Backend-side persisted port-remap decision, keyed under
/// `FlowDirection::PortMemo` on the flow's natural (client, real client
/// port, pod, target port) tuple. `resolve_backend_src_port`'s occupancy
/// probe only guarantees a STABLE answer while every occupant in its probe
/// window stays alive; without this memo, an LRU eviction of some unrelated
/// occupant at an earlier probe index between two packets of the same flow
/// makes a fresh probe land on a DIFFERENT port than the one already in use
/// -- breaking the reverse path mid-connection. See
/// `backend_port_resolution`'s doc comment.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PortMemoValue {
    pub backend_src_port: u16,
}

/// The pod's SYN-ACK sequence number, once a pending row has seen it. A row is
/// promoted on TCP only by the client ACK that acknowledges it
/// (`pending_client_step`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SynAck {
    /// Host byte order; meaningful only when `seen` is non-zero.
    pub seq: u32,
    pub seen: u8,
    pub _pad: [u8; 3],
}

impl SynAck {
    pub const fn recorded(seq: u32) -> Self {
        Self {
            seq,
            seen: 1,
            _pad: [0; 3],
        }
    }

    pub const fn seq(&self) -> Option<u32> {
        if self.seen != 0 {
            Some(self.seq)
        } else {
            None
        }
    }
}

/// `FWD_PENDING` value: a forward pin that no return leg has confirmed yet.
/// `ForwardFlowValue` has no spare bytes, so the handshake state rides beside
/// it; the pending map's value width is independent of `FLOW_TABLE`'s.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingForwardValue {
    pub flow: ForwardFlowValue,
    pub synack: SynAck,
}

/// `REV_PENDING` value: a `Reverse` or `PortMemo` row (the arm the key's
/// `FlowDirection` tag names) that no return leg has confirmed yet. The key
/// is a plain `FlowKey`, so promotion moves the row to `FLOW_TABLE` under the
/// same key. `synack` is used only by `Reverse` rows.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PendingReverseValue {
    pub row: FlowValue,
    pub synack: SynAck,
}

/// Emits `aya::Pod` for a `#[repr(C)]` map type plus a compile-time proof that
/// it has no padding: `Pod` promises every byte is initialized and
/// deterministic, so a compiler-inserted padding byte would reach the kernel's
/// raw-byte key hashing/compare uninitialized. A struct lists its fields and
/// the assert requires `size_of` to equal their summed sizes; a union lists its
/// arms and the assert requires `size_of` to equal the largest arm (each arm
/// is itself padding-free via its own `impl_pod!`). The assert is emitted on
/// every build of the crate; only the `Pod` impl needs the `user` feature.
macro_rules! impl_pod {
    ($t:ident { $($f:ident : $ft:ty),+ $(,)? }) => {
        #[cfg(feature = "user")]
        // SAFETY: `#[repr(C)]`, every field is plain integer/array data (or a
        // nested Pod), and the assert below proves there is no padding, so
        // all bytes are initialized and any bit pattern is valid.
        unsafe impl aya::Pod for $t {}
        const _: () = assert!(
            core::mem::size_of::<$t>() == 0 $(+ core::mem::size_of::<$ft>())+,
            concat!(stringify!($t), " has padding; add explicit `_pad` fields")
        );
    };
    (union $t:ident { $($f:ident : $ft:ty),+ $(,)? }) => {
        #[cfg(feature = "user")]
        // SAFETY: `#[repr(C)]` union whose arms are all padding-free Pod; the
        // assert proves its size is the largest arm, so it adds no bytes of
        // its own.
        unsafe impl aya::Pod for $t {}
        const _: () = assert!(
            core::mem::size_of::<$t>() == {
                let mut max = 0;
                $(
                    if core::mem::size_of::<$ft>() > max {
                        max = core::mem::size_of::<$ft>();
                    }
                )+
                max
            },
            concat!(stringify!($t), " is larger than its largest arm")
        );
    };
}

impl_pod!(LbFrontKey {
    front_ip: [u8; 16],
    front_port: u16,
    proto: u8,
    _pad: u8
});
impl_pod!(SourceRangeData {
    front: LbFrontKey,
    client: [u8; 16]
});
impl_pod!(LbFrontBackend {
    backend_node_ip: [u8; 16],
    pod_ip: [u8; 16]
});
impl_pod!(FrontMeta {
    generation: u32,
    count: u16,
    flags: u16,
    local_count: u16,
    _pad: u16
});
impl_pod!(FrontEndpointKey {
    front: LbFrontKey,
    generation: u32,
    slot: u16,
    _pad: u16
});
impl_pod!(FrontEndpoint {
    backend: LbFrontBackend,
    target_port: u16,
    flags: u16,
    _pad: [u8; 4]
});
impl_pod!(ForwardFlowValue {
    backend: LbFrontBackend,
    ingress_ifindex: u32,
    target_port: u16,
    flags: u16
});
impl_pod!(Config {
    geneve_ifindex: u32,
    udp_parity: u8,
    tcp_parity: u8,
    node_allow_ready: u8,
    _pad: [u8; 1],
    flow_hash_seed: u64,
    pod_cidr_v4: PodCidr,
    pod_cidr_v6: PodCidr
});
impl_pod!(PodCidr {
    addr: [u8; 16],
    mask: [u8; 16],
    set: u8,
    _pad: [u8; 7]
});
impl_pod!(UplinkConfig { l2_hlen: u32 });
impl_pod!(RevFlowValue {
    ingress_node_ip: [u8; 16],
    front_ip: [u8; 16],
    front_port: u16,
    original_client_port: u16,
    _pad: u16,
    flags: u16
});
impl_pod!(PortMemoValue {
    backend_src_port: u16
});
impl_pod!(union FlowValue { forward: ForwardFlowValue, reverse: RevFlowValue, port_memo: PortMemoValue });
impl_pod!(SynAck {
    seq: u32,
    seen: u8,
    _pad: [u8; 3]
});
impl_pod!(PendingForwardValue {
    flow: ForwardFlowValue,
    synack: SynAck
});
impl_pod!(PendingReverseValue {
    row: FlowValue,
    synack: SynAck
});

/// Safe union-arm readers for the userspace/controller side (the eBPF side
/// already inlines these same reads directly at each of its few call sites,
/// e.g. `flow_table_get_forward` in `beep-ebpf`). Gated to `user` rather than
/// exposed unconditionally so `beep-ebpf`'s call sites keep naming their own
/// `unsafe` read inline instead of going through a wrapper only one side of
/// the boundary needs.
#[cfg(feature = "user")]
impl FlowValue {
    /// Reads the `forward` arm. Caller must already know from the
    /// `FlowKey` tag byte that this slot was written under
    /// `FlowDirection::Forward` -- reading the wrong arm returns whatever
    /// bytes the last write into that union slot happened to leave there.
    pub fn as_forward(&self) -> ForwardFlowValue {
        // SAFETY: every arm is padding-free `Copy` integer/array data (see
        // `impl_pod!`), so any bytes are a valid value of any arm; a wrong
        // arm yields wrong data, not UB.
        unsafe { self.forward }
    }

    /// As `as_forward`, for a `Reverse`-tagged row.
    pub fn as_reverse(&self) -> RevFlowValue {
        // SAFETY: as `as_forward`.
        unsafe { self.reverse }
    }

    /// As `as_forward`, for a `PortMemo`-tagged row.
    pub fn as_port_memo(&self) -> PortMemoValue {
        // SAFETY: as `as_forward`.
        unsafe { self.port_memo }
    }
}

/// Flow-table admission: forward-path decision (`beep-ebpf`'s
/// `try_uplink_ingress`, `docs/decisions/servicelb-flow-admission-affinity.md`).
/// A new flow is minted ONLY into the small, flood-exposed PENDING tier --
/// this enum has no variant that writes MAIN, so an off-path flood of
/// forward-only packets (never observed on the return leg) structurally
/// cannot populate MAIN no matter how many distinct tuples it tries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardAdmission {
    /// Already established in MAIN -- the lookup that found it already
    /// refreshed its LRU recency; nothing else to write.
    Established,
    /// No MAIN entry -- (re)mint the PENDING entry, the only place a new
    /// flow is ever created.
    MintPending,
}

/// `in_main`: result of a `FLOW_TABLE.get(key)` lookup.
pub fn forward_admission(in_main: bool) -> ForwardAdmission {
    if in_main {
        ForwardAdmission::Established
    } else {
        ForwardAdmission::MintPending
    }
}

/// FWD_PENDING affinity-pin decision (`beep-ebpf`'s
/// `try_uplink_ingress_headers`, inside the `ForwardAdmission::MintPending`
/// branch). The front's endpoint is re-resolved on every pre-promotion packet, so
/// without this guard a later packet of the same not-yet-promoted flow could
/// silently re-pin a different backend before promotion copies the PENDING
/// value into FLOW_TABLE -- once a flow is established, that would mean
/// mid-connection packets landing on a different backend than the one that
/// answered its first packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FwdPendingPin {
    /// No PENDING entry yet -- pin `candidate`, the backend (plus the
    /// admitting uplink's ifindex) just resolved for this (first) packet of
    /// the flow.
    Insert(ForwardFlowValue),
    /// Already pinned by an earlier packet -- leave it untouched.
    Keep,
}

/// `existing`: result of a `FWD_PENDING.get(flow_key)` lookup. `candidate`:
/// the backend `FRONT_ENDPOINTS` resolved for the current packet, plus the
/// ifindex it was admitted on.
pub fn fwd_pending_affinity_pin(
    existing: Option<ForwardFlowValue>,
    candidate: ForwardFlowValue,
) -> FwdPendingPin {
    match existing {
        Some(_) => FwdPendingPin::Keep,
        None => FwdPendingPin::Insert(candidate),
    }
}

/// Flow-table admission: return-path decision (`beep-ebpf`'s
/// `try_geneve_decap_return`, step 7). A MAIN hit is already-established and
/// authorized outright. A PENDING hit authorizes the packet (its reply is
/// still translated) but does not by itself promote: `pending_return_step`
/// decides that. A miss in both tiers is stale or spoofed and must drop, same
/// as the pre-split single-table behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReturnAuthorization {
    Established,
    Pending,
    Drop,
}

/// `in_main`/`in_pending`: results of `FLOW_TABLE.get(key)`/`FWD_PENDING.get(key)`
/// lookups. Callers should short-circuit the PENDING lookup when `in_main`
/// is already true (the established/happy-path case costs one lookup, not
/// two).
pub fn return_authorization(in_main: bool, in_pending: bool) -> ReturnAuthorization {
    if in_main {
        ReturnAuthorization::Established
    } else if in_pending {
        ReturnAuthorization::Pending
    } else {
        ReturnAuthorization::Drop
    }
}

/// What one packet does to a pending (unconfirmed) row, on either node role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingStep {
    /// Leave the pending row as is.
    Keep,
    /// Store the pod's SYN-ACK sequence number (host order) in the pending
    /// row; the handshake is not complete yet.
    RecordSynAck(u32),
    /// The flow is confirmed: move its row into `FLOW_TABLE`.
    Promote,
}

/// Decision for a pod->client packet that matched a pending row.
///
/// UDP has no handshake, so the pod's first reply confirms the flow. For TCP a
/// SYN-ACK only records its sequence number: a client that never completes
/// the handshake (a SYN sweep, a spoofed source) must not reach `FLOW_TABLE`.
/// A pod segment that has ACK but neither SYN nor RST is sent only by a pod
/// socket that already completed the handshake, so it confirms the flow, but
/// only when no SYN-ACK was recorded (its pending row was evicted and
/// re-minted between the SYN-ACK and the client's ACK, or the pod speaks
/// first). Once a SYN-ACK sequence is recorded, only the client's matching ACK
/// promotes: a pod ACK is forgeable by anyone who can inject toward a pod's
/// reply path, and the recorded sequence is what proves the client answered.
/// `seq` is the segment's sequence number in host order.
pub fn pending_return_step(proto: u8, tcp_flags: u8, seq: u32, synack: SynAck) -> PendingStep {
    if proto != IPPROTO_TCP {
        return PendingStep::Promote;
    }
    let (syn, ack, rst) = (
        tcp_flags & TCP_FLAG_SYN != 0,
        tcp_flags & TCP_FLAG_ACK != 0,
        tcp_flags & TCP_FLAG_RST != 0,
    );
    if rst || !ack {
        PendingStep::Keep
    } else if syn {
        PendingStep::RecordSynAck(seq)
    } else if synack.seen != 0 {
        PendingStep::Keep
    } else {
        PendingStep::Promote
    }
}

/// Decision for a client->pod packet that matched a pending row: only a TCP
/// ACK (no SYN, no RST) acknowledging exactly the recorded SYN-ACK completes
/// the handshake. Blind guessing a 32-bit ISN is what keeps a spoofed source
/// out. `ack` is the segment's acknowledgement number in host order.
pub fn pending_client_step(proto: u8, tcp_flags: u8, ack: u32, synack: SynAck) -> PendingStep {
    let plain_ack = tcp_flags & (TCP_FLAG_ACK | TCP_FLAG_SYN | TCP_FLAG_RST) == TCP_FLAG_ACK;
    match synack.seq() {
        Some(seq) if proto == IPPROTO_TCP && plain_ack && ack == seq.wrapping_add(1) => {
            PendingStep::Promote
        }
        _ => PendingStep::Keep,
    }
}

/// Uplink-egress return-path admission (`beep-ebpf`'s
/// `try_uplink_egress_return`, hook 3): whether a packet leaving the node on
/// the physical uplink is one of this node's own backend Pods replying to a
/// client, checked BEFORE the ~38-byte FLOW_TABLE conntrack key is even built.
/// This hook sees ALL uplink egress traffic, not just beep's, so most
/// packets take the `NotBackendTraffic` branch and must never pay for a
/// FLOW_TABLE lookup at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressReturnAdmission {
    /// Source is not one of this node's backend Pods -- not beep's
    /// traffic, pass through untouched.
    NotBackendTraffic,
    /// Source IS one of this node's backend Pods -- proceed to the
    /// FLOW_TABLE lookup.
    BackendTraffic,
}

/// `is_backend_pod`: `POD_TARGETS.get(src_ip)` membership on the packet's
/// SOURCE ADDRESS ONLY -- deliberately not its port. `POD_TARGETS` is keyed
/// on pod IP alone precisely so this stays true across a rolling update or a
/// targetPort edit: a flow only ever earns a FLOW_TABLE entry because the
/// forward path already found its pod in this same map, so admitting on
/// membership alone can never drop a live flow whose target port has since
/// changed -- comparing the port too would couple this gate to a value that
/// can change out from under an established flow. This is a structural
/// guarantee, not just a documented convention: the signature takes no port,
/// so no caller can wire one in without changing this function itself.
pub fn egress_return_admission(is_backend_pod: bool) -> EgressReturnAdmission {
    if is_backend_pod {
        EgressReturnAdmission::BackendTraffic
    } else {
        EgressReturnAdmission::NotBackendTraffic
    }
}

/// `TC_ACT_OK` / `TC_ACT_SHOT` (kernel uapi, stable), so the early verdict of
/// hook 3's reverse lookup is testable on the host.
pub const TC_ACT_OK_VERDICT: i32 = 0;
pub const TC_ACT_SHOT_VERDICT: i32 = 2;

/// Hook 3's verdict after the FLOW_TABLE reverse lookup for a packet already
/// confirmed `EgressReturnAdmission::BackendTraffic`, or `None` to proceed
/// with the un-DNAT + re-encap. Only a Reverse hit positively identifies a
/// reply to a beep flow; a miss is indistinguishable between a fresh outbound
/// connection from an address in `POD_TARGETS` (a hostNetwork backend's pod IP
/// IS the node's own address, so all of the node's own egress lands here) and
/// a reply whose entry was evicted. beep acts only on packets it positively
/// identifies, so a miss passes untouched. `Err` means the full `FLOW_TABLE`
/// refused the row's promotion: drop, since passing would leak the pod's
/// address as the source.
pub fn egress_return_early_verdict<T>(lookup: &Result<Option<T>, ()>) -> Option<i32> {
    match lookup {
        Err(()) => Some(TC_ACT_SHOT_VERDICT),
        Ok(None) => Some(TC_ACT_OK_VERDICT),
        Ok(Some(_)) => None,
    }
}

/// `skb->mark` value `try_geneve_decap_return` stamps on the final,
/// already-un-DNAT'd, client-bound packet just before its `bpf_redirect`
/// back onto the physical uplink. That redirect re-enters the SAME uplink's
/// egress pipeline, so `try_uplink_egress_return` (hook 3) sees this packet
/// a second time with `src == front_ip`. When a Service's front address and
/// port equal a hostNetwork backend Pod's own address and target port
/// (same-node ingress+backend), that second pass passes the `POD_TARGETS`
/// gate AND builds exactly the live flow's Reverse key, so it hits the row and
/// is re-encapsulated again instead of leaving the node. This mark lets hook 3
/// skip its own redirected-back packet before that admission check ever runs.
/// Kept clear of the mark bits owned by kube-proxy (`0x0000c000`), Cilium
/// (`0x00000f00`), Tailscale (`0x00ff0000`) and Calico (`0xffff0000`): a mark
/// overlapping them could match or be rewritten by their rules.
pub const REDIRECTED_RETURN_MARK: u32 = 0x0000_3000;

/// Hook 3's very first gate, run before `egress_return_admission`: is this
/// packet the one `try_geneve_decap_return` already fully processed and
/// redirected back onto the uplink (see `REDIRECTED_RETURN_MARK`)? If so it
/// must pass through untouched -- it is not a backend Pod's reply at all,
/// regardless of what `POD_TARGETS.get(ip_src)` says.
pub fn is_redirected_return_mark(mark: u32) -> bool {
    mark == REDIRECTED_RETURN_MARK
}

/// Inbound decap-forward pod-membership gate (`beep-ebpf`'s
/// `try_geneve_decap_forward`, hook 4) -- the egress-side analogue of
/// `EgressReturnAdmission` above, mirrored onto the opposite hook.
/// The front's `FRONT_ENDPOINTS` entry only confirms this node hosts SOME
/// backend for the front; it never confirms the specific `pod_ip` the
/// ingress node stamped into the Geneve option is still one of this node's
/// own pods. Under cross-node convergence drift a lagging ingress can replay
/// a stale forward pin naming a pod IP that's since been evicted here and
/// reused by an unrelated pod -- trusting it unconditionally misdelivers to
/// that live, unrelated workload instead of dropping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecapForwardPodAdmission {
    /// `pod_ip` is not a member of this node's current `POD_TARGETS` --
    /// drop rather than DNAT+deliver to a pod this node no longer owns.
    Drop,
    /// `pod_ip` is a current member -- proceed with the DNAT+deliver.
    Deliver,
}

/// `is_local_pod`: `POD_TARGETS.get(pod_ip)` membership on the Geneve
/// option's stamped pod IP alone -- deliberately the same pod-IP-only key
/// `egress_return_admission` gates on for `try_uplink_egress_return`, not a
/// (front tuple, pod_ip) pair. `POD_TARGETS` has exactly one membership
/// notion today (this node's current backend Pods), and reusing it here
/// makes the delivery node -- not the ingress node -- the authoritative
/// consistency point for both directions of a flow with the same map.
pub fn decap_forward_pod_admission(is_local_pod: bool) -> DecapForwardPodAdmission {
    if is_local_pod {
        DecapForwardPodAdmission::Deliver
    } else {
        DecapForwardPodAdmission::Drop
    }
}

/// Outer Geneve tunnel-source attestation, checked first in both
/// `geneve_ingress` branches (`try_geneve_decap_forward`/`_return`) --
/// before either function's own admission gate above ever runs. With
/// `rp_filter=0` node-wide (`docs/decisions/geneve-rp-filter-disable.md`),
/// the kernel backstop that would otherwise drop an outer packet with a
/// spoofed source is gone; the outer tunnel source (as decap'd by
/// `bpf_skb_get_tunnel_key`, `remote_ipv4` or `remote_ipv6` depending on the
/// underlay's family -- `tunnel_remote_addr` above) is the only remaining
/// thing to check it against. A miss here is dropped, not passed through as
/// unrelated traffic the way `EgressReturnAdmission::NotBackendTraffic` is
/// -- unlike that hook, `geneve_ingress` sees only beep's own Geneve VNIs,
/// so an unknown outer source is never legitimate non-beep traffic, only a
/// spoof or a not-yet-converged peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerNodeAdmission {
    /// The outer tunnel source is not a member of this node's current
    /// `NODE_ALLOW` -- drop rather than decap+deliver traffic whose outer
    /// tunnel source cannot be attested.
    Drop,
    /// The outer tunnel source is a known peer -- proceed with the decap.
    Continue,
}

/// `is_known_peer`: `NODE_ALLOW.get(tunnel_remote_addr(..))` membership. Same
/// existence-only shape as `decap_forward_pod_admission`'s `is_local_pod`
/// above -- membership alone is checked, never a second field, so a peer
/// node's address staying in the cluster's Node set is sufficient regardless
/// of which VNI (forward or return) the packet arrived on.
pub fn peer_node_admission(is_known_peer: bool) -> PeerNodeAdmission {
    if is_known_peer {
        PeerNodeAdmission::Continue
    } else {
        PeerNodeAdmission::Drop
    }
}

/// Where an IPv4 packet sits in a fragmented datagram. Only a `Whole` packet
/// is guaranteed to carry a valid L4 header at `IHL*4`; a `NonFirst` fragment's
/// "L4 header" is arbitrary payload bytes an attacker controls, and a `First`
/// fragment's header describes a datagram that can never be steered whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv4Fragment {
    Whole,
    First,
    NonFirst,
}

/// `flags_frag_off`: the IPv4 header's 16-bit flags + fragment-offset field in
/// HOST order (callers `u16::from_be` the raw load). DF and the reserved bit
/// are ignored; MF or a nonzero offset makes it a fragment.
pub fn ipv4_fragment(flags_frag_off: u16) -> Ipv4Fragment {
    const MF: u16 = 0x2000;
    const OFFSET_MASK: u16 = 0x1fff;
    if flags_frag_off & OFFSET_MASK != 0 {
        Ipv4Fragment::NonFirst
    } else if flags_frag_off & MF != 0 {
        Ipv4Fragment::First
    } else {
        Ipv4Fragment::Whole
    }
}

/// IPv6 next-header value of the Fragment extension header.
pub const IPPROTO_FRAGMENT: u8 = 44;

/// Whether an IPv6 Fragment header describes a real fragment. `offset_flags`:
/// the header's 16-bit offset/reserved/M field in HOST order. An "atomic
/// fragment" (offset 0, M clear) carries a whole datagram.
pub fn ipv6_is_real_fragment(offset_flags: u16) -> bool {
    offset_flags & 0xfff9 != 0
}

/// A pod CIDR in the dual-stack key space (a v4 range is the v4-mapped
/// `/96+n`), stored as address plus mask so the dataplane tests membership with
/// two 64-bit compares. `set == 0` means no range for this family: it contains
/// nothing.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PodCidr {
    pub addr: [u8; 16],
    pub mask: [u8; 16],
    pub set: u8,
    pub _pad: [u8; 7],
}

impl PodCidr {
    /// `addr` in the packet-key space (`ipv4_mapped_v6` of the wire token for a
    /// v4 range), `bits` the prefix length within that 128-bit space.
    pub fn new(addr: [u8; 16], bits: u8) -> Self {
        let mut mask = [0u8; 16];
        for (i, byte) in mask.iter_mut().enumerate() {
            let covered = (bits as usize).saturating_sub(i * 8).min(8);
            *byte = if covered == 0 {
                0
            } else {
                0xffu8 << (8 - covered)
            };
        }
        let mut masked = [0u8; 16];
        for i in 0..16 {
            masked[i] = addr[i] & mask[i];
        }
        PodCidr {
            addr: masked,
            mask,
            set: 1,
            _pad: [0; 7],
        }
    }

    pub fn contains(&self, ip: &[u8; 16]) -> bool {
        let halves = |b: &[u8; 16]| {
            (
                u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
                u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            )
        };
        let ((ip_lo, ip_hi), (mask_lo, mask_hi), (addr_lo, addr_hi)) =
            (halves(ip), halves(&self.mask), halves(&self.addr));
        self.set != 0 && ip_lo & mask_lo == addr_lo && ip_hi & mask_hi == addr_hi
    }
}

/// The `NODE_ALLOW` key of a packet-key-space address. `NODE_ALLOW` keys a v4
/// node as `ipv4_mapped_v6` of the HOST-order address (matching
/// `bpf_tunnel_key.remote_ipv4`), while packet addresses hold the raw wire
/// token; a genuine v6 address is the same in both.
pub fn node_allow_key(packet_addr: [u8; 16]) -> [u8; 16] {
    match unmap_ipv4(&packet_addr) {
        Some(wire) => ipv4_mapped_v6(u32::from_be(wire)),
        None => packet_addr,
    }
}

/// What the uplink egress hook does with a fragment of TCP/UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressFragmentVerdict {
    Pass,
    /// A backend pod's reply fragment about to leave with the pod's own
    /// address.
    Drop,
}

/// Fragments cannot be un-NATed (no L4 ports to key the reverse flow on), so a
/// backend pod's fragmented reply would leave the node with the raw pod source
/// address. Drop it only when beep is plainly responsible: the source is one
/// of this node's backend pods, is not a node address (a hostNetwork backend's
/// pod IP is its node's IP, and VXLAN/overlay outer packets carry node
/// addresses), and the destination is neither inside the pod CIDR nor a node
/// (in-cluster traffic is never beep's reply). Anything else passes, as does
/// everything while the node-address set is not yet loaded (`node_set_ready`
/// false: every source would look like a non-node) and any fragment whose
/// inner protocol is not TCP/UDP (`inner_is_tcp_udp`; ICMPv6 and the like are
/// never beep's replies).
pub fn egress_fragment_verdict(
    inner_is_tcp_udp: bool,
    node_set_ready: bool,
    src_is_pod_target: bool,
    src_is_node: bool,
    dst_in_pod_cidr: bool,
    dst_is_node: bool,
) -> EgressFragmentVerdict {
    if inner_is_tcp_udp
        && node_set_ready
        && src_is_pod_target
        && !src_is_node
        && !dst_in_pod_cidr
        && !dst_is_node
    {
        EgressFragmentVerdict::Drop
    } else {
        EgressFragmentVerdict::Pass
    }
}

/// VNI stamped on the forward leg (ingress -> backend). Host order.
pub const VNI_FWD: u32 = 100;
/// VNI stamped on the return leg (backend -> ingress). Host order.
pub const VNI_RET: u32 = 200;

/// What `geneve_ingress` does with a packet, decided by its VNI alone.
/// `geneve0` is an `external` device that accepts any VNI, and the
/// `NODE_ALLOW` outer-source check lives only inside the two beep branches --
/// so a VNI beep never emits must never be passed on, or any host reaching
/// UDP 6081 delivers a forged inner frame onto the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeneveVniClass {
    Forward,
    Return,
    /// Not a beep VNI: drop, regardless of the outer source.
    Drop,
}

pub fn geneve_vni_class(vni: u32) -> GeneveVniClass {
    match vni {
        VNI_FWD => GeneveVniClass::Forward,
        VNI_RET => GeneveVniClass::Return,
        _ => GeneveVniClass::Drop,
    }
}

/// Which checksum fixups a DNAT/un-DNAT address rewrite must run, decided
/// from whether the inner packet being rewritten is IPv4 or IPv6
/// (`beep-ebpf`'s `rewrite_ip_port`/`rewrite_ipv6_port`). IPv4 carries its
/// own header checksum that must be kept in sync with the rewritten
/// address; IPv6 has no such field at all, so attempting that same fixup on
/// a v6 header corrupts whatever real header/payload bytes happen to sit at
/// that offset instead of a checksum. Both families still need the L4
/// pseudo-header fixup (`BPF_F_PSEUDO_HDR`) -- only the IPv4-header-checksum
/// step differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressRewriteChecksums {
    /// Fix up both the IPv4 header checksum and the L4 pseudo-header.
    Ipv4HeaderAndL4Pseudo,
    /// IPv6 has no header checksum -- fix up only the L4 pseudo-header.
    L4PseudoOnly,
}

/// `is_ipv6`: which family the packet currently being rewritten belongs to.
pub fn address_rewrite_checksums(is_ipv6: bool) -> AddressRewriteChecksums {
    if is_ipv6 {
        AddressRewriteChecksums::L4PseudoOnly
    } else {
        AddressRewriteChecksums::Ipv4HeaderAndL4Pseudo
    }
}

/// Backend source-port remap, on-conflict-only (Decision 3,
/// `ai/extended-context/ebpf-lb-dataplane.md`). The backend's naive
/// reverse-flow key `(CLIENT_IP, SRC_PORT, PodIP, TargetPort, proto)`
/// collides when two Services with different front addresses (fronts) share
/// a backend Pod:targetPort and the client reuses one ephemeral source
/// port across both -- legal, since the two connections differ by remote
/// (front) address even though local port matches. Remapping the backend-
/// facing source port (not the client's real IP -- that would destroy
/// real-client-IP-at-L3, ADR servicelb-ebpf-geneve-dataplane.md) makes the
/// reverse key unique again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendPortDecision {
    /// No prior entry for this reverse key, or the prior entry belongs to
    /// the same front address (same flow refreshing) -- use the client's
    /// real source port unchanged.
    NoRemap,
    /// A different front address already holds this reverse key -- use
    /// this synthetic port instead, only on the backend-facing segment
    /// (un-remapped back to the real port on return).
    Remap(u16),
    /// Every candidate in the bounded probe window (`PROBE_LIMIT` tries)
    /// was already occupied in REV_FLOW -- e.g. an (N+1)th Service piling
    /// onto the same backend Pod:targetPort/client-port collision. The
    /// caller MUST drop the packet rather than fall back to an unprobed
    /// port: reusing an occupied reverse key silently reproduces the exact
    /// clobbering bug Decision 3 exists to close.
    Exhausted,
}

/// Upper bound on probe attempts in `resolve_backend_src_port`. Bounded so
/// the eBPF verifier can prove the loop terminates; small enough to keep
/// the per-packet map-lookup cost low. A single low-entropy hash derived
/// from the front address only guaranteed uniqueness for exactly 2
/// conflicting fronts (~14 bits of entropy -- 75008/91392 realistic front
/// pairs collided in simulation), so this many fronts piling onto one
/// backend Pod:targetPort/client-port combination is the realistic ceiling
/// this dataplane needs to survive without silently clobbering a live flow.
pub const PROBE_LIMIT: u16 = 16;

/// `existing_occupant`: the `(front, original_client_port)` identity already
/// stored under the naive reverse key, if any (`None` = first writer, no
/// conflict possible). Both fields matter: comparing front alone lets a
/// distinct flow through the same front, whose real source port happens to
/// equal some other flow's already-committed synthetic port, misread that
/// other flow's entry as its own earlier commit and silently clobber it.
/// `new_front`: the front address the current packet arrived through, in
/// `RevFlowValue`'s own stored `[u8; 16]` shape (a v4 front `ipv4_mapped_v6`-
/// embedded, a genuine v6 front as-is) -- widened from a bare `u32` once a
/// genuine (non-mapped) v6 front became possible to parse at all; comparing
/// only the wire-token `u32` a v4 front unmaps to would collapse every v6
/// front's identity to whatever garbage `unmap_ipv4` produces for a
/// non-mapped address.
/// `original_port`: the client's real source port -- excluded as a
/// candidate remap value so the remapped reverse key can never collide
/// with the natural (unremapped) one.
/// `is_reverse_key_taken`: probes REV_FLOW -- the actual source of
/// occupancy truth -- for whether a candidate synthetic port's resulting
/// reverse key is already held by some OTHER flow. Injectable so this
/// stays pure and unit-testable outside a kernel: `beep-ebpf` passes
/// a closure that performs the real map lookup; tests pass a closure over
/// a plain `HashSet`. `FnMut`, not `Fn`: the eBPF caller's closure patches a
/// hoisted key buffer's port bytes in place per candidate rather than
/// rebuilding the whole key from scratch every probe iteration.
pub fn resolve_backend_src_port(
    existing_occupant: Option<(([u8; 16], u16), u16)>,
    new_front: ([u8; 16], u16),
    original_port: u16,
    mut is_reverse_key_taken: impl FnMut(u16) -> bool,
) -> BackendPortDecision {
    if !occupant_conflicts(existing_occupant, new_front, original_port) {
        return BackendPortDecision::NoRemap;
    }
    let seed = synthetic_port_seed(new_front.0, new_front.1);
    let mut i: u16 = 0;
    while i < PROBE_LIMIT {
        let offset = seed.wrapping_add(i) % REMAP_PORT_RANGE;
        let candidate = REMAP_PORT_BASE.wrapping_add(offset);
        if candidate != original_port && !is_reverse_key_taken(candidate) {
            return BackendPortDecision::Remap(candidate);
        }
        i += 1;
    }
    BackendPortDecision::Exhausted
}

/// Whether an occupant already sitting on a candidate reverse key should
/// count as taken for `resolve_backend_src_port`'s probe (also used for the
/// natural-key check above it). Identity is `(front, original_client_port)`,
/// not front alone: comparing front only lets a genuinely distinct flow
/// through the SAME front, whose real source port happens to equal another
/// flow's already-committed synthetic remap port, be misread as "my own
/// earlier commit" -- it then skips re-probing and silently clobbers the
/// other flow's REV_FLOW entry, misdelivering that flow's return traffic. An
/// occupant matching on BOTH front and client port is our own earlier
/// packet's committed remap; anything else -- different front, or same
/// front with a different client port -- is a genuine conflict.
pub fn occupant_conflicts(
    occupant: Option<(([u8; 16], u16), u16)>,
    resolving_front: ([u8; 16], u16),
    resolving_client_port: u16,
) -> bool {
    matches!(occupant, Some(identity) if identity != (resolving_front, resolving_client_port))
}

/// The `occupant_conflicts` identity of a stored reverse row, or `None` when
/// the row is closed: a closed row only lingers for retransmits, so a new
/// connection may take its slot. Without this, rows lingering until the sweep
/// would pin the 16-slot remap window shut under a burst of short connections.
pub fn reverse_occupant(row: &RevFlowValue) -> Option<(([u8; 16], u16), u16)> {
    if row.flags & FLOW_FLAG_CLOSED != 0 {
        None
    } else {
        Some(((row.front_ip, row.front_port), row.original_client_port))
    }
}

/// Who holds a flow's natural reverse slot (the one keyed on its real client
/// port), which decides whether the port memo needs consulting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NaturalReverseSlot {
    /// A live row of this very flow (same front and original client port).
    /// A remapped flow's row sits at its synthetic port, so the flow is
    /// provably not remapped: no memo lookup is needed.
    Own,
    /// A live row of a different flow: this flow is, or must become, remapped.
    Other,
    /// No live row. The flow may still be remapped (its natural slot freed
    /// since), and only the memo knows, so the memo must be consulted. LRU can
    /// have evicted it, in which case the flow is re-probed.
    Free,
}

/// Classifies the natural reverse slot's occupant for the flow arriving
/// through `front` with `client_port`. A closed row counts as free
/// (`reverse_occupant`).
pub fn natural_reverse_slot(
    row: Option<&RevFlowValue>,
    front: ([u8; 16], u16),
    client_port: u16,
) -> NaturalReverseSlot {
    match row.and_then(reverse_occupant) {
        None => NaturalReverseSlot::Free,
        Some(identity) if identity == (front, client_port) => NaturalReverseSlot::Own,
        Some(_) => NaturalReverseSlot::Other,
    }
}

impl NaturalReverseSlot {
    /// Whether the memo lookup can be skipped and the natural key used as is.
    pub fn skips_port_memo(self) -> bool {
        matches!(self, NaturalReverseSlot::Own)
    }
}

/// IANA dynamic/private port range (RFC 6335 SS6) -- this dataplane
/// controls both ends of the backend<->Pod segment the remapped port is
/// visible on, so it doesn't need to avoid the client's own ephemeral
/// range at all, just be internally distinct.
pub const REMAP_PORT_BASE: u16 = 49152;
pub const REMAP_PORT_RANGE: u16 = u16::MAX - REMAP_PORT_BASE + 1; // 16384

/// Deterministic starting point for `resolve_backend_src_port`'s probe:
/// the same conflicting front always starts probing from the same offset,
/// so distinct fronts spread out across the port range instead of all
/// colliding on the same first guess. Deliberately NOT the final decision
/// on its own anymore (that was this fix's bug: two independently-computed
/// seeds can coincide, and did for the majority of realistic front pairs)
/// -- `resolve_backend_src_port`'s occupancy probe is what actually
/// guarantees uniqueness. Folds `front_ip`'s 4 words down to a `u32` before
/// mixing (XOR is order-independent and a v4-mapped address's fixed
/// `::ffff:0:0/96` prefix words fold to the same constant for every v4
/// front, so two v4 fronts collide under this folded formula exactly when
/// they collided under the pre-dual-stack formula that mixed the bare wire
/// `u32` directly -- this is not a behavior change for any v4 front).
fn synthetic_port_seed(front_ip: [u8; 16], front_port: u16) -> u16 {
    let folded = u32::from_ne_bytes(front_ip[0..4].try_into().unwrap())
        ^ u32::from_ne_bytes(front_ip[4..8].try_into().unwrap())
        ^ u32::from_ne_bytes(front_ip[8..12].try_into().unwrap())
        ^ u32::from_ne_bytes(front_ip[12..16].try_into().unwrap());
    let mixed = folded ^ folded.rotate_right(16) ^ (front_port as u32) ^ ((front_port as u32) << 3);
    (mixed as u16) % REMAP_PORT_RANGE
}

fn mix32(h: u32, w: u32) -> u32 {
    let h = (h ^ w).wrapping_mul(0x9E37_79B1);
    h ^ (h >> 15)
}

fn le_words(b: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

/// 32-bit hash of a flow's (client ip, client port, front) tuple, keyed by the
/// cluster-wide `Config::flow_hash_seed` so a client cannot precompute which
/// source ports land on one backend. The seed is mixed into the initial state
/// (not just XORed at the end), so it changes every intermediate value. This
/// is a cheap seeded mixer, not a PRF. Fixed-length and little-endian word
/// reads so every node and CPU computes the same value for the same flow and
/// seed. Hash once, then reduce with `slot_in_range` for as many ranges as
/// needed (e.g. all endpoints, then only node-local ones) without re-hashing.
pub fn flow_hash(seed: u64, client_ip: [u8; 16], client_port: u16, front: &LbFrontKey) -> u32 {
    let c = le_words(&client_ip);
    let f = le_words(&front.front_ip);
    let mut h = 0x811C_9DC5_u32;
    h = mix32(h, seed as u32);
    h = mix32(h, (seed >> 32) as u32);
    h = mix32(h, c[0]);
    h = mix32(h, f[0]);
    h = mix32(h, c[1]);
    h = mix32(h, f[1]);
    h = mix32(h, c[2]);
    h = mix32(h, f[2]);
    h = mix32(h, c[3]);
    h = mix32(h, f[3]);
    h = mix32(h, (client_port as u32) | ((front.front_port as u32) << 16));
    h = mix32(h, front.proto as u32);
    h ^= h >> 16;
    h = h.wrapping_mul(0x85EB_CA6B);
    h ^= h >> 13;
    h = h.wrapping_mul(0xC2B2_AE35);
    h ^ (h >> 16)
}

/// `flow_hash` for a new flow of the front described by `meta`: the client
/// port is left out when the front has `FRONT_FLAG_CLIENT_IP_AFFINITY`, so
/// sticky-session clients keep their backend across new connections.
pub fn front_flow_hash(
    seed: u64,
    client_ip: [u8; 16],
    client_port: u16,
    front: &LbFrontKey,
    meta: &FrontMeta,
) -> u32 {
    let port = if meta.flags & FRONT_FLAG_CLIENT_IP_AFFINITY != 0 {
        0
    } else {
        client_port
    };
    flow_hash(seed, client_ip, port, front)
}

/// Maps `hash` uniformly onto `[0, n)` via multiply-shift (no division, so
/// verifier-safe). `None` when `n == 0`.
pub fn slot_in_range(hash: u32, n: u32) -> Option<u32> {
    if n == 0 {
        return None;
    }
    Some(((hash as u64 * n as u64) >> 32) as u32)
}

/// Backend slot in `[0, n)` for a flow; `None` when `n == 0`.
pub fn select_backend_slot(
    seed: u64,
    client_ip: [u8; 16],
    client_port: u16,
    front: &LbFrontKey,
    n: u32,
) -> Option<u32> {
    slot_in_range(flow_hash(seed, client_ip, client_port, front), n)
}

/// Slot a new flow lands on: node-local pods win whenever any exist, so a
/// request that arrives on a node with a ready pod never pays a cross-node
/// hop. With `local_count > 0` the hash reduces over the local prefix
/// `[0, local_count)`; otherwise over all `ready_count` slots. `None` when
/// there are no slots, and when `local_count > ready_count`: that meta cannot
/// come from a correct writer, and clamping it would silently send traffic
/// to slots that may hold no endpoint.
pub fn select_endpoint_slot(hash: u32, ready_count: u16, local_count: u16) -> Option<u16> {
    if local_count > ready_count {
        return None;
    }
    let range = if local_count > 0 {
        local_count
    } else {
        ready_count
    };
    slot_in_range(hash, range as u32).map(|slot| slot as u16)
}

/// What ingress does with a packet addressed to a front.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressSteer {
    /// Silently drop: an owned front with no ready endpoints (the hardened
    /// edge posture: no RST/ICMP, nothing for a scanner to learn), or one
    /// whose chosen row is unreadable (fail closed rather than leak a
    /// front-addressed packet to the host stack). Distinct from a
    /// `FRONT_META` miss, which is not a front at all and is never seen here.
    Drop,
    /// Send to this backend, stamping `target_port` (wire order) into the
    /// forward option; the caller pins both only if the flow has no pin.
    Forward {
        backend: LbFrontBackend,
        target_port: u16,
    },
}

/// Ingress backend choice for one packet of a front. An existing pin
/// (`established` from `FLOW_TABLE`, else `pending` from `FWD_PENDING`) always
/// wins over the hash, and over a zero count: a changed endpoint count or slot
/// order must never move a live connection to a pod holding no state for it,
/// and a front draining to zero ready endpoints must not reset live
/// connections. A pin carries its own target port, so the backend keeps
/// delivering to the port the pod was chosen with. Only a flow with no pin is
/// dropped at count 0, else `select_endpoint_slot` reduces `hash` (a
/// `flow_hash` of the flow) and the chosen row is read through `endpoint_at`.
/// A row picked from the local prefix that is not flagged local breaks the
/// writer's ordering contract and is dropped, not forwarded.
pub fn ingress_steer(
    meta: FrontMeta,
    established: Option<ForwardFlowValue>,
    pending: Option<ForwardFlowValue>,
    hash: u32,
    front: LbFrontKey,
    endpoint_at: impl FnOnce(FrontEndpointKey) -> Option<FrontEndpoint>,
) -> IngressSteer {
    if let Some(pin) = established.or(pending) {
        return IngressSteer::Forward {
            backend: pin.backend,
            target_port: pin.target_port,
        };
    }
    if meta.count == 0 {
        return IngressSteer::Drop;
    }
    let Some(slot) = select_endpoint_slot(hash, meta.count, meta.local_count) else {
        return IngressSteer::Drop;
    };
    let key = FrontEndpointKey {
        front,
        generation: meta.generation,
        slot,
        _pad: 0,
    };
    match endpoint_at(key) {
        Some(endpoint) if meta.local_count == 0 || endpoint.flags & ENDPOINT_FLAG_IS_LOCAL != 0 => {
            IngressSteer::Forward {
                backend: endpoint.backend,
                target_port: endpoint.target_port,
            }
        }
        _ => IngressSteer::Drop,
    }
}

/// Whether `try_geneve_decap_forward` should reuse a previously-committed
/// backend-src-port for this flow, or run `resolve_backend_src_port`'s probe
/// fresh. `resolve_backend_src_port`'s occupancy check only proves
/// idempotency while every occupant already in the probe's window stays
/// alive: with no persisted decision, an LRU eviction of some UNRELATED
/// occupant at an EARLIER probe index, between two packets of THIS flow,
/// makes a fresh probe land back on that now-free earlier candidate instead
/// of continuing on to this flow's actual committed port -- a reverse-path-
/// breaking mid-connection port change the ingress node has no way to learn
/// about. Persisting the first resolution (under `FlowDirection::PortMemo`)
/// and reusing it makes every later packet's outcome independent of any
/// other flow's occupancy in the table -- a structural guarantee, not one
/// that depends on address disjointness (round-1 of this fix, a second
/// REV_FLOW key keyed on front+client, relied on exactly that and broke for a
/// hostNetwork Pod).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendPortResolution {
    /// A port was already committed for this flow on an earlier packet --
    /// reuse it unconditionally. No probe, so no other flow's table churn
    /// can ever change it.
    Memoized(u16),
    /// No commitment persisted yet (this flow's first packet, or its memo
    /// entry was itself evicted) -- run `resolve_backend_src_port`'s probe.
    Probe,
}

/// `memoized_port`: the result of a `FLOW_TABLE` `PortMemo`-tagged lookup
/// for this flow's natural (client, real client port, pod, target port)
/// key, if any.
pub fn backend_port_resolution(memoized_port: Option<u16>) -> BackendPortResolution {
    match memoized_port {
        Some(port) => BackendPortResolution::Memoized(port),
        None => BackendPortResolution::Probe,
    }
}

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// `FlowValue::flags` bits (`Forward` and `Reverse` rows).
///
/// A FIN was seen from the client side (backend node: client->pod leg).
pub const FLOW_FLAG_FIN_CLIENT: u16 = 1 << 0;
/// A FIN was seen from the pod side (backend node: pod->client leg).
pub const FLOW_FLAG_FIN_POD: u16 = 1 << 1;
/// Idle-GC parity of a UDP row; compared against `Config::udp_parity`.
pub const FLOW_FLAG_UDP_PARITY: u16 = 1 << 2;
/// Idle-GC parity of a TCP row; compared against `Config::tcp_parity`.
pub const FLOW_FLAG_TCP_PARITY: u16 = 1 << 3;
/// The TCP connection ended (RST, or FIN in both directions). Written only by
/// the datapath; the row keeps forwarding and the short sweep reclaims it.
pub const FLOW_FLAG_CLOSED: u16 = 1 << 4;

/// Which end of the connection sent the packet a backend node is processing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowSide {
    Client,
    Pod,
}

/// The two global idle-GC parities (`Config::udp_parity`/`tcp_parity`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct GcParity {
    pub udp: bool,
    pub tcp: bool,
}

/// The idle sweep that owns a row: its protocol's, except that a closed TCP
/// row lingers only for the short (UDP-interval) sweep, not the TCP backstop.
pub fn sweep_class(flags: u16, proto: u8) -> u8 {
    if proto == IPPROTO_TCP && flags & FLOW_FLAG_CLOSED != 0 {
        IPPROTO_UDP
    } else {
        proto
    }
}

/// The parity bit a row carries (that of its `sweep_class`), and the global
/// parity it is compared against. `None` for protocols the dataplane never
/// stores.
fn parity_bit(proto: u8, flags: u16, parity: GcParity) -> Option<(u16, bool)> {
    match sweep_class(flags, proto) {
        IPPROTO_UDP => Some((FLOW_FLAG_UDP_PARITY, parity.udp)),
        IPPROTO_TCP => Some((FLOW_FLAG_TCP_PARITY, parity.tcp)),
        _ => None,
    }
}

/// Whether the controller's idle sweep deletes a row: its parity bit differs
/// from the global parity, i.e. no packet matched it since the parity before
/// the last flip. Rows of any other protocol are never swept. The caller must
/// only ask for rows of the sweep that owns them (`sweep_class`): evaluated
/// mid-interval by the other sweep, a bit that is merely not yet refreshed
/// reads as idle.
pub fn parity_sweep_deletes(flags: u16, proto: u8, parity: GcParity) -> bool {
    match parity_bit(proto, flags, parity) {
        Some((bit, global)) => (flags & bit != 0) != global,
        None => false,
    }
}

/// What the datapath does with the `FLOW_TABLE` row a packet just matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowStep {
    /// Leave the row as is (no write).
    Keep,
    /// Rewrite the row's flags to this value.
    Write(u16),
    /// The packet ends a connection that has no row: do not create one.
    Skip,
}

/// Per-matched-packet decision on a flow row's flags, shared by the
/// forward-decap (`FlowSide::Client`) and uplink-egress (`FlowSide::Pod`)
/// hooks of the backend node and the ingress node's forward row.
///
/// A TCP row is marked `FLOW_FLAG_CLOSED` on RST in either direction, or once
/// a FIN has been seen in BOTH directions (the first FIN alone is a
/// half-close). The mark never drops a packet: a closed row keeps forwarding
/// both ways, so the pod's retransmitted FIN and the client's final ACK still
/// resolve their row. Deleting on a packet is never loss-safe -- the packet
/// that triggers it can itself be lost after the row is gone, leaving the
/// peer retransmitting into a miss. A closed row is reclaimed only by the
/// controller's short sweep (`sweep_class`), like TIME_WAIT. A SYN starts a
/// fresh connection on the same 4-tuple and clears the FIN and closed bits.
/// An RST for a flow with no row creates none (`FlowStep::Skip`).
///
/// The row's parity bit is copied from the global parity, written only when it
/// differs: at most one write per row per sweep interval. A closed row carries
/// the bit of its `sweep_class`, so every packet it still passes renews the
/// linger.
/// `existing`: the row's flags, `None` when the packet has no row.
pub fn flow_step(
    existing: Option<u16>,
    proto: u8,
    tcp_flags: u8,
    side: FlowSide,
    parity: GcParity,
) -> FlowStep {
    flow_step_flags(
        existing.is_some(),
        existing.unwrap_or(0),
        proto,
        tcp_flags,
        side,
        parity,
    )
}

/// `flow_step` with the row split into a presence bool and its flags (`0`
/// when absent). The eBPF caller uses this form: an `Option<u16>` built from a
/// map lookup carries an undefined payload when `None`, which the optimizer
/// may read as a scalar and the verifier rejects as pointer arithmetic.
pub fn flow_step_flags(
    exists: bool,
    existing_flags: u16,
    proto: u8,
    tcp_flags: u8,
    side: FlowSide,
    parity: GcParity,
) -> FlowStep {
    let mut flags = existing_flags;
    if proto == IPPROTO_TCP {
        if tcp_flags & TCP_FLAG_SYN != 0 {
            flags &= !(FLOW_FLAG_FIN_CLIENT | FLOW_FLAG_FIN_POD | FLOW_FLAG_CLOSED);
        }
        if tcp_flags & TCP_FLAG_RST != 0 {
            if !exists {
                return FlowStep::Skip;
            }
            flags |= FLOW_FLAG_CLOSED;
        }
        if tcp_flags & TCP_FLAG_FIN != 0 {
            flags |= match side {
                FlowSide::Client => FLOW_FLAG_FIN_CLIENT,
                FlowSide::Pod => FLOW_FLAG_FIN_POD,
            };
        }
        let both = FLOW_FLAG_FIN_CLIENT | FLOW_FLAG_FIN_POD;
        if flags & both == both {
            flags |= FLOW_FLAG_CLOSED;
        }
    }
    if let Some((bit, global)) = parity_bit(proto, flags, parity) {
        flags = if global { flags | bit } else { flags & !bit };
    }
    if exists && existing_flags == flags {
        FlowStep::Keep
    } else {
        FlowStep::Write(flags)
    }
}

/// Whether a `PortMemo` row is still wanted by the sweep: some surviving
/// `Reverse` row sits under the memoized backend port and records this memo's
/// client port as its `original_client_port`. Memos carry no parity bit of
/// their own -- a flow whose only live direction is pod->client never touches
/// its memo -- so they live and die with their reverse row.
/// `reverse_original_port`: that reverse row's `original_client_port`, if the
/// row survives.
pub fn port_memo_wanted(memo_client_port: u16, reverse_original_port: Option<u16>) -> bool {
    reverse_original_port == Some(memo_client_port)
}

/// `FRONT_MISSES` slot counting ingress lookups that found no usable endpoint.
pub const FRONT_MISS_SLOT: u32 = 0;
/// `FRONT_MISSES` slot counting promotions `FLOW_TABLE` refused because it was
/// full (`flow_table_full_refused`).
pub const FLOW_TABLE_FULL_REFUSED_SLOT: u32 = 1;
/// `FRONT_MISSES` slot counting forward rows promoted into `FLOW_TABLE`:
/// successful forward promotions; can slightly overcount when two CPUs promote
/// the same flow concurrently.
pub const FLOW_TABLE_NEW_FLOW_SLOT: u32 = 2;
/// `FRONT_MISSES` slot counting backend-pod reply fragments dropped at uplink
/// egress (`egress_fragment_verdict`).
pub const EGRESS_FRAGMENT_DROP_SLOT: u32 = 3;
/// `FRONT_MISSES` `max_entries`.
pub const FRONT_MISS_SLOTS: u32 = 4;

/// Moves a confirmed `Reverse` row, and the `PortMemo` row of a remapped flow,
/// into the non-evicting `FLOW_TABLE`: both land or neither does. The memo is
/// inserted second, and a refused memo rolls the reverse row back, so a refusal
/// never leaves a reverse row without its memo (the remapped flow would be
/// un-NATed to the wrong port). The caller removes the pending rows only on
/// `true`, so a refusal leaves them for the retransmit to retry.
///
/// `insert_reverse` and `insert_memo` return whether `FLOW_TABLE` accepted the
/// row (`insert_memo` is only called when `remapped`, and returns `true` when
/// there is no memo to move); `rollback_reverse` deletes the reverse row.
pub fn promote_reverse_pair(
    remapped: bool,
    insert_reverse: impl FnOnce() -> bool,
    insert_memo: impl FnOnce() -> bool,
    rollback_reverse: impl FnOnce(),
) -> bool {
    if !insert_reverse() {
        return false;
    }
    if remapped && !insert_memo() {
        rollback_reverse();
        return false;
    }
    true
}

/// Whether the controller should log the table-pressure line as a WARN:
/// `FLOW_TABLE` refused promotions since the previous check, or it holds at
/// least 90 % of `max_entries`.
pub fn table_pressure_warn(refused_total: u64, refused_before: u64, rows: usize, max: u32) -> bool {
    refused_total > refused_before || (rows as u64) * 10 >= u64::from(max) * 9
}

/// New flows per second between two samples of the cumulative new-flow
/// counter. A counter that went backwards (dataplane reloaded) or a zero
/// interval yields 0 rather than a bogus spike.
pub fn new_flows_per_sec(total: u64, before: u64, elapsed_secs: f64) -> f64 {
    if total < before || elapsed_secs <= 0.0 {
        return 0.0;
    }
    (total - before) as f64 / elapsed_secs
}

/// `new_flows_per_sec` against an optional baseline. The counter is cumulative
/// since dataplane load and outlives a controller restart, so with no earlier
/// sample there is no rate: total / uptime would be a phantom spike.
pub fn new_flows_rate(total: u64, before: Option<u64>, elapsed_secs: f64) -> Option<f64> {
    before.map(|b| new_flows_per_sec(total, b, elapsed_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mismatched_family_is_rejected_so_no_stale_reverse_row_is_committed() {
        let mapped = ipv4_mapped_v6(0x0a00_0001);
        let native = [0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert!(family_agrees(4, &mapped));
        assert!(family_agrees(6, &native));
        assert!(
            !family_agrees(4, &native),
            "v6 pod behind a v4 front must drop before any map write"
        );
        assert!(
            !family_agrees(6, &mapped),
            "v4 pod behind a v6 front must drop before any map write"
        );
        assert!(family_agrees(5, &native), "unknown versions pass through");
    }

    // `beep-ebpf` used to hard-code a 14-byte Ethernet skip for every
    // uplink, so a WireGuard (L3-only, no L2 header) uplink silently
    // no-op'd on every packet instead of erroring -- the offset math read
    // into the middle of the real IP header and the EtherType check never
    // matched. These two cases must resolve to different skip lengths, or
    // that regression is back.

    #[test]
    fn ethernet_uplink_keeps_the_14_byte_l2_skip() {
        // The existing, already-working single-node veth smoke harness
        // (scripts/smoke.sh) depends on this staying 14 -- a
        // regression here breaks the L2 path this fix must not touch, not
        // just the new WireGuard one.
        assert_eq!(uplink_l2_header_len(ARPHRD_ETHER), Some(14));
    }

    #[test]
    fn l3_only_uplinks_skip_no_l2_header() {
        // ARPHRD_NONE is WireGuard's (and any other L3-only/tun device's)
        // type -- there is no Ethernet header to skip at all. Reverting to
        // an unconditional 14 here reproduces the exact silent no-op the
        // WireGuard spike found: offset math lands inside the real IP
        // header instead of past a header that was never there.
        const ARPHRD_NONE: u16 = 0xFFFE;
        const ARPHRD_TUNNEL: u16 = 768; // ipip, used by the wg-2node smoke rigs
        assert_eq!(uplink_l2_header_len(ARPHRD_NONE), Some(0));
        assert_eq!(uplink_l2_header_len(ARPHRD_TUNNEL), Some(0));
    }

    #[test]
    fn unknown_uplink_link_type_is_rejected_not_guessed_as_l3() {
        // 6 = ARPHRD_IEEE802, 772 = ARPHRD_LOOPBACK (Ethernet-framed): the
        // eBPF side parses only l2_hlen 0 or 14, so a blanket "0" would
        // misparse these frames and silently no-op instead of failing at
        // load time.
        assert_eq!(uplink_l2_header_len(6), None);
        assert_eq!(uplink_l2_header_len(772), None);
    }

    #[test]
    fn config_layout_has_no_padding_and_seed_at_offset_8_or_ebpf_reads_a_wrong_seed() {
        // CONFIG is fully rewritten by the loader on every start, so only
        // its size matters for pin reuse -- and a size change is caught by
        // the pinned-map value_size check (an old 4-byte pin is recreated).
        // Implicit padding would be uninitialized bytes in the map value.
        assert_eq!(core::mem::size_of::<Config>(), 16 + 2 * 40);
        assert_eq!(core::mem::align_of::<Config>(), 8);
        assert_eq!(core::mem::offset_of!(Config, geneve_ifindex), 0);
        assert_eq!(core::mem::offset_of!(Config, udp_parity), 4);
        assert_eq!(core::mem::offset_of!(Config, tcp_parity), 5);
        assert_eq!(core::mem::offset_of!(Config, flow_hash_seed), 8);
    }

    // Every checksum update and tunnel-key field the eBPF side touches
    // requires the exact wire byte order (see beep-ebpf's module doc);
    // a regression here silently corrupts every packet this dataplane
    // touches rather than failing loudly, so the round-trip is pinned here.
    #[test]
    fn wire_ip_matches_dotted_octet_order() {
        // u32::from(Ipv4Addr::new(10, 0, 0, 1)) == this literal.
        let ip = u32::from_be_bytes([10, 0, 0, 1]);
        assert_eq!(wire_ip(ip).to_le_bytes(), [10, 0, 0, 1]);
    }

    #[test]
    fn wire_port_matches_network_byte_order() {
        // 8080 = 0x1F90; on the wire the high byte (0x1F) comes first.
        assert_eq!(wire_port(8080).to_le_bytes(), [0x1F, 0x90]);
    }

    // A conntrack keying bug corrupts flow affinity silently instead of
    // failing loudly, so every encode/decode path is round-tripped here
    // rather than trusted by inspection.

    #[test]
    fn tcp_key_round_trips_ipv6_addresses() {
        let client_ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let other_ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let key = encode_tcp_flow_key(client_ip, 0x1234, other_ip, 0x5678, 6);
        assert_eq!(
            decode_tcp_flow_key(&key),
            (client_ip, 0x1234, other_ip, 0x5678, 6)
        );
    }

    #[test]
    fn tcp_key_round_trips_ipv4_via_mapped_embedding() {
        // The sizing table's whole justification for 37 bytes over 13
        // (IPv4-only) is that one map shape serves both families -- prove
        // an IPv4 address survives the v6 embedding and back unchanged.
        let client_v4: u32 = 0x0100_000a; // wire-token bytes: 10.0.0.1
        let other_v4: u32 = 0x0200_000a; // 10.0.0.2
        let key = encode_tcp_flow_key(
            ipv4_mapped_v6(client_v4),
            0x1234,
            ipv4_mapped_v6(other_v4),
            0x5678,
            17,
        );
        let (client_ip, client_port, other_ip, other_port, proto) = decode_tcp_flow_key(&key);
        assert_eq!(unmap_ipv4(&client_ip), Some(client_v4));
        assert_eq!(unmap_ipv4(&other_ip), Some(other_v4));
        assert_eq!((client_port, other_port, proto), (0x1234, 0x5678, 17));
    }

    #[test]
    fn unmap_ipv4_rejects_a_genuine_ipv6_address() {
        // A real IPv6 flow must never be silently misread as IPv4 --
        // that would let an IPv6 and an IPv4 flow collide despite the
        // whole point of the mapped-embedding scheme being to keep them
        // disjoint.
        let real_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(unmap_ipv4(&real_v6), None);
    }

    #[test]
    fn tunnel_remote_addr_reads_the_v6_arm_when_get_populated_it() {
        // Every GET-side peer-attestation site used to read
        // `remote_ipv4` unconditionally, so a genuine v6-underlay peer's
        // outer tunnel source was coerced through `ipv4_mapped_v6` on the
        // low 32 bits of a v6 address instead of its real address -- NODE_
        // ALLOW could never contain that value, so the peer was always
        // dropped. `used_ipv6 = true` must read `remote_ipv6`, not fall
        // back to the v4 arm.
        let remote_ipv6 = [0x0102_0304u32, 0x0506_0708, 0x090a_0b0c, 0x0d0e_0f10];
        let addr = tunnel_remote_addr(true, 0xdead_beef, remote_ipv6);
        let mut expected = [0u8; 16];
        for (i, word) in remote_ipv6.iter().enumerate() {
            expected[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        assert_eq!(addr, expected);
        assert_ne!(
            addr,
            ipv4_mapped_v6(0xdead_beef),
            "a v6 peer's address must never collide with the v4 arm's ipv4_mapped_v6 embedding"
        );
    }

    #[test]
    fn tunnel_remote_addr_reads_the_v4_arm_when_get_populated_it() {
        // Every existing v4-underlay deployment's peer attestation must
        // keep working exactly as before the family branch was added.
        let addr = tunnel_remote_addr(false, 0xdead_beef, [0; 4]);
        assert_eq!(addr, ipv4_mapped_v6(0xdead_beef));
    }

    #[test]
    fn flow_key_is_38_bytes_the_tcp_key_plus_one_tag_byte() {
        // Adding a tag byte instead of relying on front-vs-pod-CIDR
        // disjointness is only justified because it's free (BPF rounds key
        // size up to a multiple of 8 regardless) -- a length regression here
        // would silently make that trade-off no longer hold.
        assert_eq!(FLOW_KEY_LEN, 38);
    }

    // `UplinkConfig`/`ForwardFlowValue` are read via `bpf_map_lookup_elem`
    // on the kernel side and via aya's typed `HashMap`/union read on the
    // userspace/eBPF side respectively -- a compiler-inserted padding gap
    // (from a field ordering that isn't already 4-byte-aligned) would leave
    // uninitialized bytes in a value both sides must agree on byte-for-byte,
    // exactly the class of bug `TcpFlowKey`'s own module doc warns about.
    // Pinning the size catches a future field addition that reintroduces
    // padding.

    #[test]
    fn uplink_config_has_no_padding() {
        assert_eq!(core::mem::size_of::<UplinkConfig>(), 4);
    }

    #[test]
    fn forward_flow_value_has_no_padding() {
        // LbFrontBackend (32 bytes: 2x [u8; 16], widened for dual-stack) +
        // ingress_ifindex (4) + target_port (2) + explicit _pad (2) -- the
        // pad keeps the struct a multiple of its u32 alignment with no
        // compiler-inserted bytes. A regression that reorders fields around a
        // smaller type would silently reintroduce a padding gap here.
        assert_eq!(core::mem::size_of::<ForwardFlowValue>(), 40);
        assert_eq!(core::mem::offset_of!(ForwardFlowValue, ingress_ifindex), 32);
        assert_eq!(core::mem::offset_of!(ForwardFlowValue, target_port), 36);
        assert_eq!(core::mem::offset_of!(ForwardFlowValue, flags), 38);
    }

    #[test]
    fn rev_flow_value_has_no_padding() {
        // ingress_node_ip + front_ip (2x [u8; 16], align 1, offsets 0/16) +
        // front_port + original_client_port (2x u16, align 2, offsets 32/34,
        // both already even) -- no compiler-inserted gap. A regression here
        // would silently change FLOW_TABLE's reverse-tagged value layout,
        // desyncing the kernel-side write from a userspace reader of the
        // identical slot via aya::Pod.
        assert_eq!(core::mem::size_of::<RevFlowValue>(), 40);
    }

    #[test]
    fn port_memo_value_has_no_padding() {
        // A lone u16 -- no other field to misalign against, but pinned so a
        // future field addition here is forced to justify its own layout
        // rather than silently drifting FLOW_TABLE's port-memo-tagged value.
        assert_eq!(core::mem::size_of::<PortMemoValue>(), 2);
    }

    #[test]
    fn flow_value_size_matches_its_largest_arm_with_no_extra_padding() {
        // FlowValue must be exactly as large as its largest arm
        // (ForwardFlowValue, 40 bytes) -- any larger would mean the union picked
        // up padding bytes FLOW_TABLE's kernel-side write leaves
        // uninitialized, and a userspace `aya::Pod` read of a DIFFERENT arm
        // (e.g. the `port_memo` arm of a slot written as `forward`) would then
        // read stale/uninitialized trailing bytes as if they were real
        // field data instead of cleanly aliasing the smaller arm's prefix.
        assert_eq!(
            core::mem::size_of::<FlowValue>(),
            core::mem::size_of::<ForwardFlowValue>()
        );
        assert_eq!(core::mem::size_of::<FlowValue>(), 40);
    }

    #[test]
    fn conntrack_entry_sizes_match_the_capacity_model() {
        // The capacity doc prices every conntrack entry at 144 B of kernel
        // memory (48 B htab_elem header + 8-rounded key + value + a 16 B
        // bucket). A key or value that grows silently invalidates the
        // memory sizing operators choose --flow-table-max-entries from.
        assert_eq!(core::mem::size_of::<TcpFlowKey>(), 37);
        assert_eq!(core::mem::size_of::<FlowKey>(), 38);
        assert_eq!(core::mem::size_of::<ForwardFlowValue>(), 40);
        assert_eq!(core::mem::size_of::<RevFlowValue>(), 40);
        assert_eq!(core::mem::size_of::<FlowValue>(), 40);
        let elem =
            |key: usize, value: usize| 48 + key.next_multiple_of(8) + value.next_multiple_of(8);
        assert_eq!(elem(37, 40) + 16, 144);
        assert_eq!(elem(38, 40) + 16, 144);

        // The pending tiers carry 8 more bytes (the SYN-ACK sequence), so
        // they cost 152 B per entry.
        assert_eq!(core::mem::size_of::<SynAck>(), 8);
        assert_eq!(core::mem::size_of::<PendingForwardValue>(), 48);
        assert_eq!(core::mem::size_of::<PendingReverseValue>(), 48);
        assert_eq!(elem(37, 48) + 16, 152);
        assert_eq!(elem(38, 48) + 16, 152);
    }

    const SYN: u8 = TCP_FLAG_SYN;
    const ACK: u8 = TCP_FLAG_ACK;
    const RST: u8 = TCP_FLAG_RST;

    #[test]
    fn a_synack_alone_never_promotes_so_a_syn_sweep_cannot_fill_the_table() {
        // A real client sweeping SYNs to a listening pod gets a SYN-ACK per
        // SYN and never answers. If the SYN-ACK promoted, every probe would
        // take a FLOW_TABLE slot and flush idle established flows.
        assert_eq!(
            pending_return_step(IPPROTO_TCP, SYN | ACK, 1000, SynAck::default()),
            PendingStep::RecordSynAck(1000)
        );
        assert_ne!(
            pending_return_step(IPPROTO_TCP, SYN | ACK, 1000, SynAck::default()),
            PendingStep::Promote
        );
    }

    #[test]
    fn the_client_ack_of_the_recorded_synack_promotes() {
        let synack = SynAck::recorded(1000);
        assert_eq!(
            pending_client_step(IPPROTO_TCP, ACK, 1001, synack),
            PendingStep::Promote,
            "a completed handshake must reach FLOW_TABLE or idle connections stay evictable"
        );
        assert_eq!(
            pending_client_step(IPPROTO_TCP, ACK | 0x08, 1001, synack),
            PendingStep::Promote,
            "PSH+ACK carrying the first data completes the handshake too"
        );
    }

    #[test]
    fn a_wrong_ack_number_does_not_promote_so_a_blind_spoofer_stays_out() {
        let synack = SynAck::recorded(1000);
        for wrong in [0, 1000, 1002, u32::MAX] {
            assert_eq!(
                pending_client_step(IPPROTO_TCP, ACK, wrong, synack),
                PendingStep::Keep,
                "ack {wrong} must not confirm a SYN-ACK with seq 1000"
            );
        }
    }

    #[test]
    fn the_ack_check_wraps_with_the_sequence_space() {
        assert_eq!(
            pending_client_step(IPPROTO_TCP, ACK, 0, SynAck::recorded(u32::MAX)),
            PendingStep::Promote
        );
    }

    #[test]
    fn a_client_ack_before_any_synack_was_seen_never_promotes() {
        assert_eq!(
            pending_client_step(IPPROTO_TCP, ACK, 1, SynAck::default()),
            PendingStep::Keep,
            "a zero ack against an unrecorded SYN-ACK must not match seq 0"
        );
    }

    #[test]
    fn a_client_syn_or_rst_never_promotes_even_with_the_right_ack_number() {
        let synack = SynAck::recorded(1000);
        for flags in [SYN | ACK, RST | ACK, SYN, RST, 0] {
            assert_eq!(
                pending_client_step(IPPROTO_TCP, flags, 1001, synack),
                PendingStep::Keep,
                "flags {flags:#x} are not a handshake-completing ACK"
            );
        }
    }

    #[test]
    fn udp_is_confirmed_by_the_pods_reply_and_never_by_the_client() {
        assert_eq!(
            pending_return_step(IPPROTO_UDP, 0, 0, SynAck::default()),
            PendingStep::Promote
        );
        assert_eq!(
            pending_client_step(IPPROTO_UDP, 0, 0, SynAck::recorded(0xffff_ffff)),
            PendingStep::Keep,
            "client datagrams alone must not confirm a UDP flow"
        );
    }

    #[test]
    fn a_pod_rst_never_promotes() {
        for flags in [RST, RST | ACK] {
            assert_eq!(
                pending_return_step(IPPROTO_TCP, flags, 5, SynAck::default()),
                PendingStep::Keep,
                "an RST answers a probe to a closed port and must not take a table slot"
            );
        }
    }

    #[test]
    fn a_pod_ack_without_syn_confirms_a_flow_whose_synack_row_was_evicted() {
        // The pending row can be evicted between the SYN-ACK and the client's
        // ACK. The next pod segment with ACK and no SYN/RST exists only
        // because the pod socket is established, so it confirms the flow
        // without the recorded sequence number.
        assert_eq!(
            pending_return_step(IPPROTO_TCP, ACK, 77, SynAck::default()),
            PendingStep::Promote
        );
        assert_eq!(
            pending_return_step(IPPROTO_TCP, ACK | 0x08, 77, SynAck::default()),
            PendingStep::Promote
        );
    }

    #[test]
    fn a_pod_ack_does_not_promote_a_row_whose_synack_was_recorded() {
        // A forged pod-sourced ACK must not move a half-open row into the
        // evicting FLOW_TABLE; only the client's ACK of the recorded SYN-ACK
        // proves the handshake completed.
        let synack = SynAck::recorded(1000);
        for flags in [ACK, ACK | 0x08] {
            assert_eq!(
                pending_return_step(IPPROTO_TCP, flags, 77, synack),
                PendingStep::Keep,
                "pod flags {flags:#x} must not promote once a SYN-ACK is recorded"
            );
        }
        assert_eq!(
            pending_client_step(IPPROTO_TCP, ACK, 1001, synack),
            PendingStep::Promote,
            "the client ACK must remain the promoting path"
        );
    }

    #[test]
    fn a_synack_retransmit_still_records_when_a_seq_is_already_stored() {
        assert_eq!(
            pending_return_step(IPPROTO_TCP, SYN | ACK, 2000, SynAck::recorded(1000)),
            PendingStep::RecordSynAck(2000)
        );
    }

    #[test]
    fn a_bare_pod_syn_is_not_confirmation() {
        assert_eq!(
            pending_return_step(IPPROTO_TCP, SYN, 5, SynAck::default()),
            PendingStep::Keep
        );
    }

    fn flow_value_bytes(v: &FlowValue) -> [u8; 40] {
        // SAFETY: `FlowValue` is exactly 40 bytes (asserted by
        // `flow_value_size_matches_its_largest_arm_with_no_extra_padding`) and
        // its constructors zero-initialize it, so every byte is initialized.
        unsafe { core::mem::transmute_copy(v) }
    }

    #[test]
    fn port_memo_flow_value_tail_is_zero_so_no_kernel_stack_leaks_into_the_map() {
        // The port_memo arm is 2 of 40 bytes; the other 38 land in
        // userspace-visible FLOW_TABLE entries (eviction scans, bpftool
        // dumps). They must be deterministic zeros, not eBPF stack residue.
        let v = FlowValue::from_port_memo(PortMemoValue {
            backend_src_port: 0xBEEF,
        });
        let bytes = flow_value_bytes(&v);
        assert_eq!(&bytes[..2], &0xBEEFu16.to_ne_bytes());
        assert!(
            bytes[2..].iter().all(|&b| b == 0),
            "port_memo tail leaked non-zero bytes: {:?}",
            &bytes[2..]
        );
    }

    #[test]
    fn forward_and_reverse_flow_values_round_trip_through_their_constructors() {
        let fwd = ForwardFlowValue {
            backend: LbFrontBackend {
                backend_node_ip: [3; 16],
                pod_ip: [7; 16],
            },
            ingress_ifindex: 9,
            target_port: wire_port(8080),
            flags: 0,
        };
        let rev = RevFlowValue {
            ingress_node_ip: [1; 16],
            front_ip: [2; 16],
            front_port: 80,
            original_client_port: 1234,
            _pad: 0,
            flags: 0,
        };
        // SAFETY: each value is read back through the arm its constructor wrote.
        assert_eq!(unsafe { FlowValue::from_forward(fwd).forward }, fwd);
        // SAFETY: as above.
        assert!(unsafe { FlowValue::from_reverse(rev).reverse } == rev);
    }

    #[test]
    fn lb_front_key_has_no_padding() {
        // front_ip ([u8; 16]) + front_port (u16) + proto (u8) + _pad (u8) = 20
        // bytes: the widened byte-array field has no alignment requirement
        // above 1, so front_port's u16 alignment is the only constraint, and it
        // already falls on offset 16 (even) -- no compiler-inserted gap.
        assert_eq!(core::mem::size_of::<LbFrontKey>(), 20);
    }

    #[test]
    fn lb_front_backend_has_no_padding() {
        // backend_node_ip + pod_ip, both [u8; 16] (align 1) -- concatenates
        // with no gap regardless of order.
        assert_eq!(core::mem::size_of::<LbFrontBackend>(), 32);
    }

    // The kernel hashes/compares map keys as raw bytes and aya reads values
    // as raw bytes, so a compiler-inserted gap in any of these would make
    // lookups miss (key) or leak uninitialised bytes (value). Sizes and
    // offsets are pinned so a field reorder or widening fails here, not as a
    // silent front outage.

    #[test]
    fn front_meta_layout_is_twelve_bytes_with_explicit_trailing_pad() {
        // Existing fields keep their offsets; `local_count` plus an explicit
        // `_pad` fill the rest of the 4-byte alignment, so no byte is
        // compiler-inserted.
        assert_eq!(core::mem::size_of::<FrontMeta>(), 12);
        assert_eq!(core::mem::align_of::<FrontMeta>(), 4);
        assert_eq!(core::mem::offset_of!(FrontMeta, generation), 0);
        assert_eq!(core::mem::offset_of!(FrontMeta, count), 4);
        assert_eq!(core::mem::offset_of!(FrontMeta, flags), 6);
        assert_eq!(core::mem::offset_of!(FrontMeta, local_count), 8);
        assert_eq!(core::mem::offset_of!(FrontMeta, _pad), 10);
    }

    #[test]
    fn front_endpoint_key_layout_has_no_compiler_padding() {
        // LbFrontKey (20) + generation (4) + slot (2) + _pad (2). The key is
        // hashed as raw bytes, so any implicit gap would make the loader's
        // and the dataplane's keys for the same endpoint differ.
        assert_eq!(core::mem::size_of::<FrontEndpointKey>(), 28);
        assert_eq!(core::mem::align_of::<FrontEndpointKey>(), 4);
        assert_eq!(core::mem::offset_of!(FrontEndpointKey, front), 0);
        assert_eq!(core::mem::offset_of!(FrontEndpointKey, generation), 20);
        assert_eq!(core::mem::offset_of!(FrontEndpointKey, slot), 24);
        assert_eq!(core::mem::offset_of!(FrontEndpointKey, _pad), 26);
    }

    #[test]
    fn front_endpoint_layout_is_unchanged_by_repurposing_pad_as_flags() {
        // `flags` takes the first two bytes of the old 6-byte pad: the value
        // stays 40 bytes and `target_port` keeps offset 32, so a stored row
        // from before the flag still decodes with flags == 0.
        assert_eq!(core::mem::size_of::<FrontEndpoint>(), 40);
        assert_eq!(core::mem::offset_of!(FrontEndpoint, backend), 0);
        assert_eq!(core::mem::offset_of!(FrontEndpoint, target_port), 32);
        assert_eq!(core::mem::offset_of!(FrontEndpoint, flags), 34);
        assert_eq!(core::mem::offset_of!(FrontEndpoint, _pad), 36);
    }

    fn sample_front() -> LbFrontKey {
        LbFrontKey {
            front_ip: ipv4_mapped_v6(wire_ip(u32::from_be_bytes([203, 0, 113, 1]))),
            front_port: wire_port(443),
            proto: 6,
            _pad: 0,
        }
    }

    #[test]
    fn front_endpoint_key_follows_the_live_generation_slot_zero() {
        // After a generation swap the very next lookup must read the new
        // generation's endpoint, or traffic keeps flowing to the replaced pod.
        let meta = FrontMeta {
            generation: 7,
            count: 1,
            flags: 0,
            local_count: 0,
            _pad: 0,
        };
        let key = front_endpoint_key(sample_front(), meta).expect("count 1 has slot 0");
        assert_eq!(key.generation, 7);
        assert_eq!(key.slot, FRONT_SLOT_FIRST);
        assert!(key.front == sample_front());
        assert_eq!(
            key._pad, 0,
            "padding must be zero for byte-equal key hashing"
        );
    }

    #[test]
    fn front_with_no_endpoints_resolves_to_no_key_so_it_fails_closed() {
        let meta = FrontMeta {
            generation: 3,
            count: 0,
            flags: 0,
            local_count: 0,
            _pad: 0,
        };
        assert!(
            front_endpoint_key(sample_front(), meta).is_none(),
            "a front advertising zero endpoints must not read a slot: it would forward to an \
             endpoint that belongs to no live generation"
        );
    }

    fn v4_pod() -> [u8; 16] {
        ipv4_mapped_v6(wire_ip(u32::from_be_bytes([198, 51, 100, 53])))
    }

    const V6_POD: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53,
    ];

    /// What the decap side hands `decode_addr_option`: the option copied into
    /// the 24-byte buffer plus the length `bpf_skb_get_tunnel_opt` returns.
    fn as_helper_output(opt: &AddrOption) -> ([u8; 24], i64) {
        let mut buf = [0u8; 24];
        match opt {
            AddrOption::V4(o) => {
                buf[..12].copy_from_slice(o);
                (buf, 12)
            }
            AddrOption::V6(o) => {
                buf.copy_from_slice(o);
                (buf, 24)
            }
        }
    }

    #[test]
    fn addr_option_round_trips_both_families_and_both_types() {
        // Decap DNATs to exactly this pod and port with no map lookup, and
        // un-DNATs to exactly this front, so a lossy encode/decode
        // misdelivers every flow.
        for ty in [GENEVE_OPT_TYPE_POD_ID, GENEVE_OPT_TYPE_FRONT_ECHO] {
            for ip in [v4_pod(), V6_POD] {
                let (buf, len) = as_helper_output(&AddrOption::new(ty, &ip, wire_port(8443)));
                assert_eq!(
                    decode_addr_option(ty, &buf, len),
                    Some((ip, wire_port(8443)))
                );
            }
        }
    }

    #[test]
    fn v4_option_is_12_bytes_and_v6_stays_24() {
        // The point of the short form: a v4 forward option sized as 24 B (or
        // the v4 case silently falling into the v6 branch) costs 12 B of
        // every packet's MTU for nothing.
        assert!(matches!(
            AddrOption::new(GENEVE_OPT_TYPE_POD_ID, &v4_pod(), 80),
            AddrOption::V4(o) if o.len() == 12
        ));
        assert!(matches!(
            AddrOption::new(GENEVE_OPT_TYPE_POD_ID, &V6_POD, 80),
            AddrOption::V6(o) if o.len() == 24
        ));
        assert!(matches!(
            AddrOption::new(GENEVE_OPT_TYPE_FRONT_ECHO, &v4_pod(), 80),
            AddrOption::V4(_)
        ));
    }

    #[test]
    fn v4_option_wire_layout_has_the_address_and_port_in_the_first_8_data_bytes() {
        // The Geneve length word counts 4-byte words after the 4-byte TLV
        // header; a wrong value makes the kernel mis-frame the option.
        let opt = encode_addr_option_v4(
            GENEVE_OPT_TYPE_POD_ID,
            wire_ip(u32::from_be_bytes([198, 51, 100, 53])),
            0x1234,
        );
        assert_eq!(opt.len(), 12);
        assert_eq!(opt[0..2], [0xff, 0xff]);
        assert_eq!(opt[2], 0x01);
        assert_eq!(opt[3], 2);
        assert_eq!(opt[4..8], [198, 51, 100, 53]);
        assert_eq!(opt[8..10], 0x1234u16.to_ne_bytes());
        assert_eq!(opt[10..12], [0, 0], "padding must stay zero on the wire");
    }

    #[test]
    fn v6_option_wire_layout_is_24_bytes_with_port_after_the_address() {
        let opt = encode_addr_option_v6(GENEVE_OPT_TYPE_POD_ID, &[7; 16], 0x1234);
        assert_eq!(opt.len(), 24);
        assert_eq!(opt[0..2], [0xff, 0xff]);
        assert_eq!(opt[2], 0x01);
        assert_eq!(opt[3], 5);
        assert_eq!(opt[4..20], [7; 16]);
        assert_eq!(opt[20..22], 0x1234u16.to_ne_bytes());
        assert_eq!(opt[22..24], [0, 0], "padding must stay zero on the wire");
    }

    #[test]
    fn decode_never_reads_a_v4_option_as_v6_or_the_reverse() {
        // A 12-byte option zero-padded into the 24-byte buffer looks like a
        // v6 option whose address is `a.b.c.d:port:0:0...`; trusting the
        // buffer instead of the reported length would DNAT to a bogus pod.
        let v4 = encode_addr_option_v4(GENEVE_OPT_TYPE_POD_ID, wire_ip(0x0a00_0001), 80);
        let mut buf = [0u8; 24];
        buf[..12].copy_from_slice(&v4);
        let (ip, _) = decode_addr_option(GENEVE_OPT_TYPE_POD_ID, &buf, 12).unwrap();
        assert_eq!(unmap_ipv4(&ip), Some(wire_ip(0x0a00_0001)));
        // The same bytes claimed as 24 B: length word 2 contradicts it.
        assert_eq!(decode_addr_option(GENEVE_OPT_TYPE_POD_ID, &buf, 24), None);
        // A v6 option claimed as 12 B: length word 5 contradicts it.
        let v6 = encode_addr_option_v6(GENEVE_OPT_TYPE_POD_ID, &V6_POD, 80);
        assert_eq!(decode_addr_option(GENEVE_OPT_TYPE_POD_ID, &v6, 12), None);
    }

    #[test]
    fn decode_rejects_unknown_class_type_length_word_and_reported_length() {
        // The return echo must not be read as a forward option (its port is
        // a front port), and a truncated, oversized or errored option must
        // never be misread.
        let (good, len) = as_helper_output(&AddrOption::new(GENEVE_OPT_TYPE_POD_ID, &V6_POD, 80));
        assert!(decode_addr_option(GENEVE_OPT_TYPE_POD_ID, &good, len).is_some());
        for (idx, bad) in [(0, 0xfe), (2, GENEVE_OPT_TYPE_FRONT_ECHO), (3, 4), (3, 2)] {
            let mut opt = good;
            opt[idx] = bad;
            assert_eq!(
                decode_addr_option(GENEVE_OPT_TYPE_POD_ID, &opt, len),
                None,
                "byte {idx} = {bad:#x}"
            );
        }
        for bad_len in [-22, 0, 4, 8, 16, 20, 28] {
            assert_eq!(
                decode_addr_option(GENEVE_OPT_TYPE_POD_ID, &good, bad_len),
                None,
                "reported length {bad_len}"
            );
        }
        let (v4, v4_len) =
            as_helper_output(&AddrOption::new(GENEVE_OPT_TYPE_POD_ID, &v4_pod(), 80));
        assert_eq!(
            decode_addr_option(GENEVE_OPT_TYPE_FRONT_ECHO, &v4, v4_len),
            None
        );
    }

    #[test]
    fn pod_mtu_budget_is_set_by_the_largest_option_the_node_can_send() {
        // v6 pods and fronts still carry 24 B, so a dual-stack node must size
        // the pod MTU for 24 B; only an IPv4-only node gets the 12 B gain.
        // Inner L3 limits on a 1500-byte underlay (v4 / v6 outer IP):
        assert_eq!(geneve_overhead(false, ADDR_OPT_V4_LEN), 48);
        assert_eq!(geneve_overhead(true, ADDR_OPT_V4_LEN), 68);
        assert_eq!(1500 - geneve_overhead(false, ADDR_OPT_V4_LEN), 1452);
        assert_eq!(1500 - geneve_overhead(true, ADDR_OPT_V4_LEN), 1432);
        assert_eq!(geneve_overhead(false, ADDR_OPT_V6_LEN), 60);
        assert_eq!(geneve_overhead(true, ADDR_OPT_V6_LEN), 80);
        assert_eq!(1500 - geneve_overhead(false, ADDR_OPT_V6_LEN), 1440);
        assert_eq!(1500 - geneve_overhead(true, ADDR_OPT_V6_LEN), 1420);
        // The 1228 B inner packet that must fit a 1280 v4 underlay.
        assert_eq!(1280 - geneve_overhead(false, ADDR_OPT_V4_LEN), 1232);
    }

    // LbFrontKey/LbFrontBackend/RevFlowValue's address fields widened from
    // bare u32 to [u8; 16] so a v6 front/backend can share the same map
    // shape later -- but a v4 fixture must still round-trip bit-identical
    // through that wider shape today, or every existing v4 Service silently
    // misroutes.

    #[test]
    fn lb_front_key_front_ip_round_trips_a_v4_fixture() {
        let front_wire = wire_ip(u32::from_be_bytes([203, 0, 113, 1]));
        let key = LbFrontKey {
            front_ip: ipv4_mapped_v6(front_wire),
            front_port: wire_port(80),
            proto: 6,
            _pad: 0,
        };
        assert_eq!(
            unmap_ipv4(&key.front_ip),
            Some(front_wire),
            "a v4 front stored via ipv4_mapped_v6 must unmap back to the exact wire bytes \
             FRONT_META was populated with, or the widened key silently corrupts every v4 \
             front"
        );
    }

    #[test]
    fn lb_front_backend_addresses_round_trip_a_v4_fixture() {
        // backend_node_ip is host-native (bpf_tunnel_key.remote_ipv4's own
        // convention, `beep-ebpf`'s module doc), pod_ip is wire-token -- both
        // representations are just bytes to ipv4_mapped_v6/unmap_ipv4, so
        // both must round-trip regardless of which convention produced them.
        let backend_node_native = u32::from_be_bytes([10, 0, 0, 6]);
        let pod_wire = wire_ip(u32::from_be_bytes([10, 244, 1, 7]));
        let backend = LbFrontBackend {
            backend_node_ip: ipv4_mapped_v6(backend_node_native),
            pod_ip: ipv4_mapped_v6(pod_wire),
        };
        assert_eq!(
            unmap_ipv4(&backend.backend_node_ip),
            Some(backend_node_native)
        );
        assert_eq!(unmap_ipv4(&backend.pod_ip), Some(pod_wire));
    }

    #[test]
    fn rev_flow_value_shaped_addresses_round_trip_a_v4_fixture() {
        // ingress_node_ip is host-native (bpf_tunnel_key.remote_ipv4's own
        // convention, `beep-ebpf`'s module doc), front_ip is wire-token --
        // both must round-trip through RevFlowValue's actual fields, or a
        // v4-flow's reverse-tagged FLOW_TABLE entry silently corrupts the
        // ingress echo on the return leg.
        let ingress_node_native = u32::from_be_bytes([10, 0, 0, 5]);
        let front_wire = wire_ip(u32::from_be_bytes([203, 0, 113, 1]));
        let value = RevFlowValue {
            ingress_node_ip: ipv4_mapped_v6(ingress_node_native),
            front_ip: ipv4_mapped_v6(front_wire),
            front_port: wire_port(80),
            original_client_port: wire_port(443),
            _pad: 0,
            flags: 0,
        };
        assert_eq!(
            unmap_ipv4(&value.ingress_node_ip),
            Some(ingress_node_native)
        );
        assert_eq!(unmap_ipv4(&value.front_ip), Some(front_wire));
    }

    #[test]
    fn same_5_tuple_forward_and_reverse_tagged_keys_never_collide() {
        // A hostNetwork Pod's IP can equal a front, so the forward, reverse,
        // and port-memo roles can all share the identical (client_ip,
        // client_port, other_ip, other_port, proto) 5-tuple. Without the
        // explicit tag, entries for two of these roles on that shared tuple
        // would alias the same map slot and one role would silently
        // clobber another's state.
        let client_ip = ipv4_mapped_v6(0x0100_000a);
        let other_ip = ipv4_mapped_v6(0x0200_000a);
        let fwd_key = encode_flow_key(
            client_ip,
            0x1234,
            other_ip,
            0x5678,
            6,
            FlowDirection::Forward,
        );
        let rev_key = encode_flow_key(
            client_ip,
            0x1234,
            other_ip,
            0x5678,
            6,
            FlowDirection::Reverse,
        );
        let port_memo_key = encode_flow_key(
            client_ip,
            0x1234,
            other_ip,
            0x5678,
            6,
            FlowDirection::PortMemo,
        );
        assert_ne!(fwd_key, rev_key);
        assert_ne!(fwd_key, port_memo_key);
        assert_ne!(rev_key, port_memo_key);
        assert_eq!(&fwd_key[..TCP_FLOW_KEY_LEN], &rev_key[..TCP_FLOW_KEY_LEN]);
        assert_eq!(
            &fwd_key[..TCP_FLOW_KEY_LEN],
            &port_memo_key[..TCP_FLOW_KEY_LEN]
        );
    }

    #[test]
    fn non_colliding_flow_leaves_client_src_port_untouched() {
        // The happy path (first writer, or the same flow's later packets)
        // must never remap -- doing so on every packet would break the
        // client's real connection identity for the common case.
        let front_a = (ipv4_mapped_v6(0x0100_000a), 0x5000u16);
        assert_eq!(
            resolve_backend_src_port(None, front_a, 0x9999, |_| false),
            BackendPortDecision::NoRemap
        );
        assert_eq!(
            resolve_backend_src_port(Some((front_a, 0x9999)), front_a, 0x9999, |_| false),
            BackendPortDecision::NoRemap
        );
    }

    #[test]
    fn two_services_sharing_a_backend_pod_and_client_port_get_a_unique_reverse_tuple() {
        // The exact scenario Decision 3 closes: Service A and Service B
        // have different front addresses but resolve to the same backend
        // Pod:targetPort, and the client reuses one local port for both
        // connections (legal -- remote addresses differ). Without the
        // remap, both flows' reverse keys are byte-identical and the
        // second write clobbers the first, misrouting its replies.
        let client_ip = ipv4_mapped_v6(0x0100_000a);
        let pod_ip = ipv4_mapped_v6(0x0a00_a8c0);
        let target_port = 0x1f90u16;
        let client_src_port = 0x9999u16;
        let front_a = (ipv4_mapped_v6(0x0100_000a), 0x5000u16);
        let front_b = (ipv4_mapped_v6(0x0200_000a), 0x5001u16);

        // Service A's flow writes first: no existing entry, no conflict.
        let decision_a = resolve_backend_src_port(None, front_a, client_src_port, |_| false);
        assert_eq!(decision_a, BackendPortDecision::NoRemap);
        let port_a = client_src_port;

        // Service B's flow arrives with the same natural reverse key
        // already held by Service A's (different) front -- conflict. The
        // only occupied reverse port so far is Service A's (port_a).
        let decision_b = resolve_backend_src_port(
            Some((front_a, client_src_port)),
            front_b,
            client_src_port,
            |p| p == port_a,
        );
        let BackendPortDecision::Remap(port_b) = decision_b else {
            panic!("expected a remap on front-address conflict, got {decision_b:?}");
        };
        assert_ne!(
            port_b, client_src_port,
            "remapped port must differ from the client's real port, or the reverse key still collides"
        );

        let key_a = encode_tcp_flow_key(client_ip, port_a, pod_ip, target_port, 6);
        let key_b = encode_tcp_flow_key(client_ip, port_b, pod_ip, target_port, 6);
        assert_ne!(
            key_a, key_b,
            "Decision 3's whole purpose: the two services' reverse tuples must be unique by construction"
        );
    }

    #[test]
    fn three_plus_services_sharing_a_backend_pod_and_client_port_get_distinct_reverse_ports() {
        // Deriving the synthetic port from a single low-entropy hash of the
        // front address (~14 bits) only guaranteed uniqueness for exactly 2
        // conflicting fronts -- a THIRD
        // Service sharing this backend Pod:targetPort with a reused client
        // source port could derive the SAME synthetic port as the second
        // and silently clobber it. Concretely, these four fronts (IP
        // octets 30/94/158/222, all on front port 31000 -- a stride of 64
        // that resonates with the old formula's `rotate_right(16)` mixing)
        // all hash to the identical seed:
        let colliding_fronts: [([u8; 16], u16); 4] = [
            (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 30])), 31000),
            (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 94])), 31000),
            (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 158])), 31000),
            (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 222])), 31000),
        ];
        let shared_seed = synthetic_port_seed(colliding_fronts[0].0, colliding_fronts[0].1);
        for front in &colliding_fronts[1..] {
            assert_eq!(
                synthetic_port_seed(front.0, front.1),
                shared_seed,
                "fixture invariant broken: this test only proves the fix if these fronts \
                 actually share a derive-only seed"
            );
        }

        let client_ip = ipv4_mapped_v6(0x0100_000a);
        let pod_ip = ipv4_mapped_v6(0x0a00_a8c0);
        let target_port = 0x1f90u16;
        let client_src_port = 0x9999u16;
        let first_writer = (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 1])), 6000u16);

        // First writer: no existing entry, natural reverse key holds the
        // client's real port unremapped.
        let mut taken = vec![client_src_port];
        assert_eq!(
            resolve_backend_src_port(None, first_writer, client_src_port, |p| taken.contains(&p)),
            BackendPortDecision::NoRemap
        );

        // Each of the four colliding fronts conflicts against the first
        // writer's occupied natural key. Pre-fix, all four would derive
        // `shared_seed` and collide with each other, not just avoid
        // `client_src_port`. Post-fix, each must probe REV_FLOW occupancy
        // (the `taken` closure below) and land on a fresh port.
        let mut resolved_ports = vec![client_src_port];
        for front in colliding_fronts {
            let decision = resolve_backend_src_port(
                Some((first_writer, client_src_port)),
                front,
                client_src_port,
                |p| taken.contains(&p),
            );
            let BackendPortDecision::Remap(port) = decision else {
                panic!("expected a remap for conflicting front {front:?}, got {decision:?}");
            };
            assert!(
                !taken.contains(&port),
                "port {port} for front {front:?} was already occupied by an earlier flow -- \
                 the occupancy probe failed to avoid a live REV_FLOW entry"
            );
            taken.push(port);
            resolved_ports.push(port);
        }

        let mut dedup = resolved_ports.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(
            dedup.len(),
            resolved_ports.len(),
            "N-front collision in {resolved_ports:?}: a later Service on this backend \
             Pod:targetPort would silently clobber an earlier one's REV_FLOW entry, exactly \
             the bug Decision 3 exists to close"
        );

        // The actual invariant REV_FLOW depends on: the encoded reverse
        // keys, not just the raw port numbers, must be pairwise distinct.
        let keys: Vec<TcpFlowKey> = resolved_ports
            .iter()
            .map(|&port| encode_tcp_flow_key(client_ip, port, pod_ip, target_port, 6))
            .collect();
        for i in 0..keys.len() {
            for key in &keys[i + 1..] {
                assert_ne!(
                    &keys[i], key,
                    "reverse keys for two of these services collide"
                );
            }
        }
    }

    #[test]
    fn many_fronts_sharing_a_backend_pod_never_produce_a_duplicate_reverse_key() {
        // Sweep many front address:port pairs that all resolve to the same
        // backend Pod:targetPort with one reused client source port
        // (75008/91392 realistic front pairs collided under the pre-fix
        // derive-only formula). Every resulting reverse key this dataplane
        // hands out for the backend must be distinct.
        let client_ip = ipv4_mapped_v6(0x0100_000a);
        let pod_ip = ipv4_mapped_v6(0x0a00_a8c0);
        let target_port = 0x1f90u16;
        let client_src_port = 0x9999u16;

        let mut fronts = Vec::new();
        for ip_octet in 0u8..=250 {
            for port in [5000u16, 5001, 5002, 8080, 8443, 30000, 31000, 32000] {
                fronts.push((
                    ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, ip_octet])),
                    port,
                ));
            }
        }
        let first_writer = fronts[0];

        let mut taken = vec![client_src_port];
        let mut keys = vec![encode_tcp_flow_key(
            client_ip,
            client_src_port,
            pod_ip,
            target_port,
            6,
        )];
        for &front in &fronts[1..] {
            let decision = resolve_backend_src_port(
                Some((first_writer, client_src_port)),
                front,
                client_src_port,
                |p| taken.contains(&p),
            );
            let BackendPortDecision::Remap(port) = decision else {
                panic!("expected a remap for conflicting front {front:?}, got {decision:?}");
            };
            taken.push(port);
            keys.push(encode_tcp_flow_key(client_ip, port, pod_ip, target_port, 6));
        }

        let mut dedup = keys.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(
            dedup.len(),
            keys.len(),
            "{} of {} reverse keys collided across {} fronts sharing one backend -- an (N+1)th \
             Service would silently clobber a live flow",
            keys.len() - dedup.len(),
            keys.len(),
            fronts.len()
        );
    }

    #[test]
    fn two_services_with_genuine_v6_fronts_get_distinct_reverse_ports() {
        // v6 mirror of `two_services_sharing_a_backend_pod_and_client_port_get_a_unique_reverse_tuple`:
        // this is the exact scenario `resolve_backend_src_port`'s front-
        // tuple widening from a bare `u32` to `[u8; 16]` exists for -- two
        // Services with genuinely distinct (non-mapped) IPv6 front
        // addresses, not just v4 ones embedded via `ipv4_mapped_v6`.
        let client_ip = ipv4_mapped_v6(0x0100_000a);
        let pod_ip = ipv4_mapped_v6(0x0a00_a8c0);
        let target_port = 0x1f90u16;
        let client_src_port = 0x9999u16;
        let front_a: ([u8; 16], u16) = (
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            0x5000,
        );
        let front_b: ([u8; 16], u16) = (
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            0x5001,
        );

        let decision_a = resolve_backend_src_port(None, front_a, client_src_port, |_| false);
        assert_eq!(decision_a, BackendPortDecision::NoRemap);
        let port_a = client_src_port;

        let decision_b = resolve_backend_src_port(
            Some((front_a, client_src_port)),
            front_b,
            client_src_port,
            |p| p == port_a,
        );
        let BackendPortDecision::Remap(port_b) = decision_b else {
            panic!("expected a remap on front-address conflict, got {decision_b:?}");
        };
        assert_ne!(port_b, client_src_port);

        let key_a = encode_tcp_flow_key(client_ip, port_a, pod_ip, target_port, 6);
        let key_b = encode_tcp_flow_key(client_ip, port_b, pod_ip, target_port, 6);
        assert_ne!(
            key_a, key_b,
            "two genuine v6 fronts sharing a backend Pod:targetPort must still get unique \
             reverse tuples, exactly like two v4 fronts already do"
        );
    }

    #[test]
    fn two_distinct_v6_fronts_sharing_trailing_bytes_are_not_confused_as_the_same_front() {
        // Before the dual-stack widening, a front's identity was a bare
        // `u32` -- reverting to comparing only the low 4 bytes of a v6
        // front would misread two DISTINCT v6 fronts that happen to share
        // those trailing bytes as the same front's own earlier commit,
        // skipping the conflict probe and silently clobbering the other
        // flow's REV_FLOW entry.
        let shared_tail = [0, 0, 0, 1];
        let mut front_a_bytes = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        front_a_bytes[12..16].copy_from_slice(&shared_tail);
        let mut front_b_bytes = [0x20, 0x01, 0x0d, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        front_b_bytes[12..16].copy_from_slice(&shared_tail);
        let client_port = 0x2222u16;

        assert!(
            occupant_conflicts(
                Some(((front_a_bytes, client_port), client_port)),
                (front_b_bytes, client_port),
                client_port
            ),
            "two distinct v6 fronts must never be read as the same front just because their \
             trailing 4 bytes match -- that would silently misread flow B as flow A's own \
             earlier commit and skip the conflict probe"
        );
    }

    #[test]
    fn remapped_flows_resolve_to_the_same_port_on_every_packet() {
        // The probe's occupancy closure once checked only
        // `REV_FLOW.get(candidate).is_some()`, with no comparison to the
        // flow's own front. A remapped flow's natural reverse key is (and
        // stays) held by the OTHER, first-writer front -- this flow never
        // overwrites it, it writes its own remapped key instead -- so every
        // packet re-entered the conflict branch and re-probed from the same
        // deterministic seed. Without front-aware occupancy, the flow's own
        // prior candidate read back as "taken", so it picked a NEW port
        // each packet: the port churned and the flow was eventually dropped
        // as Exhausted. This test simulates REV_FLOW across two packets of
        // the same flow and requires the SAME synthetic port both times.
        use std::collections::HashMap;

        let client_src_port = 0x9999u16;
        let first_writer = (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 1])), 6000u16);
        let front_a = (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 30])), 31000u16);

        // Sim of REV_FLOW keyed by candidate port -> the (front,
        // original_client_port) identity that committed a reverse-flow
        // entry there (main.rs's occupant lookup maps a full 38-byte key to
        // a `RevFlowValue`; the port is enough here since every candidate in
        // this test shares client/pod/target).
        let mut rev_flow: HashMap<u16, (([u8; 16], u16), u16)> = HashMap::new();
        rev_flow.insert(client_src_port, (first_writer, client_src_port));

        let resolve = |rev_flow: &HashMap<u16, (([u8; 16], u16), u16)>| {
            resolve_backend_src_port(
                Some((first_writer, client_src_port)),
                front_a,
                client_src_port,
                |candidate| {
                    occupant_conflicts(rev_flow.get(&candidate).copied(), front_a, client_src_port)
                },
            )
        };

        // Packet 1: no candidate committed yet for front_a.
        let decision_1 = resolve(&rev_flow);
        let BackendPortDecision::Remap(port_1) = decision_1 else {
            panic!("expected a remap on front-address conflict, got {decision_1:?}");
        };
        rev_flow.insert(port_1, (front_a, client_src_port));

        // Packet 2 of the SAME flow: the natural reverse key still shows
        // first_writer's front (this flow never writes there), so
        // resolution runs the conflict branch again -- it must land back
        // on port_1, not churn to a new candidate.
        let decision_2 = resolve(&rev_flow);
        let BackendPortDecision::Remap(port_2) = decision_2 else {
            panic!("expected a remap on repeat resolution, got {decision_2:?}");
        };
        assert_eq!(
            port_1, port_2,
            "the same flow's repeated resolution returned different ports ({port_1} then \
             {port_2}) -- readback of our own committed remap is being treated as a conflict, \
             which churns the port every packet until PROBE_LIMIT is exhausted and the flow is \
             dropped"
        );

        // A genuinely different conflicting front must still land on its
        // own, distinct port -- idempotency for one flow must not collapse
        // distinctness across flows.
        let front_b = (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 94])), 31000u16);
        let decision_b = resolve_backend_src_port(
            Some((first_writer, client_src_port)),
            front_b,
            client_src_port,
            {
                let rev_flow = &rev_flow;
                move |candidate| {
                    occupant_conflicts(rev_flow.get(&candidate).copied(), front_b, client_src_port)
                }
            },
        );
        let BackendPortDecision::Remap(port_b) = decision_b else {
            panic!("expected a remap for a distinct conflicting front, got {decision_b:?}");
        };
        assert_ne!(
            port_1, port_b,
            "a distinct conflicting front must not be handed the same synthetic port as an \
             unrelated flow's own committed remap"
        );
    }

    #[test]
    fn distinct_flow_reusing_a_committed_synthetic_port_is_not_mistaken_for_a_self_read() {
        // Comparing occupant identity by front alone left a gap: a
        // genuinely DISTINCT flow through the SAME front, whose real source
        // port happens to equal another flow's already-committed synthetic
        // remap port, was misread as "my own earlier commit" -- so it
        // skipped re-probing and silently clobbered the other flow's
        // REV_FLOW entry, misdelivering that flow's return traffic. Identity
        // must be (front, original_client_port): same front with a
        // DIFFERENT client port is a real conflict, not a self-read.
        use std::collections::HashMap;

        let client_port_a = 0x1111u16;
        let first_writer = (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 1])), 6000u16);
        let front_a = (ipv4_mapped_v6(u32::from_ne_bytes([10, 0, 0, 30])), 31000u16);

        // Sim of REV_FLOW keyed by candidate port -> (front,
        // original_client_port), mirroring main.rs's occupant lookup.
        let mut rev_flow: HashMap<u16, (([u8; 16], u16), u16)> = HashMap::new();
        rev_flow.insert(client_port_a, (first_writer, client_port_a));

        // Flow A: conflicts with first_writer at its natural key, gets
        // remapped to a synthetic port.
        let decision_a = resolve_backend_src_port(
            Some((first_writer, client_port_a)),
            front_a,
            client_port_a,
            |candidate| {
                occupant_conflicts(rev_flow.get(&candidate).copied(), front_a, client_port_a)
            },
        );
        let BackendPortDecision::Remap(port_a) = decision_a else {
            panic!(
                "expected flow A to be remapped on conflict with first_writer, got {decision_a:?}"
            );
        };
        rev_flow.insert(port_a, (front_a, client_port_a));

        // Flow B: a DISTINCT flow through the SAME front (front_a) whose
        // real source port happens to equal flow A's committed synthetic
        // port. Its natural reverse key already holds flow A's entry.
        let client_port_b = port_a;
        let existing_occupant = rev_flow.get(&client_port_b).copied();
        let decision_b =
            resolve_backend_src_port(existing_occupant, front_a, client_port_b, |candidate| {
                occupant_conflicts(rev_flow.get(&candidate).copied(), front_a, client_port_b)
            });
        let BackendPortDecision::Remap(port_b) = decision_b else {
            panic!(
                "flow B (real src port {client_port_b} colliding with flow A's synthetic port, \
                 through the same front) must be treated as a conflict and get its own remap, \
                 got {decision_b:?} -- front-only occupant identity misreads it as flow A's own \
                 earlier commit, which would silently clobber flow A's REV_FLOW entry and \
                 misdeliver flow A's return traffic"
            );
        };
        rev_flow.insert(port_b, (front_a, client_port_b));

        assert_eq!(
            rev_flow.get(&port_a).copied(),
            Some((front_a, client_port_a)),
            "flow A's REV_FLOW entry at its synthetic port must survive untouched -- flow B \
             must never have been allowed to write here"
        );
        assert_eq!(
            rev_flow.get(&client_port_a).copied(),
            Some((first_writer, client_port_a)),
            "first_writer's original entry must also survive untouched"
        );
    }

    #[test]
    fn evicting_an_unrelated_earlier_probe_occupant_does_not_change_a_memoized_ports_resolution() {
        // resolve_backend_src_port probes REV_FLOW occupancy in a fixed,
        // deterministic order on EVERY packet. If an UNRELATED
        // flow occupying an EARLIER probe candidate gets evicted by the LRU
        // between two packets of THIS flow, a naive re-probe finds that
        // earlier slot free now and commits to a DIFFERENT port than the one
        // this flow already committed -- breaking the reverse path
        // mid-connection, since the ingress node's un-remap still expects
        // the ORIGINAL port. Memoizing the first resolution and reusing it
        // (`backend_port_resolution`) must make this flow's outcome
        // independent of any other flow's table churn.
        use std::collections::HashMap;

        let client_src_port = 0x9999u16;
        let first_writer = (ipv4_mapped_v6(0x0a00_0001), 6000u16); // occupies the natural key
        let front_a = (ipv4_mapped_v6(0x0a00_001e), 31000u16); // conflicts -> triggers a probe

        let mut rev_flow: HashMap<u16, (([u8; 16], u16), u16)> = HashMap::new();
        rev_flow.insert(client_src_port, (first_writer, client_src_port));

        // An UNRELATED flow occupies the probe's very first candidate (seed
        // offset 0) -- this is the earlier-probe-index occupant the
        // eviction below frees.
        let seed = synthetic_port_seed(front_a.0, front_a.1);
        let earliest_candidate = REMAP_PORT_BASE.wrapping_add(seed);
        let unrelated_earlier_occupant = ((ipv4_mapped_v6(0x0a00_00ff), 9999u16), 1234u16);
        rev_flow.insert(earliest_candidate, unrelated_earlier_occupant);

        let resolve_fresh = |rev_flow: &HashMap<u16, (([u8; 16], u16), u16)>| {
            resolve_backend_src_port(
                Some((first_writer, client_src_port)),
                front_a,
                client_src_port,
                |candidate| {
                    occupant_conflicts(rev_flow.get(&candidate).copied(), front_a, client_src_port)
                },
            )
        };

        // Packet 1: no memo yet -- the real probe must skip the occupied
        // earliest candidate and land on the next free one.
        let BackendPortDecision::Remap(port_x) = resolve_fresh(&rev_flow) else {
            panic!("expected a remap on front-address conflict");
        };
        assert_ne!(
            port_x, earliest_candidate,
            "fixture invariant broken: the earliest candidate must be occupied so packet 1's \
             probe is actually forced past it, or this test doesn't exercise the bug at all"
        );
        rev_flow.insert(port_x, (front_a, client_src_port));
        let memo = Some(port_x);

        // Between packet 1 and packet 2, an UNRELATED flow's entry at the
        // earlier probe index gets evicted by the LRU -- nothing to do with
        // this flow.
        rev_flow.remove(&earliest_candidate);

        // Demonstrates the bug precondition: WITHOUT the memo, a fresh
        // re-probe of the SAME flow now finds the earlier candidate free and
        // commits to a DIFFERENT port than packet 1's.
        let BackendPortDecision::Remap(churned_port) = resolve_fresh(&rev_flow) else {
            panic!("expected a remap on repeat resolution");
        };
        assert_eq!(
            churned_port, earliest_candidate,
            "fixture invariant broken: freeing the earlier occupant must change what a fresh \
             re-probe returns, or this test isn't exercising the bug at all"
        );

        // The fix: packet 2 must never re-probe -- it reuses the memoized
        // port from packet 1, so the just-freed earlier candidate (or any
        // other unrelated table churn) has no way to reach the decision.
        assert_eq!(
            backend_port_resolution(memo),
            BackendPortResolution::Memoized(port_x),
            "packet 2 of the same flow must reuse packet 1's committed port ({port_x}) even \
             though an unrelated occupant at an earlier probe index was freed in between -- \
             reusing the memo instead of re-probing is what keeps the reverse path from \
             breaking mid-connection"
        );
    }

    // Flow-table admission (promote-on-bidirectionality):
    // an evicted-forward-entry-turns-into-a-dropped-return-packet bug would
    // pass every test above (they never touch MAIN/PENDING at all) but break
    // every live connection under a flood, so these get their own group.

    #[test]
    fn forward_admission_established_flow_needs_no_pending_write() {
        // A live flow's forward packets must skip the PENDING insert
        // entirely -- writing PENDING on every packet of an already-
        // established flow would waste PENDING capacity on flows that don't
        // need protecting, shrinking the headroom actually-new connections
        // get during a flood.
        assert_eq!(forward_admission(true), ForwardAdmission::Established);
    }

    #[test]
    fn forward_admission_new_flow_mints_into_pending_only() {
        // The only mint site: a flow with no MAIN entry gets a PENDING
        // write. Critically, `ForwardAdmission` has no variant that asks the
        // caller to write MAIN -- an off-path flood of forward-only packets
        // (arbitrarily many distinct tuples, never producing a return leg)
        // can therefore never populate MAIN by construction, not just by
        // convention.
        assert_eq!(forward_admission(false), ForwardAdmission::MintPending);
    }

    #[test]
    fn fwd_pending_pin_absent_uses_and_inserts_the_candidate() {
        // A flow's first packet has no existing pin, so the freshly-resolved
        // backend (and the uplink it was admitted on) becomes the one this
        // flow sticks to for the rest of its pre-promotion life.
        let candidate = ForwardFlowValue {
            backend: LbFrontBackend {
                backend_node_ip: ipv4_mapped_v6(1),
                pod_ip: ipv4_mapped_v6(100),
            },
            ingress_ifindex: 7,
            target_port: wire_port(8080),
            flags: 0,
        };
        assert_eq!(
            fwd_pending_affinity_pin(None, candidate),
            FwdPendingPin::Insert(candidate)
        );
    }

    #[test]
    fn fwd_pending_pin_present_keeps_the_pinned_backend_not_the_candidate() {
        // A regression that overwrites an existing pin with the newly
        // re-resolved candidate would let an established connection's
        // mid-stream packets land on a different backend -- or a different
        // return uplink -- than the one that answered its first packet,
        // silently breaking session affinity.
        let pinned = ForwardFlowValue {
            backend: LbFrontBackend {
                backend_node_ip: ipv4_mapped_v6(1),
                pod_ip: ipv4_mapped_v6(100),
            },
            ingress_ifindex: 7,
            target_port: wire_port(8080),
            flags: 0,
        };
        let candidate = ForwardFlowValue {
            backend: LbFrontBackend {
                backend_node_ip: ipv4_mapped_v6(2),
                pod_ip: ipv4_mapped_v6(200),
            },
            ingress_ifindex: 9,
            target_port: wire_port(9090),
            flags: 0,
        };
        assert_eq!(
            fwd_pending_affinity_pin(Some(pinned), candidate),
            FwdPendingPin::Keep,
            "an existing pin must never be overwritten by a later packet's re-resolved backend"
        );
    }

    #[test]
    fn return_authorization_established_flow_is_not_re_promoted() {
        // A MAIN hit must short-circuit before PENDING is even consulted --
        // re-running the promote (insert+remove) on every packet of an
        // already-established flow would be wasted work on the hot path and
        // would repeatedly touch PENDING for a flow that no longer needs it.
        assert_eq!(
            return_authorization(true, false),
            ReturnAuthorization::Established
        );
        assert_eq!(
            return_authorization(true, true),
            ReturnAuthorization::Established,
            "a MAIN hit must win even if a stale PENDING entry for the same key also exists"
        );
    }

    #[test]
    fn return_authorization_pending_hit_authorizes_the_reply_without_promoting() {
        // A pod's SYN-ACK to a client that never completes the handshake
        // must still be translated (or the first reply of every connection
        // breaks), but being in PENDING must not itself reach MAIN:
        // promotion is `pending_return_step`'s decision.
        assert_eq!(
            return_authorization(false, true),
            ReturnAuthorization::Pending
        );
    }

    #[test]
    fn return_authorization_drops_stale_or_spoofed_return() {
        // Absent from both tiers means this return answers no flow this
        // node ever forwarded -- the same drop the single-table version
        // performed via FWD_FLOW.get returning None.
        assert_eq!(
            return_authorization(false, false),
            ReturnAuthorization::Drop
        );
    }

    #[test]
    fn established_flow_in_main_survives_a_flood_of_forward_only_flows() {
        // The property the whole split exists for: a spoofed/off-path flood
        // that only ever sends forward-direction packets from varying
        // source ports must not be able to touch -- let alone evict -- an
        // already-established flow sitting in MAIN. Simulates both tiers as
        // plain sets and drives the two pure decision functions exactly as
        // `beep-ebpf` would, without a kernel.
        use std::collections::HashSet;

        let mut main: HashSet<u32> = HashSet::new();
        let mut pending: HashSet<u32> = HashSet::new();
        let established_flow: u32 = 1;

        // Establish one (UDP) flow the ordinary way: forward mints it into
        // PENDING, then its first return leg promotes it into MAIN.
        assert_eq!(
            forward_admission(main.contains(&established_flow)),
            ForwardAdmission::MintPending
        );
        pending.insert(established_flow);
        match return_authorization(
            main.contains(&established_flow),
            pending.contains(&established_flow),
        ) {
            ReturnAuthorization::Pending => {
                assert_eq!(
                    pending_return_step(IPPROTO_UDP, 0, 0, SynAck::default()),
                    PendingStep::Promote
                );
                main.insert(established_flow);
                pending.remove(&established_flow);
            }
            other => panic!("expected the first return leg to be pending, got {other:?}"),
        }
        assert!(main.contains(&established_flow));

        // Flood: 10,000 distinct never-returning flows hammer the forward
        // path. Each is a genuinely new tuple (never in MAIN), so each must
        // mint into PENDING -- never MAIN -- and the established flow's own
        // forward traffic during the flood must keep finding it already in
        // MAIN and skip PENDING entirely.
        for flood_flow in 100..10_100u32 {
            assert_eq!(
                forward_admission(main.contains(&flood_flow)),
                ForwardAdmission::MintPending,
                "flood tuple {flood_flow} was never established, so it must only ever mint \
                 into PENDING"
            );
            pending.insert(flood_flow); // simulates the LRU churning PENDING
            assert_eq!(
                forward_admission(main.contains(&established_flow)),
                ForwardAdmission::Established,
                "an unpromoted flood must not evict established flows out of MAIN -- the \
                 established flow's own forward packets must keep resolving as already-\
                 established throughout the flood, never fall back to re-minting"
            );
        }

        assert!(
            main.contains(&established_flow) && main.len() == 1,
            "MAIN must contain exactly the one flow that was actually promoted via a real \
             return leg -- a flood of {} forward-only tuples must never have written MAIN",
            pending.len()
        );
    }

    #[test]
    fn egress_return_admission_passes_non_backend_traffic_without_a_conntrack_lookup() {
        // uplink_egress_return sees ALL egress traffic leaving the node, not
        // just beep's -- unrelated traffic must be recognizable from
        // POD_TARGETS membership alone, before the caller ever builds the
        // ~37-byte REV_FLOW key, or every unrelated packet leaving the node
        // pays a needless conntrack lookup.
        assert_eq!(
            egress_return_admission(false),
            EgressReturnAdmission::NotBackendTraffic,
            "a packet not sourced from one of this node's backend Pods must short-circuit \
             before REV_FLOW is ever probed"
        );
    }

    #[test]
    fn egress_return_admission_advances_backend_traffic_to_the_conntrack_lookup() {
        // The proceed branch: a packet sourced from one of this node's
        // backend Pods must reach BackendTraffic, not NotBackendTraffic --
        // this is the only thing that lets try_uplink_egress_return probe
        // REV_FLOW at all. If this ever regressed to NotBackendTraffic, a
        // live backend reply would be passed through raw instead of
        // un-DNAT'd and re-encapsulated, breaking every return leg.
        assert_eq!(
            egress_return_admission(true),
            EgressReturnAdmission::BackendTraffic,
            "an identified backend Pod's packet must advance to the REV_FLOW lookup, not be \
             treated as unrelated traffic"
        );
        assert_eq!(
            egress_return_admission(false),
            EgressReturnAdmission::NotBackendTraffic,
            "traffic not sourced from a backend Pod must never advance to the REV_FLOW lookup"
        );
    }

    #[test]
    fn egress_return_early_verdict_passes_a_miss_so_a_hostnetwork_backend_nodes_own_egress_survives(
    ) {
        // A hostNetwork backend's pod IP is the node's own address, so it is
        // in POD_TARGETS and every fresh connection the node originates
        // (SSH replies, kubelet, apiserver) passes admission yet has no
        // FLOW_TABLE reverse entry. Dropping on that miss kills all of the
        // node's own egress. Hook 3's v4 and v6 paths return this value
        // verbatim, so reverting either call site to a drop trips this.
        assert_eq!(
            egress_return_early_verdict::<()>(&Ok(None)),
            Some(TC_ACT_OK_VERDICT),
            "a FLOW_TABLE miss must pass the packet: dropping it kills the node's own \
             SSH/kubelet egress on any node hosting a hostNetwork backend"
        );
    }

    #[test]
    fn egress_return_early_verdict_forwards_a_live_flow() {
        // A genuinely live flow (REV_FLOW hit) still gets un-DNAT'd and
        // re-encapsulated, not dropped or passed raw with the pod's address.
        assert_eq!(egress_return_early_verdict(&Ok(Some(()))), None);
    }

    #[test]
    fn egress_return_early_verdict_drops_a_refused_promotion_rather_than_leak_the_pod_address() {
        assert_eq!(
            egress_return_early_verdict::<()>(&Err(())),
            Some(TC_ACT_SHOT_VERDICT),
            "a reply whose FLOW_TABLE promotion was refused must be dropped; passing it would \
             send the pod's own address to the client as the source"
        );
    }

    #[test]
    fn hook_3_v4_and_v6_return_the_early_verdict_instead_of_an_inline_drop() {
        // The wiring is only checkable in the ebpf source on the host: the
        // pure verdict above proves nothing if a call site stops delegating to
        // it and drops a miss itself, killing a hostNetwork node's own egress.
        let src = include_str!("../../ebpf/src/main.rs");
        assert_eq!(
            src.matches("if let Some(verdict) = egress_return_early_verdict(&rev_lookup) {")
                .count(),
            2,
            "both the v4 and v6 hook-3 paths must delegate to egress_return_early_verdict"
        );
    }

    #[test]
    fn tc_act_verdicts_match_the_kernel_uapi_values() {
        // The ebpf program returns these as raw tc verdicts; a drift from
        // include/uapi/linux/pkt_cls.h would turn a pass into a different action.
        assert_eq!(TC_ACT_OK_VERDICT, 0);
        assert_eq!(TC_ACT_SHOT_VERDICT, 2);
    }

    #[test]
    fn redirected_return_mark_leaves_other_fwmark_users_bits_clear_so_they_coexist() {
        // A beep mark overlapping bits owned by another mark user could match
        // or be rewritten by that user's rules on a node running both.
        assert_eq!(
            REDIRECTED_RETURN_MARK & (0x0000_c000 | 0x0000_0f00 | 0xffff_0000),
            0,
            "REDIRECTED_RETURN_MARK must not set bits in kube-proxy's 0x0000c000 \
             (KUBE-MARK-DROP/MASQ), Cilium's 0x00000f00, or the Tailscale 0x00ff0000 / \
             Calico 0xffff0000 ranges"
        );
    }

    #[test]
    fn is_redirected_return_mark_recognizes_the_decap_return_stamp() {
        // Without recognizing its own stamp, hook 3 treats the
        // redirected-back, already-un-DNAT'd client packet as a backend
        // Pod's raw reply whenever front_ip == pod_ip (hostNetwork same-node),
        // builds a wrong FLOW_TABLE key, and drops it -- silent client
        // timeout on an otherwise-healthy connection.
        assert!(
            is_redirected_return_mark(REDIRECTED_RETURN_MARK),
            "hook 3 must recognize the exact mark try_geneve_decap_return stamps, or the \
             redirected-back packet falls straight back into the POD_TARGETS misread this \
             mark exists to prevent"
        );
    }

    #[test]
    fn is_redirected_return_mark_rejects_an_unmarked_packet() {
        // Genuine backend Pod replies never carry this mark -- if this ever
        // matched an arbitrary/zero mark, hook 3 would wave through real pod
        // traffic without the REV_FLOW admission check it needs.
        assert!(
            !is_redirected_return_mark(0),
            "an unmarked packet (the normal case for a genuine backend Pod reply) must still \
             go through hook 3's POD_TARGETS admission, not skip it"
        );
        assert!(
            !is_redirected_return_mark(0xdead),
            "a nonzero mark that isn't this exact stamp must still go through hook 3's \
             POD_TARGETS admission -- if this ever loosened to `mark != 0`, a genuine backend \
             Pod reply carrying any incidental nonzero skb->mark would be waved through as if \
             it were the redirected-back packet, skipping the REV_FLOW admission check it needs"
        );
    }

    #[test]
    fn decap_forward_drops_a_geneve_pod_ip_no_longer_in_the_local_serving_set() {
        // This is the fix this gate exists for: under cross-node
        // convergence drift, a lagging ingress node can replay a stale
        // Geneve pod_ip that this node has since evicted from POD_TARGETS
        // and reassigned to an unrelated pod. Before this gate,
        // try_geneve_decap_forward DNAT'd to that pod_ip unconditionally --
        // misdelivering a client's traffic to a live, unrelated workload. If
        // this assertion ever reverts to `Deliver`, that cross-pod leak
        // comes back.
        assert_eq!(
            decap_forward_pod_admission(false),
            DecapForwardPodAdmission::Drop,
            "a pod_ip that is not a current POD_TARGETS member must be dropped, never DNAT'd \
             and delivered -- ingress-side drift must degrade to a boundary drop, not a \
             cross-pod leak"
        );
    }

    #[test]
    fn decap_forward_delivers_a_pod_ip_still_in_the_local_serving_set() {
        // The happy path this bead must not regress: a genuinely live,
        // still-serving pod's flow keeps being delivered, not dropped just
        // because the membership gate now exists.
        assert_eq!(
            decap_forward_pod_admission(true),
            DecapForwardPodAdmission::Deliver
        );
    }

    #[test]
    fn peer_node_admission_drops_an_outer_source_absent_from_node_allow() {
        // This is the security property this gate exists for: with
        // rp_filter=0 node-wide, any host that can reach a node's Geneve UDP
        // port can send a packet with a spoofed outer source. If this ever
        // reverts to `Continue`, an attacker's chosen outer source is
        // trusted verbatim again -- both a client-IP-spoofing primitive and,
        // via the stamped `ingress_node_ip` echo, a reflection/amplification
        // primitive against any third-party IP.
        assert_eq!(
            peer_node_admission(false),
            PeerNodeAdmission::Drop,
            "an outer tunnel source with no NODE_ALLOW entry must be dropped, never decap'd -- \
             it cannot be attested as a genuine cluster peer"
        );
    }

    #[test]
    fn peer_node_admission_continues_a_known_peer() {
        // The happy path this bead must not regress: a genuine cluster
        // peer's Geneve traffic keeps decapping, not dropped just because
        // the attestation gate now exists.
        assert_eq!(peer_node_admission(true), PeerNodeAdmission::Continue);
    }

    #[test]
    fn geneve_vni_class_drops_every_vni_beep_never_emits() {
        // A non-beep VNI skips the NODE_ALLOW check that lives inside the
        // two beep branches; passing it would let any host reaching UDP 6081
        // inject a forged-source inner frame onto geneve0.
        for vni in [0, 1, 2, 3, 99, 101, 199, 201, 0x00ff_ffff, u32::MAX] {
            assert_eq!(geneve_vni_class(vni), GeneveVniClass::Drop, "vni {vni}");
        }
    }

    #[test]
    fn ipv4_fragment_never_calls_a_fragment_whole() {
        // A fragment misread as `Whole` has its payload bytes parsed as an
        // L4 header: hostile bytes can mint conntrack rows and get rewritten.
        assert_eq!(ipv4_fragment(0x0000), Ipv4Fragment::Whole);
        assert_eq!(ipv4_fragment(0x4000), Ipv4Fragment::Whole, "DF only");
        assert_eq!(ipv4_fragment(0x2000), Ipv4Fragment::First, "MF, offset 0");
        assert_eq!(ipv4_fragment(0x4000 | 0x2000), Ipv4Fragment::First);
        assert_eq!(ipv4_fragment(0x00b9), Ipv4Fragment::NonFirst, "last frag");
        assert_eq!(ipv4_fragment(0x2001), Ipv4Fragment::NonFirst, "middle frag");
        assert_eq!(ipv4_fragment(0x1fff), Ipv4Fragment::NonFirst, "max offset");
    }

    // Each case below is a drop-vs-pass flip of exactly one condition from the
    // baseline (external client, pod source): the leak the drop closes.
    fn verdict(pod: bool, src_node: bool, dst_cidr: bool, dst_node: bool) -> EgressFragmentVerdict {
        egress_fragment_verdict(true, true, pod, src_node, dst_cidr, dst_node)
    }

    #[test]
    fn icmpv6_or_other_non_tcp_udp_fragment_passes_so_pod_diagnostics_are_never_damaged() {
        assert_eq!(
            egress_fragment_verdict(false, true, true, false, false, false),
            EgressFragmentVerdict::Pass
        );
    }

    #[test]
    fn unready_node_set_never_drops_so_a_starting_node_passes_hostnetwork_fragments() {
        assert_eq!(
            egress_fragment_verdict(true, false, true, false, false, false),
            EgressFragmentVerdict::Pass,
            "an empty NODE_ALLOW makes a node-sourced fragment look like a pod's"
        );
    }

    #[test]
    fn pod_reply_fragment_to_an_external_client_is_dropped_so_the_pod_ip_never_leaks() {
        assert_eq!(
            verdict(true, false, false, false),
            EgressFragmentVerdict::Drop
        );
    }

    #[test]
    fn fragment_from_a_non_backend_source_passes_so_unrelated_host_traffic_is_untouched() {
        assert_eq!(
            verdict(false, false, false, false),
            EgressFragmentVerdict::Pass
        );
    }

    #[test]
    fn fragment_from_a_node_address_passes_so_hostnetwork_backends_and_overlay_outers_survive() {
        assert_eq!(
            verdict(true, true, false, false),
            EgressFragmentVerdict::Pass
        );
    }

    #[test]
    fn fragment_to_an_in_cluster_pod_passes_so_east_west_traffic_is_never_damaged() {
        assert_eq!(
            verdict(true, false, true, false),
            EgressFragmentVerdict::Pass
        );
    }

    #[test]
    fn fragment_to_another_node_passes_so_native_pod_to_node_traffic_survives() {
        assert_eq!(
            verdict(true, false, false, true),
            EgressFragmentVerdict::Pass
        );
    }

    #[test]
    fn only_the_all_conditions_row_drops() {
        for bits in 0u8..64 {
            let v = egress_fragment_verdict(
                bits & 16 != 0,
                bits & 32 != 0,
                bits & 1 != 0,
                bits & 2 != 0,
                bits & 4 != 0,
                bits & 8 != 0,
            );
            let expect = if bits == 1 | 16 | 32 {
                EgressFragmentVerdict::Drop
            } else {
                EgressFragmentVerdict::Pass
            };
            assert_eq!(v, expect, "bits {bits:#06b}");
        }
    }

    #[test]
    fn ipv6_atomic_fragment_is_not_a_fragment_so_whole_datagrams_are_not_dropped() {
        assert!(!ipv6_is_real_fragment(0x0000));
        assert!(!ipv6_is_real_fragment(0x0002), "reserved bit only");
        assert!(ipv6_is_real_fragment(0x0001), "M set, offset 0");
        assert!(ipv6_is_real_fragment(0x00b8), "offset, last fragment");
    }

    fn v4_key(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
        ipv4_mapped_v6(u32::from_ne_bytes([a, b, c, d]))
    }

    #[test]
    fn pod_cidr_contains_only_its_own_range_so_in_cluster_destinations_are_recognised() {
        let cidr = PodCidr::new(v4_key(10, 244, 0, 0), 96 + 16);
        assert!(cidr.contains(&v4_key(10, 244, 7, 9)));
        assert!(!cidr.contains(&v4_key(10, 245, 0, 1)), "adjacent range");
        assert!(!cidr.contains(&v4_key(203, 0, 113, 5)), "external client");
        let v6 = PodCidr::new([0xfd, 0, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 56);
        assert!(v6.contains(&[0xfd, 0, 0x42, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 5]));
        assert!(!v6.contains(&[0xfd, 0, 0x42, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 5]));
        assert!(
            !v6.contains(&v4_key(10, 244, 7, 9)),
            "families stay disjoint"
        );
    }

    #[test]
    fn unset_pod_cidr_contains_nothing_so_a_missing_family_never_exempts_traffic() {
        assert!(!PodCidr::default().contains(&[0u8; 16]));
        assert!(!PodCidr::default().contains(&v4_key(10, 244, 7, 9)));
    }

    #[test]
    fn node_allow_key_matches_the_loader_host_order_key_so_node_destinations_are_recognised() {
        let wire = v4_key(192, 168, 1, 10);
        assert_eq!(
            node_allow_key(wire),
            ipv4_mapped_v6(u32::from_be_bytes([192, 168, 1, 10])),
            "NODE_ALLOW is keyed on the host-order address, a raw packet address is not"
        );
        let v6 = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(node_allow_key(v6), v6);
    }

    #[test]
    fn geneve_vni_class_keeps_the_two_beep_legs() {
        assert_eq!(geneve_vni_class(VNI_FWD), GeneveVniClass::Forward);
        assert_eq!(geneve_vni_class(VNI_RET), GeneveVniClass::Return);
    }

    #[test]
    fn ipv4_rewrite_still_fixes_up_its_header_checksum() {
        // The v4 path this bead must not regress: an IPv4 header carries its
        // own checksum field, and skipping its fixup after a DNAT/un-DNAT
        // address rewrite would leave that field stale, corrupting every v4
        // packet this dataplane rewrites.
        assert_eq!(
            address_rewrite_checksums(false),
            AddressRewriteChecksums::Ipv4HeaderAndL4Pseudo
        );
    }

    #[test]
    fn ipv6_rewrite_never_attempts_an_ip_header_checksum_fixup() {
        // IPv6 has no header checksum field at all. If this ever regressed
        // to `Ipv4HeaderAndL4Pseudo`, `beep-ebpf`'s rewrite path would call
        // `l3_csum_replace` at an offset that isn't a checksum on a v6
        // header, corrupting real header/payload bytes instead of fixing up
        // a checksum -- exactly the bug this decision function exists to
        // prevent.
        assert_eq!(
            address_rewrite_checksums(true),
            AddressRewriteChecksums::L4PseudoOnly
        );
    }

    fn test_front() -> LbFrontKey {
        LbFrontKey {
            front_ip: ipv4_mapped_v6(u32::from_ne_bytes([10, 96, 0, 10])),
            front_port: 80,
            proto: 6,
            _pad: 0,
        }
    }

    fn v6_client(i: u32) -> [u8; 16] {
        let mut ip = [0u8; 16];
        ip[0] = 0xfd;
        ip[4..8].copy_from_slice(&(i / 16).to_be_bytes());
        ip[12..16].copy_from_slice(&i.to_be_bytes());
        ip
    }

    fn v4_client(i: u32) -> [u8; 16] {
        ipv4_mapped_v6(u32::from_ne_bytes((0x0a00_0000 + i).to_be_bytes()))
    }

    const SEED: u64 = 0x0123_4567_89AB_CDEF;
    const PINNED_SEEDED_HASH: u32 = 3_215_820_629;

    // Structured (sequential) inputs on purpose: real clients are sequential
    // addresses and ephemeral ports, which is what weak hashes bunch up on.
    fn chi_square(seed: u64, client: fn(u32) -> [u8; 16], n: u32) -> f64 {
        let front = test_front();
        let total = 20_000u32;
        let mut counts = [0u32; 8];
        for i in 0..total {
            let slot =
                select_backend_slot(seed, client(i / 40), 32768 + (i % 40) as u16, &front, n)
                    .unwrap();
            counts[slot as usize] += 1;
        }
        let expected = total as f64 / n as f64;
        counts[..n as usize]
            .iter()
            .map(|&c| (c as f64 - expected).powi(2) / expected)
            .sum()
    }

    #[test]
    fn same_flow_always_picks_same_slot_or_established_tcp_sessions_split() {
        let front = test_front();
        let first = select_backend_slot(SEED, v4_client(7), 40000, &front, 5);
        for _ in 0..100 {
            assert_eq!(
                select_backend_slot(SEED, v4_client(7), 40000, &front, 5),
                first
            );
        }
        assert_eq!(
            flow_hash(SEED, v6_client(7), 40000, &front),
            flow_hash(SEED, v6_client(7), 40000, &front)
        );
    }

    #[test]
    fn hash_value_is_pinned_so_nodes_and_releases_agree_on_flow_placement() {
        let front = test_front();
        assert_eq!(
            flow_hash(SEED, v4_client(1), 1234, &front),
            PINNED_SEEDED_HASH
        );
    }

    #[test]
    fn different_seeds_reassign_most_flows_or_a_client_can_precompute_backends_offline() {
        let front = test_front();
        let (a, b) = (SEED, SEED ^ 1);
        let total = 1000u32;
        let moved = (0..total)
            .filter(|&i| {
                let pick = |s| {
                    select_backend_slot(s, v4_client(i / 40), 32768 + (i % 40) as u16, &front, 8)
                };
                pick(a) != pick(b)
            })
            .count();
        // Independent uniform placement over 8 slots moves ~7/8 of flows.
        assert!(
            moved > total as usize * 3 / 4,
            "only {moved}/{total} flows moved between seeds"
        );
    }

    #[test]
    fn seed_high_and_low_halves_both_matter_or_half_the_secret_is_ignored() {
        let front = test_front();
        let base = flow_hash(SEED, v4_client(1), 1234, &front);
        assert_ne!(flow_hash(SEED ^ 1, v4_client(1), 1234, &front), base);
        assert_ne!(
            flow_hash(SEED ^ (1 << 63), v4_client(1), 1234, &front),
            base
        );
    }

    #[test]
    fn slot_is_always_below_count_or_dataplane_indexes_past_the_endpoint_table() {
        let front = test_front();
        for n in 1..=64u32 {
            for i in 0..500u32 {
                let s =
                    select_backend_slot(SEED, v6_client(i), 1000 + i as u16, &front, n).unwrap();
                assert!(s < n, "slot {s} out of range for n={n}");
            }
        }
        for h in [0, 1, u32::MAX / 2, u32::MAX - 1, u32::MAX] {
            assert!(slot_in_range(h, u32::MAX).unwrap() < u32::MAX);
        }
    }

    #[test]
    fn zero_endpoints_yields_none_instead_of_a_bogus_slot() {
        let front = test_front();
        assert_eq!(select_backend_slot(SEED, v4_client(1), 1, &front, 0), None);
        assert_eq!(slot_in_range(u32::MAX, 0), None);
    }

    #[test]
    fn single_endpoint_always_slot_zero_or_a_lone_pod_loses_traffic() {
        let front = test_front();
        for i in 0..1000u32 {
            assert_eq!(
                select_backend_slot(SEED, v4_client(i), i as u16, &front, 1),
                Some(0)
            );
        }
    }

    #[test]
    fn client_ip_affinity_pins_one_client_to_one_slot_across_source_ports() {
        let front = test_front();
        let mut sticky = meta(1, 8);
        sticky.flags = FRONT_FLAG_CLIENT_IP_AFFINITY;
        let plain = meta(1, 8);
        let slot_of = |m: &FrontMeta, port: u16| {
            let h = front_flow_hash(SEED, v4_client(7), port, &front, m);
            select_endpoint_slot(h, m.count, m.local_count).unwrap()
        };
        let sticky_slots: std::collections::HashSet<u16> =
            (32768..33768).map(|p| slot_of(&sticky, p)).collect();
        assert_eq!(
            sticky_slots.len(),
            1,
            "new connections from one client IP must reuse one backend or sticky sessions break"
        );
        let plain_slots: std::collections::HashSet<u16> =
            (32768..33768).map(|p| slot_of(&plain, p)).collect();
        assert!(
            plain_slots.len() > 1,
            "without affinity ports must still spread load across backends"
        );
        let other_clients: std::collections::HashSet<u16> = (0..200)
            .map(|c| {
                let h = front_flow_hash(SEED, v4_client(c), 4000, &front, &sticky);
                select_endpoint_slot(h, 8, 0).unwrap()
            })
            .collect();
        assert!(
            other_clients.len() > 1,
            "affinity must still spread distinct clients across backends"
        );
    }

    #[test]
    fn v4_clients_spread_evenly_or_one_pod_is_overloaded() {
        for seed in [0, SEED, u64::MAX] {
            for n in 2..=8 {
                let x = chi_square(seed, v4_client, n);
                // df<=7; 30 is beyond the p=0.001 critical value (24.3).
                assert!(x < 30.0, "seed={seed:#x} n={n} chi-square {x}");
            }
        }
    }

    #[test]
    fn v6_clients_spread_evenly_or_one_pod_is_overloaded() {
        for seed in [0, SEED, u64::MAX] {
            for n in 2..=8 {
                let x = chi_square(seed, v6_client, n);
                assert!(x < 30.0, "seed={seed:#x} n={n} chi-square {x}");
            }
        }
    }

    #[test]
    fn every_tuple_field_influences_the_hash_or_those_flows_pile_onto_one_pod() {
        let front = test_front();
        let base = flow_hash(SEED, v4_client(1), 1000, &front);
        let mut other_front = front;
        other_front.front_port = 81;
        let mut other_proto = front;
        other_proto.proto = 17;
        let mut other_front_ip = front;
        other_front_ip.front_ip[15] ^= 1;
        assert_ne!(flow_hash(SEED, v4_client(2), 1000, &front), base);
        assert_ne!(flow_hash(SEED, v4_client(1), 1001, &front), base);
        assert_ne!(flow_hash(SEED, v4_client(1), 1000, &other_front), base);
        assert_ne!(flow_hash(SEED, v4_client(1), 1000, &other_proto), base);
        assert_ne!(flow_hash(SEED, v4_client(1), 1000, &other_front_ip), base);
    }

    #[test]
    fn every_ip_byte_influences_the_hash_or_ips_sharing_a_suffix_pile_onto_one_pod() {
        let front = test_front();
        let client = v6_client(0x0102_0304);
        let base = flow_hash(SEED, client, 1000, &front);
        for i in 0..16 {
            let mut c = client;
            c[i] ^= 0x80;
            assert_ne!(
                flow_hash(SEED, c, 1000, &front),
                base,
                "client_ip byte {i} ignored"
            );
            let mut f = front;
            f.front_ip[i] ^= 0x80;
            assert_ne!(
                flow_hash(SEED, client, 1000, &f),
                base,
                "front_ip byte {i} ignored"
            );
        }
    }

    #[test]
    fn one_hash_serves_full_and_local_subrange_or_local_preference_needs_a_second_hash() {
        let front = test_front();
        let h = flow_hash(SEED, v4_client(3), 5555, &front);
        let all = slot_in_range(h, 6).unwrap();
        let local = slot_in_range(h, 2).unwrap();
        assert!(all < 6 && local < 2);
        assert_eq!(
            Some(all),
            select_backend_slot(SEED, v4_client(3), 5555, &front, 6)
        );
        assert_eq!(
            Some(local),
            select_backend_slot(SEED, v4_client(3), 5555, &front, 2)
        );
    }

    fn backend_n(n: u8) -> LbFrontBackend {
        LbFrontBackend {
            backend_node_ip: [n; 16],
            pod_ip: [n.wrapping_add(100); 16],
        }
    }

    fn meta(generation: u32, count: u16) -> FrontMeta {
        meta_local(generation, count, 0)
    }

    fn meta_local(generation: u32, count: u16, local_count: u16) -> FrontMeta {
        FrontMeta {
            generation,
            count,
            flags: 0,
            local_count,
            _pad: 0,
        }
    }

    // Each backend has its own target port, as with named ports.
    fn port_n(n: u8) -> u16 {
        wire_port(8000 + n as u16)
    }

    fn pin_n(n: u8) -> ForwardFlowValue {
        ForwardFlowValue {
            backend: backend_n(n),
            ingress_ifindex: 2,
            target_port: port_n(n),
            flags: 0,
        }
    }

    fn forward_n(n: u8) -> IngressSteer {
        IngressSteer::Forward {
            backend: backend_n(n),
            target_port: port_n(n),
        }
    }

    // Endpoint table for one front: slot i -> backend_n(order[i]).
    fn table(order: &[u8]) -> impl Fn(FrontEndpointKey) -> Option<FrontEndpoint> + '_ {
        table_local(order, 0)
    }

    // As `table`, with the first `local` slots flagged `ENDPOINT_FLAG_IS_LOCAL`.
    fn table_local(
        order: &[u8],
        local: usize,
    ) -> impl Fn(FrontEndpointKey) -> Option<FrontEndpoint> + '_ {
        move |k| {
            order.get(k.slot as usize).map(|&n| FrontEndpoint {
                backend: backend_n(n),
                target_port: port_n(n),
                flags: if (k.slot as usize) < local {
                    ENDPOINT_FLAG_IS_LOCAL
                } else {
                    0
                },
                _pad: [0; 4],
            })
        }
    }

    fn steer_new_flow(client: [u8; 16], port: u16, order: &[u8]) -> IngressSteer {
        let front = test_front();
        ingress_steer(
            meta(1, order.len() as u16),
            None,
            None,
            flow_hash(SEED, client, port, &front),
            front,
            table(order),
        )
    }

    #[test]
    fn established_flow_keeps_its_pod_when_endpoints_change_or_reorder_or_live_tcp_breaks() {
        let front = test_front();
        for client in [v4_client as fn(u32) -> [u8; 16], v6_client] {
            for i in 0..200u32 {
                let port = 32768 + i as u16;
                let hash = flow_hash(SEED, client(i), port, &front);
                let first = steer_new_flow(client(i), port, &[1, 2, 3, 4]);
                let IngressSteer::Forward {
                    backend,
                    target_port,
                } = first
                else {
                    panic!("new flow must forward");
                };
                let pinned = ForwardFlowValue {
                    backend,
                    ingress_ifindex: 2,
                    target_port,
                    flags: 0,
                };
                for after in [&[1u8, 2, 3, 4, 5][..], &[4, 3, 2, 1], &[9], &[7, 8]] {
                    let steered = ingress_steer(
                        meta(2, after.len() as u16),
                        Some(pinned),
                        None,
                        hash,
                        front,
                        table(after),
                    );
                    assert_eq!(steered, first);
                }
            }
        }
    }

    #[test]
    fn pending_flow_keeps_its_pod_when_endpoints_change_or_first_reply_lands_elsewhere() {
        let front = test_front();
        let steered = ingress_steer(
            meta(2, 2),
            None,
            Some(pin_n(3)),
            flow_hash(SEED, v4_client(1), 4000, &front),
            front,
            table(&[8, 9]),
        );
        assert_eq!(steered, forward_n(3));
    }

    #[test]
    fn established_pin_beats_stale_pending_pin() {
        let front = test_front();
        let steered = ingress_steer(
            meta(1, 2),
            Some(pin_n(1)),
            Some(pin_n(2)),
            0,
            front,
            table(&[5, 6]),
        );
        assert_eq!(steered, forward_n(1));
    }

    #[test]
    fn new_flows_spread_across_endpoints_v4_and_v6_or_one_pod_takes_all_load() {
        for client in [v4_client as fn(u32) -> [u8; 16], v6_client] {
            let mut seen = [0u32; 4];
            for i in 0..2000u32 {
                match steer_new_flow(client(i / 40), 32768 + (i % 40) as u16, &[0, 1, 2, 3]) {
                    IngressSteer::Forward { backend, .. } => {
                        seen[backend.backend_node_ip[0] as usize] += 1
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
            assert!(seen.iter().all(|&c| c > 300), "skewed spread: {seen:?}");
        }
    }

    #[test]
    fn new_flow_uses_the_row_at_its_hashed_slot() {
        let front = test_front();
        let hash = flow_hash(SEED, v6_client(9), 5000, &front);
        let want = slot_in_range(hash, 5).unwrap() as u16;
        let mut asked = None;
        let _ = ingress_steer(meta(7, 5), None, None, hash, front, |k| {
            asked = Some(k);
            None
        });
        assert_eq!(
            asked,
            Some(FrontEndpointKey {
                front,
                generation: 7,
                slot: want,
                _pad: 0
            })
        );
    }

    #[test]
    fn endpoint_row_miss_drops_instead_of_leaking_front_traffic_to_the_host() {
        let front = test_front();
        for client in [v4_client(1), v6_client(1)] {
            let steered = ingress_steer(
                meta(1, 3),
                None,
                None,
                flow_hash(SEED, client, 1234, &front),
                front,
                |_| None,
            );
            assert_eq!(steered, IngressSteer::Drop);
        }
    }

    #[test]
    fn pinned_flow_keeps_forwarding_when_front_drains_to_zero_endpoints() {
        let front = test_front();
        for (n, established, pending) in [(1, Some(pin_n(1)), None), (2, None, Some(pin_n(2)))] {
            let steered = ingress_steer(meta(1, 0), established, pending, 0, front, |_| {
                panic!("no row may be read for a pinned flow")
            });
            assert_eq!(
                steered,
                forward_n(n),
                "a rolling update can drop the ready count to 0; live connections must drain, not reset"
            );
        }
    }

    #[test]
    fn new_flow_forwards_the_target_port_of_its_chosen_endpoint() {
        // Decap reads this port from the option instead of looking the front
        // up, so a wrong port here DNATs to a port the pod does not serve.
        let front = test_front();
        let hash = flow_hash(SEED, v4_client(4), 6000, &front);
        let slot = slot_in_range(hash, 3).unwrap() as usize;
        let order = [4u8, 5, 6];
        let steered = ingress_steer(meta(1, 3), None, None, hash, front, table(&order));
        assert_eq!(steered, forward_n(order[slot]));
    }

    #[test]
    fn unpinned_flow_on_front_without_endpoints_is_silently_dropped() {
        let front = test_front();
        let steered = ingress_steer(meta(1, 0), None, None, 0, front, |_| {
            panic!("no row may be read when count is 0")
        });
        assert_eq!(steered, IngressSteer::Drop);
    }

    fn spread_hashes() -> impl Iterator<Item = u32> {
        let front = test_front();
        (0..2000u32)
            .map(move |i| flow_hash(SEED, v4_client(i / 40), 32768 + (i % 40) as u16, &front))
    }

    #[test]
    fn local_only_front_spreads_over_every_local_slot() {
        // All ready pods are local: locality must not narrow the choice below
        // the full set, or one pod takes all the load.
        let mut seen = [0u32; 3];
        for hash in spread_hashes() {
            seen[select_endpoint_slot(hash, 3, 3).unwrap() as usize] += 1;
        }
        assert!(seen.iter().all(|&c| c > 400), "skewed spread: {seen:?}");
    }

    #[test]
    fn front_without_local_pods_spreads_over_all_ready_slots() {
        // local_count == 0 must mean "no preference", not "no slots": a node
        // with no local pod still has to serve the front from remote ones.
        let mut seen = [0u32; 5];
        for hash in spread_hashes() {
            seen[select_endpoint_slot(hash, 5, 0).unwrap() as usize] += 1;
        }
        assert!(seen.iter().all(|&c| c > 250), "skewed spread: {seen:?}");
    }

    #[test]
    fn mixed_front_never_leaves_the_local_prefix_so_no_flow_pays_a_cross_node_hop() {
        let mut seen = [0u32; 2];
        for hash in spread_hashes() {
            let slot = select_endpoint_slot(hash, 6, 2).unwrap();
            assert!(slot < 2, "slot {slot} is remote although local pods exist");
            seen[slot as usize] += 1;
        }
        assert!(
            seen.iter().all(|&c| c > 700),
            "local pods unevenly loaded: {seen:?}"
        );
    }

    #[test]
    fn local_count_above_ready_count_selects_nothing_instead_of_clamping() {
        // A clamped local_count would index slots the generation never wrote.
        for hash in [0, 1, u32::MAX / 2, u32::MAX] {
            assert_eq!(select_endpoint_slot(hash, 2, 3), None);
            assert_eq!(select_endpoint_slot(hash, 0, 1), None);
            assert_eq!(select_endpoint_slot(hash, 0, 0), None);
        }
    }

    #[test]
    fn locality_never_changes_the_slot_when_every_pod_is_local_or_none_is() {
        for hash in spread_hashes() {
            assert_eq!(
                select_endpoint_slot(hash, 4, 4),
                select_endpoint_slot(hash, 4, 0)
            );
        }
    }

    #[test]
    fn new_flow_on_a_mixed_front_is_steered_to_a_local_pod() {
        // Backends 1,2 are local (slots 0,1); 7,8,9 are remote.
        let front = test_front();
        let order = [1u8, 2, 7, 8, 9];
        for hash in spread_hashes() {
            let steered = ingress_steer(
                meta_local(3, 5, 2),
                None,
                None,
                hash,
                front,
                table_local(&order, 2),
            );
            assert!(
                steered == forward_n(1) || steered == forward_n(2),
                "steered to a remote pod: {steered:?}"
            );
        }
    }

    #[test]
    fn new_flow_falls_back_to_remote_pods_when_none_is_local() {
        let front = test_front();
        let order = [7u8, 8, 9];
        let mut seen = [false; 3];
        for hash in spread_hashes() {
            match ingress_steer(meta(3, 3), None, None, hash, front, table(&order)) {
                IngressSteer::Forward { backend, .. } => {
                    seen[(backend.backend_node_ip[0] - 7) as usize] = true
                }
                other => panic!("a front with only remote pods must still forward: {other:?}"),
            }
        }
        assert_eq!(seen, [true; 3]);
    }

    #[test]
    fn corrupt_local_count_drops_new_flows_without_reading_a_row() {
        let front = test_front();
        let steered = ingress_steer(meta_local(1, 2, 3), None, None, 0, front, |_| {
            panic!("no row may be read when local_count exceeds count")
        });
        assert_eq!(steered, IngressSteer::Drop);
    }

    #[test]
    fn local_prefix_row_not_flagged_local_is_dropped_not_forwarded() {
        // Selection trusts the writer's ordering; a row in the prefix that
        // does not claim to be local means the prefix is wrong, and forwarding
        // it could defeat locality or hit a stale slot.
        let front = test_front();
        let steered = ingress_steer(
            meta_local(1, 3, 2),
            None,
            None,
            0,
            front,
            table_local(&[1, 2, 3], 0),
        );
        assert_eq!(steered, IngressSteer::Drop);
    }

    #[test]
    fn pinned_flow_keeps_its_remote_pod_after_a_local_pod_appears() {
        // A local pod coming up must not move live connections off the pod
        // that holds their state.
        let front = test_front();
        let steered = ingress_steer(meta_local(2, 3, 1), Some(pin_n(9)), None, 0, front, |_| {
            panic!("no row may be read for a pinned flow")
        });
        assert_eq!(steered, forward_n(9));
    }

    #[test]
    fn front_level_flags_do_not_turn_on_locality() {
        // FrontMeta::flags says the node owns the front; the endpoint flag
        // says a pod is local. Only local_count and the row flag drive
        // selection.
        let front = test_front();
        let mut m = meta(1, 2);
        m.flags = ENDPOINT_FLAG_IS_LOCAL;
        let steered = ingress_steer(m, None, None, 0, front, table_local(&[1, 2], 0));
        assert_eq!(steered, forward_n(1));
    }

    const SYN_ACK: u8 = TCP_FLAG_SYN | ACK;
    const FIN_ACK: u8 = TCP_FLAG_FIN | ACK;
    const P0: GcParity = GcParity {
        udp: false,
        tcp: false,
    };

    fn step_tcp(existing: Option<u16>, tcp_flags: u8, side: FlowSide) -> FlowStep {
        flow_step(existing, IPPROTO_TCP, tcp_flags, side, P0)
    }

    /// Replays a packet sequence on one row; returns its final flags. Panics
    /// if any packet is told to skip its row: every packet of an established
    /// connection, retransmits included, must still find it.
    fn replay(seq: &[(FlowSide, u8)]) -> u16 {
        let mut row = 0;
        for (side, flags) in seq {
            match step_tcp(Some(row), *flags, *side) {
                FlowStep::Keep => {}
                FlowStep::Write(f) => row = f,
                FlowStep::Skip => panic!("{side:?} {flags:#x} lost its row"),
            }
        }
        row
    }

    fn is_closed(flags: u16) -> bool {
        flags & FLOW_FLAG_CLOSED != 0
    }

    use FlowSide::{Client as C, Pod as P};

    // A model of one client's reverse rows on a backend node, driven by the
    // same pure functions the datapath calls, to prove the remap window
    // survives many closed connections (the production failure was every new
    // colliding connection dropped once 16 stale rows pinned the window).
    // (front, original client port, flags)
    type ModelRow = (([u8; 16], u16), u16, u16);

    #[derive(Default)]
    struct BackendModel {
        // backend src port -> ((front, original port), flags)
        rev: std::collections::HashMap<u16, ModelRow>,
        // natural client port -> remapped backend port
        memo: std::collections::HashMap<u16, u16>,
        track_close: bool,
    }

    impl BackendModel {
        fn forward(
            &mut self,
            front: ([u8; 16], u16),
            port: u16,
            tcp_flags: u8,
        ) -> Option<BackendPortDecision> {
            let backend_port = match self.memo.get(&port) {
                Some(p) => *p,
                None => {
                    let occupant = |r: &ModelRow| {
                        reverse_occupant(&RevFlowValue {
                            ingress_node_ip: [0; 16],
                            front_ip: r.0 .0,
                            front_port: r.0 .1,
                            original_client_port: r.1,
                            _pad: 0,
                            flags: r.2,
                        })
                    };
                    let natural = self.rev.get(&port).and_then(occupant);
                    let rev = &self.rev;
                    let decision = resolve_backend_src_port(natural, front, port, |c| {
                        occupant_conflicts(rev.get(&c).and_then(occupant), front, port)
                    });
                    match decision {
                        BackendPortDecision::NoRemap => port,
                        BackendPortDecision::Remap(p) => {
                            self.memo.insert(port, p);
                            p
                        }
                        BackendPortDecision::Exhausted => return Some(decision),
                    }
                }
            };
            self.touch(front, port, backend_port, tcp_flags, FlowSide::Client, true);
            None
        }

        fn pod(&mut self, front: ([u8; 16], u16), port: u16, tcp_flags: u8) {
            let backend_port = self.memo.get(&port).copied().unwrap_or(port);
            self.touch(front, port, backend_port, tcp_flags, FlowSide::Pod, false);
        }

        fn touch(
            &mut self,
            front: ([u8; 16], u16),
            port: u16,
            backend_port: u16,
            tcp_flags: u8,
            side: FlowSide,
            creates: bool,
        ) {
            let mine = self
                .rev
                .get(&backend_port)
                .filter(|r| r.0 == front && r.1 == port)
                .map(|r| r.2);
            if !creates && mine.is_none() {
                return;
            }
            let step = if self.track_close {
                flow_step(mine, IPPROTO_TCP, tcp_flags, side, P0)
            } else {
                FlowStep::Write(mine.unwrap_or(0))
            };
            if let FlowStep::Write(f) = step {
                self.rev.insert(backend_port, (front, port, f));
            }
        }

        fn close(&mut self, front: ([u8; 16], u16), port: u16) {
            self.forward(front, port, FIN_ACK);
            self.pod(front, port, ACK);
            self.pod(front, port, FIN_ACK);
            self.forward(front, port, ACK);
        }
    }

    fn run_colliding_pairs(track_close: bool, pairs: u16) -> Option<u16> {
        let (a, b) = (([1; 16], 80), ([2; 16], 80));
        let mut m = BackendModel {
            track_close,
            ..Default::default()
        };
        for port in 1000..1000 + pairs {
            for front in [a, b] {
                if m.forward(front, port, TCP_FLAG_SYN).is_some() {
                    return Some(port);
                }
                m.pod(front, port, SYN_ACK);
            }
            m.close(a, port);
            m.close(b, port);
        }
        None
    }

    #[test]
    fn rows_never_marked_closed_exhaust_the_remap_window_at_the_sixteenth_pair() {
        // Reproduces the production cut: this is why the closed mark exists.
        assert_eq!(
            run_colliding_pairs(false, 100),
            Some(1000 + PROBE_LIMIT),
            "without the closed mark the 17th colliding connection must be refused"
        );
    }

    // Closed rows linger until the sweep, so the window only stays open if a
    // new connection may take a closed row's slot.
    #[test]
    fn lingering_closed_rows_do_not_pin_the_remap_window_shut() {
        assert_eq!(
            run_colliding_pairs(true, 500),
            None,
            "a colliding connection was refused although every earlier one had closed cleanly"
        );
    }

    #[test]
    fn a_closed_row_is_not_an_occupant_but_a_live_one_is() {
        let row = |flags| RevFlowValue {
            ingress_node_ip: [0; 16],
            front_ip: [1; 16],
            front_port: 80,
            original_client_port: 1000,
            _pad: 0,
            flags,
        };
        assert_eq!(
            reverse_occupant(&row(0)),
            Some((([1; 16], 80), 1000)),
            "a live row must keep blocking other flows from its slot"
        );
        assert_eq!(
            reverse_occupant(&row(FLOW_FLAG_CLOSED)),
            None,
            "a closed row lingering for retransmits must not block new connections"
        );
    }

    fn slot_row(front: ([u8; 16], u16), client_port: u16, flags: u16) -> RevFlowValue {
        RevFlowValue {
            ingress_node_ip: [0; 16],
            front_ip: front.0,
            front_port: front.1,
            original_client_port: client_port,
            _pad: 0,
            flags,
        }
    }

    #[test]
    fn own_natural_row_skips_the_port_memo() {
        let front = ([1; 16], 80);
        let slot = natural_reverse_slot(Some(&slot_row(front, 1000, 0)), front, 1000);
        assert_eq!(slot, NaturalReverseSlot::Own);
        assert!(
            slot.skips_port_memo(),
            "an established flow must not pay two memo lookups per packet"
        );
    }

    #[test]
    fn natural_row_of_another_flow_still_consults_the_port_memo() {
        let slot =
            natural_reverse_slot(Some(&slot_row(([2; 16], 80), 1000, 0)), ([1; 16], 80), 1000);
        assert_eq!(slot, NaturalReverseSlot::Other);
        assert!(
            !slot.skips_port_memo(),
            "a remapped flow would be sent out on its natural port and misrouted"
        );
        let same_front_other_port =
            natural_reverse_slot(Some(&slot_row(([1; 16], 80), 5000, 0)), ([1; 16], 80), 1000);
        assert_eq!(
            same_front_other_port,
            NaturalReverseSlot::Other,
            "a flow whose real port equals another flow's synthetic port must not read its row as its own"
        );
    }

    #[test]
    fn free_natural_slot_still_consults_the_port_memo() {
        let front = ([1; 16], 80);
        for row in [None, Some(slot_row(front, 1000, FLOW_FLAG_CLOSED))] {
            let slot = natural_reverse_slot(row.as_ref(), front, 1000);
            assert_eq!(slot, NaturalReverseSlot::Free);
            assert!(
                !slot.skips_port_memo(),
                "the other occupant may have expired since the flow was remapped; skipping the memo would move it mid-connection"
            );
        }
    }

    // The live smoke's port-remap stage: front A's connection is half-closed
    // (client FIN acked, pod never closes) while front B reuses the same
    // client port and is remapped; B then closes pod-first with separate ACKs.
    // A half-closed connection must stay live and keep its slot.
    #[test]
    fn remapped_connection_closing_is_marked_closed_without_touching_the_live_one() {
        let (a, b) = (([1; 16], 80), ([2; 16], 80));
        let port = 40000;
        let mut m = BackendModel {
            track_close: true,
            ..Default::default()
        };
        assert_eq!(m.forward(a, port, TCP_FLAG_SYN), None);
        m.pod(a, port, SYN_ACK);
        m.forward(a, port, FIN_ACK);
        m.pod(a, port, ACK);
        assert_eq!(m.forward(b, port, TCP_FLAG_SYN), None);
        assert!(
            m.memo.contains_key(&port),
            "B must be remapped while A holds the natural key, or the scenario proves nothing"
        );
        m.pod(b, port, SYN_ACK);
        m.pod(b, port, FIN_ACK);
        m.forward(b, port, ACK);
        m.forward(b, port, FIN_ACK);
        m.pod(b, port, ACK);
        assert!(
            m.rev
                .get(&port)
                .is_some_and(|r| r.0 == a && !is_closed(r.2)),
            "the half-closed connection's row must stay live"
        );
        assert_eq!(
            m.rev.len(),
            2,
            "the closed remapped connection's row lingers until the sweep"
        );
        assert!(
            m.rev.values().any(|r| r.0 == b && is_closed(r.2)),
            "B's row must be marked closed, not deleted"
        );
    }

    // The lost-final-ACK failure: the pod retransmits its FIN because the
    // client's final ACK was lost. Deleting the row at the ACK left that FIN
    // without a row, so the pod stuck in LAST-ACK.
    #[test]
    fn retransmitted_fin_after_close_still_finds_its_row() {
        let closed = replay(&[(C, FIN_ACK), (P, ACK), (P, FIN_ACK), (C, ACK)]);
        assert!(is_closed(closed), "FIN in both directions closes the row");
        let rst_closed = replay(&[(C, ACK), (P, TCP_FLAG_RST)]);
        assert!(is_closed(rst_closed), "RST closes the row");
        assert_eq!(
            flow_step(
                Some(rst_closed),
                IPPROTO_TCP,
                ACK,
                P,
                GcParity {
                    udp: true,
                    tcp: false
                }
            ),
            FlowStep::Write(rst_closed | FLOW_FLAG_UDP_PARITY),
            "a packet on an RST-closed row must not reopen it"
        );
        let flipped = GcParity {
            udp: true,
            tcp: false,
        };
        for (side, flags) in [(P, FIN_ACK), (C, ACK), (C, FIN_ACK), (P, ACK)] {
            assert_eq!(
                step_tcp(Some(closed), flags, side),
                FlowStep::Keep,
                "{side:?} {flags:#x} on a current-parity closed row must not write"
            );
            assert_eq!(
                flow_step(Some(closed), IPPROTO_TCP, flags, side, flipped),
                FlowStep::Write(closed | FLOW_FLAG_UDP_PARITY),
                "{side:?} {flags:#x} must keep CLOSED set and renew the linger parity"
            );
        }
    }

    // Servers that close as soon as they read EOF send FIN+ACK with no
    // separate ACK; any FIN order must end up closed.
    #[test]
    fn fin_in_both_directions_closes_in_any_order() {
        for (first, second) in [(C, P), (P, C)] {
            assert!(
                is_closed(replay(&[(first, FIN_ACK), (second, FIN_ACK)])),
                "first FIN from {first:?}: FIN, FIN+ACK must close"
            );
        }
    }

    #[test]
    fn a_half_closed_connection_stays_live_so_the_pod_can_still_reply() {
        assert!(
            !is_closed(replay(&[(C, FIN_ACK), (P, ACK), (P, ACK), (P, ACK)])),
            "one FIN is a half-close, not the end of the connection"
        );
        assert!(
            !is_closed(replay(&[(C, ACK), (P, ACK), (C, ACK)])),
            "ordinary traffic must not close the row"
        );
    }

    #[test]
    fn rst_marks_an_existing_row_closed_and_never_creates_one() {
        for side in [FlowSide::Client, FlowSide::Pod] {
            let FlowStep::Write(flags) = step_tcp(Some(0), TCP_FLAG_RST, side) else {
                panic!("RST from {side:?} must write the closed mark");
            };
            assert!(is_closed(flags), "RST from {side:?}");
        }
        assert_eq!(
            step_tcp(None, TCP_FLAG_RST, FlowSide::Client),
            FlowStep::Skip,
            "a stray RST must not create a row"
        );
    }

    #[test]
    fn syn_on_a_lingering_closed_row_starts_a_fresh_connection() {
        let closed = FLOW_FLAG_FIN_CLIENT | FLOW_FLAG_FIN_POD | FLOW_FLAG_CLOSED;
        assert_eq!(
            step_tcp(Some(closed), TCP_FLAG_SYN, FlowSide::Client),
            FlowStep::Write(0),
            "a reused 4-tuple must not inherit the old connection's closed mark: the short sweep \
             would delete its live row"
        );
    }

    #[test]
    fn udp_never_closes_on_flag_bits() {
        let step = flow_step(
            Some(0),
            IPPROTO_UDP,
            TCP_FLAG_RST | TCP_FLAG_FIN,
            FlowSide::Pod,
            GcParity::default(),
        );
        assert_eq!(step, FlowStep::Keep, "UDP payload bytes are not TCP flags");
    }

    #[test]
    fn closing_moves_a_tcp_row_to_the_short_sweep() {
        let odd_udp = GcParity {
            udp: true,
            tcp: false,
        };
        let live = FLOW_FLAG_TCP_PARITY;
        assert_eq!(sweep_class(0, IPPROTO_TCP), IPPROTO_TCP);
        assert_eq!(sweep_class(FLOW_FLAG_CLOSED, IPPROTO_TCP), IPPROTO_UDP);
        let FlowStep::Write(closed) = flow_step(
            Some(live),
            IPPROTO_TCP,
            TCP_FLAG_RST,
            FlowSide::Pod,
            odd_udp,
        ) else {
            panic!("RST must write the closed mark");
        };
        assert!(
            closed & FLOW_FLAG_UDP_PARITY != 0,
            "the closed row must carry the short sweep's current parity so the linger starts now"
        );
    }

    #[test]
    fn short_sweep_reclaims_a_closed_tcp_row_but_not_a_live_one() {
        // The short sweep ran at udp=false; its parity is now udp=true, so
        // rows untouched since carry the stale (clear) bit.
        let after_flip = GcParity {
            udp: true,
            tcp: false,
        };
        assert!(
            parity_sweep_deletes(FLOW_FLAG_CLOSED, IPPROTO_TCP, after_flip),
            "a closed row untouched for a full short interval must be reclaimed, not kept 12 h"
        );
        assert!(
            !parity_sweep_deletes(
                FLOW_FLAG_CLOSED | FLOW_FLAG_UDP_PARITY,
                IPPROTO_TCP,
                after_flip
            ),
            "a closed row still passing retransmits must outlive the sweep"
        );
        assert!(
            !parity_sweep_deletes(0, IPPROTO_TCP, after_flip),
            "a live TCP row is on the long backstop and must not be reclaimed by the short sweep"
        );
    }

    #[test]
    fn retransmits_on_a_closed_row_renew_its_linger() {
        let closed = FLOW_FLAG_CLOSED | FLOW_FLAG_FIN_CLIENT | FLOW_FLAG_FIN_POD;
        let odd_udp = GcParity {
            udp: true,
            tcp: false,
        };
        assert_eq!(
            flow_step(Some(closed), IPPROTO_TCP, FIN_ACK, FlowSide::Pod, odd_udp),
            FlowStep::Write(closed | FLOW_FLAG_UDP_PARITY),
            "the pod's retransmitted FIN must keep the row until the final ACK passes"
        );
    }

    #[test]
    fn matched_packet_copies_parity_once_per_interval() {
        let odd = GcParity {
            udp: true,
            tcp: false,
        };
        assert_eq!(
            flow_step(Some(0), IPPROTO_UDP, 0, FlowSide::Client, odd),
            FlowStep::Write(FLOW_FLAG_UDP_PARITY)
        );
        assert_eq!(
            flow_step(
                Some(FLOW_FLAG_UDP_PARITY),
                IPPROTO_UDP,
                0,
                FlowSide::Client,
                odd
            ),
            FlowStep::Keep,
            "a row already at the global parity must cost no write"
        );
        assert_eq!(
            flow_step(
                Some(FLOW_FLAG_UDP_PARITY),
                IPPROTO_UDP,
                0,
                FlowSide::Pod,
                P0
            ),
            FlowStep::Write(0),
            "the parity bit follows the global value back down"
        );
    }

    #[test]
    fn sweep_deletes_only_rows_untouched_since_the_previous_flip() {
        let odd = GcParity {
            udp: true,
            tcp: false,
        };
        // Touched this interval: bit == global parity.
        assert!(!parity_sweep_deletes(
            FLOW_FLAG_UDP_PARITY,
            IPPROTO_UDP,
            odd
        ));
        // Idle: still carries the previous parity.
        assert!(parity_sweep_deletes(0, IPPROTO_UDP, odd));
        // Each class is judged by its own bit and parity.
        assert!(!parity_sweep_deletes(0, IPPROTO_TCP, odd));
        assert!(parity_sweep_deletes(FLOW_FLAG_TCP_PARITY, IPPROTO_TCP, P0));
        assert!(
            !parity_sweep_deletes(0, 1, odd),
            "protocols the dataplane never stores are never swept"
        );
    }

    #[test]
    fn source_range_key_head_is_the_whole_front_tuple_so_ranges_never_leak_across_fronts() {
        assert_eq!(
            SOURCE_RANGE_FRONT_BITS as usize,
            core::mem::size_of::<LbFrontKey>() * 8,
            "a shorter exact-match head would let one front's ranges admit clients of another"
        );
        assert_eq!(
            core::mem::size_of::<SourceRangeData>() * 8,
            source_range_prefix_len(128) as usize
        );
        assert_eq!(source_range_prefix_len(0), SOURCE_RANGE_FRONT_BITS);
    }

    #[test]
    fn mask_prefix_canonicalises_so_equivalent_cidrs_are_one_trie_row() {
        let v4 = ipv4_mapped_v6(u32::from_ne_bytes([10, 1, 2, 3]));
        // 10.1.2.3/8 -> 10.0.0.0/8, expressed as v4-mapped /104.
        let masked = mask_prefix(v4, 96 + 8);
        assert_eq!(masked[12..16], [10, 0, 0, 0]);
        assert_eq!(masked[10..12], [0xff, 0xff], "the mapped prefix is kept");
        assert_eq!(mask_prefix(v4, 128), v4);
        assert_eq!(mask_prefix(v4, 0), [0u8; 16], "/0 matches everything");
        let mut v6 = [0u8; 16];
        v6[0] = 0xfd;
        v6[1] = 0xff;
        let masked = mask_prefix(v6, 9);
        assert_eq!(masked[0], 0xfd);
        assert_eq!(masked[1], 0x80, "partial byte keeps only its top bit");
        assert_eq!(masked[2..], [0u8; 14]);
    }

    fn range_front(v4: bool) -> LbFrontKey {
        LbFrontKey {
            front_ip: if v4 {
                ipv4_mapped_v6(u32::from_ne_bytes([192, 0, 2, 10]))
            } else {
                [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10]
            },
            front_port: 80u16.to_be(),
            proto: IPPROTO_TCP,
            _pad: 0,
        }
    }

    #[test]
    fn source_cidr_parses_v4_into_the_mapped_space_and_masks_host_bits() {
        let c = parse_source_cidr("10.1.2.3/8").unwrap();
        assert!(c.v4);
        assert_eq!(c.bits, 104);
        assert_eq!(c.addr[10..], [0xff, 0xff, 10, 0, 0, 0]);
        let (data, len) = c.row(range_front(true)).unwrap();
        assert_eq!(len, 160 + 104);
        assert_eq!(data.client, c.addr);
    }

    #[test]
    fn source_cidr_rejects_what_is_not_a_cidr_so_a_typo_never_widens_a_range() {
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "2001:db8::/129",
            "x/8",
            "10.0.0.0/x",
            "",
        ] {
            assert!(parse_source_cidr(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn source_cidr_row_requires_the_fronts_own_family() {
        let any_v6 = parse_source_cidr("::/0").unwrap();
        assert!(
            any_v6.row(range_front(true)).is_none(),
            "::/0 would otherwise admit every v4 client through the v4-mapped space"
        );
        assert!(any_v6.row(range_front(false)).is_some());
        let any_v4 = parse_source_cidr("0.0.0.0/0").unwrap();
        assert!(any_v4.row(range_front(false)).is_none());
        assert_eq!(any_v4.row(range_front(true)).unwrap().1, 160 + 96);
    }

    #[test]
    fn unrestricted_front_never_touches_the_trie_and_restricted_front_obeys_it() {
        assert!(source_admitted(0, || panic!(
            "lookup on an unrestricted front"
        )));
        assert!(source_admitted(FRONT_FLAG_CLIENT_IP_AFFINITY, || panic!(
            "unrelated flags must not trigger a lookup"
        )));
        assert!(source_admitted(FRONT_FLAG_SOURCE_RANGES, || true));
        assert!(
            !source_admitted(FRONT_FLAG_SOURCE_RANGES, || false),
            "a client outside loadBalancerSourceRanges must not get a flow"
        );
        assert!(!source_admitted(
            FRONT_FLAG_SOURCE_RANGES | FRONT_FLAG_CLIENT_IP_AFFINITY,
            || false
        ));
    }

    #[test]
    fn port_memo_survives_only_with_its_reverse_row() {
        assert!(port_memo_wanted(1234, Some(1234)));
        assert!(!port_memo_wanted(1234, None), "orphaned memo");
        assert!(
            !port_memo_wanted(1234, Some(999)),
            "the reverse row now belongs to another flow"
        );
    }

    /// A non-evicting table of `cap` rows: a new key into a full table is
    /// refused, as `BPF_MAP_TYPE_HASH` refuses with E2BIG.
    struct FakeTable {
        rows: std::cell::RefCell<std::collections::HashSet<&'static str>>,
        cap: usize,
    }

    impl FakeTable {
        fn insert(&self, key: &'static str) -> bool {
            let mut rows = self.rows.borrow_mut();
            rows.contains(key) || (rows.len() < self.cap && rows.insert(key))
        }
        fn remove(&self, key: &'static str) {
            self.rows.borrow_mut().remove(key);
        }
        fn has(&self, key: &'static str) -> bool {
            self.rows.borrow().contains(key)
        }
    }

    fn promote(table: &FakeTable, remapped: bool) -> bool {
        promote_reverse_pair(
            remapped,
            || table.insert("reverse"),
            || table.insert("memo"),
            || table.remove("reverse"),
        )
    }

    #[test]
    fn memo_refusal_leaves_no_reverse_row_so_the_retry_stays_possible() {
        // A reverse row without its memo un-NATs a remapped flow to the wrong
        // port, and the caller keeps the pending rows only on `false`: a
        // half-promoted pair would be invisible to the retransmit.
        let table = FakeTable {
            rows: Default::default(),
            cap: 1,
        };
        assert!(!promote(&table, true));
        assert!(
            !table.has("reverse"),
            "a refused memo must roll the reverse row back"
        );
        let table = FakeTable { cap: 2, ..table };
        assert!(promote(&table, true), "the retry lands once a slot frees");
        assert!(table.has("reverse") && table.has("memo"));
    }

    #[test]
    fn reverse_refusal_inserts_nothing_and_a_plain_flow_needs_no_memo_slot() {
        let full = FakeTable {
            rows: Default::default(),
            cap: 0,
        };
        assert!(!promote(&full, true));
        assert!(!full.has("memo"), "no memo without its reverse row");
        let one = FakeTable {
            rows: Default::default(),
            cap: 1,
        };
        assert!(
            promote(&one, false),
            "an unremapped flow must not need a second slot"
        );
        assert!(!one.has("memo"));
    }

    #[test]
    fn table_pressure_warns_on_new_refusals_or_ninety_percent_occupancy() {
        // A silent full table looks like a client-side connect failure.
        assert!(table_pressure_warn(5, 4, 0, 16384), "a refusal advanced");
        assert!(table_pressure_warn(0, 0, 14746, 16384), "90% occupancy");
        assert!(!table_pressure_warn(5, 5, 14745, 16384));
        assert!(!table_pressure_warn(0, 0, 0, 16384));
    }

    #[test]
    fn new_flow_rate_ignores_a_reloaded_counter_so_operators_see_no_phantom_spike() {
        assert_eq!(new_flows_per_sec(160, 100, 30.0), 2.0);
        assert_eq!(
            new_flows_per_sec(5, 100, 30.0),
            0.0,
            "counter reset by a dataplane reload"
        );
        assert_eq!(new_flows_per_sec(10, 0, 0.0), 0.0, "zero interval");
    }

    #[test]
    fn restarted_controller_reports_no_new_flow_rate_from_a_lifetime_counter() {
        // The pinned counter keeps its pre-restart total; dividing it by the
        // new controller's uptime would print a phantom spike.
        assert_eq!(new_flows_rate(5_000_000, None, 30.0), None);
        assert_eq!(new_flows_rate(5_000_060, Some(5_000_000), 30.0), Some(2.0));
    }
}
