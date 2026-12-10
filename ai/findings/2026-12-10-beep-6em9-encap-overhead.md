# Geneve encap overhead audit

Bead: beep-6em9

**Answer: up to 38 B can be cut (74 -> 36 B on a v4 underlay, 94 -> 56 B on v6), of which 14 B (L3 Geneve, no inner Ethernet) is cheap and simplifies the dataplane, so do that first; the 24 B of options are removable only with a protocol change on each leg and are operator decisions.**

Nothing was built or run: kernel behaviour below that is not read from this repo is marked UNVERIFIED and has a "measure" line.

## 1. Byte accounting

Constants: `geneve_overhead` (`common/src/lib.rs:456-459`) = `14 + outer_ip + 8 + 8 + opt_len`; asserted 74/94 at `common/src/lib.rs:2548-2549`.

| Component | v4 underlay | v6 underlay | Source |
|---|---|---|---|
| Inner Ethernet header | 14 | 14 | `ETH_HLEN` `ebpf/src/main.rs:103`; `geneve0` is created `type geneve external` with no inner-proto flag (`src/lib.rs:1210`), so frames are TEB (Ethernet) |
| Outer IP | 20 | 40 | kernel, from `bpf_skb_set_tunnel_key` (`ebpf/src/main.rs:1031`, v6 via `set_tunnel_remote` :900) |
| UDP | 8 | 8 | kernel |
| Geneve base | 8 | 8 | kernel (VNI = `tunnel_id`, `VNI_FWD`=100 / `VNI_RET`=200, `common/src/lib.rs:1309-1311`) |
| Option TLV | 24 | 24 | `POD_ID_OPT_LEN` `common/src/lib.rs:420` (forward); return echo is a literal `[0u8; 24]` at `ebpf/src/main.rs:2413` and `:2555` |
| **Total** | **74** | **94** | |

Option TLV breakdown (identical shape both legs, `common/src/lib.rs:425-433`, `ebpf/src/main.rs:2413-2418`):
class `0xffff` 2 B + type 1 B + length-word 1 B = 4 B header; 16 B dual-stack address (v4 inner packets use the v4-mapped form, so 12 of 16 B are constant for v4 pods); 2 B port; 2 B pad to the RFC 8926 word multiple. Forward carries `pod_ip:target_port`; return carries `front_ip:front_port`.

Where the 14 B Ethernet comes from in practice: on an Ethernet uplink the uplink's own L2 header is reused as the inner Ethernet (`l3_ethertype == NO_L3_ETHERTYPE`, `ebpf/src/main.rs:1056`); on an L3-only uplink such as `tailscale0`, `redirect_to_geneve` adds one with `bpf_skb_change_head(ETH_HLEN)` and stores the ethertype (`:1056-1069`). Either way 14 B is on the wire.

## 2. What reads each component, and what breaks if it goes

**Outer IP / UDP / Geneve base**: required for any UDP-tunnel scheme; source IP feeds `NODE_ALLOW` admission (`tunnel_remote`, `try_geneve_decap_forward` :1533, `try_geneve_decap_return` :1922); VNI picks forward vs return branch (`geneve_vni_class`, `common/src/lib.rs:1326`) and drops everything else.

**Inner Ethernet (14 B)**: beep never uses its content. The only reads are the decap dispatch `ctx.load::<u16>(12)` for ethertype (`:1573`, `:1949`) and the fixed `IP_*`/`L4_*` offsets of the decap v4/v6 bodies, which assume a 14 B L2 prefix. The return redirect already handles the "synthetic all-zero L2 after decap" hazard (`redirect_client_bound`, `:1972`). It exists only because `geneve0` defaults to inner proto TEB.

**Forward option (`pod_ip` + `target_port`, 24 B)**: read once in `try_geneve_decap_forward` (`:1543-1561`) for the `POD_TARGETS` membership gate (`is_pod_target`, `:1568`) and the DNAT target. The backend cannot derive it: ingress picks the endpoint slot (`FRONT_ENDPOINTS`, `common/src/lib.rs:384-404`), flow pins are per-ingress, and slots/generations are per-node, so a bare slot index is exposed to cross-node drift (design doc `docs/design/ebpf-lb-dataplane.md:315-322` records this as the reason raw IP:port was chosen).

**Return option (`front_ip:front_port`, 24 B)**: read in `try_geneve_decap_return` (`:1930-1947`) to rebuild the ingress forward key `(client, cport, front, fport, proto)` (`:2057`) and to un-DNAT the source (`:2084`). It exists because the backend returns the packet still sourced `pod_ip:target_port`, so the ingress sees no front identity. The design doc (`:71-77`, `:168`) calls it load-bearing. It is load-bearing only because un-DNAT happens on the ingress; it is derivable at the backend, which already stores `rev.front_ip`/`rev.front_port` and rewrites the L4 port on this exact path (`:2402-2418`).

### Candidates

**A. L3 Geneve (inner proto = IPv4/IPv6, no inner Ethernet): -14 B.**
Kernel support: `geneve` link attribute `IFLA_GENEVE_INNER_PROTO_INHERIT` ("innerprotoinherit"), which makes `geneve0` an ARPHRD_NONE device that carries the skb protocol as the Geneve protocol type. UNVERIFIED which kernel first has it; measure: `ip link add t0 type geneve external innerprotoinherit` on every target kernel (Lima guest, CI runner, node OSes) and check `include/uapi/linux/if_link.h`. If any supported kernel lacks it, this option is a hard kernel floor. The geneve receive side IS used (it fills the tunnel metadata that `bpf_skb_get_tunnel_key`/`_opt` read at `:949`, `:1546`, `:1934`), so keeping the kernel `geneve0` and only changing its mode is the minimal route; the receive side accepts the L3 proto types in inherit mode.
Expected kernel behaviour (UNVERIFIED, from `net/core/filter.c` as remembered): `bpf_redirect` of an L2 skb to a device without a mac header pulls the mac header automatically, so Ethernet-uplink encap needs no strip code, and L3-uplink encap no longer needs `change_head` + ethertype store.
Code impact: forward/return encap lose the `l3_ethertype` parameter and the `change_head` branch (`:1022-1069`, call sites `:1197`, `:2426`, `:2568`): net deletion; this also removes the `.rodata`-promotion workaround. Decap bodies on `geneve0` lose the 14 B L2 prefix: `IP_*`/`L4_*` constants shift (the uplink hooks are already const-generic over `L2_HLEN`, so the pattern exists), and the family dispatch becomes the IP version nibble (as the L3-only uplink path already does, `:1205-1209`) instead of `load(12)`. The v4 and v6 bodies stay duplicated but each shrinks by one concept. Verifier: offsets are constants and no new helper is added; risk is the existing fragile pointer/`Option` shapes noted in comments (`:1011-1015`, `:2438-2442`), so expect one verifier iteration. Return redirect to an Ethernet uplink must always use `bpf_redirect_neigh` (already so, `:1974`), and the all-zero-MAC special case disappears.
Compat: wire break (old and new nodes cannot decap each other); `geneve0` must be recreated with the new flag. `ensure_geneve_iface` only creates when missing (`src/lib.rs:1207`), so an existing `geneve0` must be deleted on upgrade (the README already documents `ip link del geneve0`, `deploy/README.md:722`) or the loader must detect and recreate.
Tests: `common` const tests at `:2514-2557` and the README table change; pure-Rust parts unchanged; real coverage is `scripts/smoke.sh` (VM round trip) plus the tailscale 2-node smoke on a 1280 MTU.

**B. Drop the return option by un-DNAT on the backend: -24 B on the return leg only.**
At hook 3 the backend already looks up the reverse row, restores the client port, and builds the echo (`:2402-2418`). Instead rewrite `src` from `pod_ip:target_port` to `front_ip:front_port` there (same checksum helper the ingress uses, `:2084`) and send with no option; the ingress then keys on inner `(dst=client, src=front)` exactly as today, so admission strength is unchanged (the echo was equally peer-supplied). Deletes `GENEVE_OPT_TYPE_FRONT_ECHO` and the 24 B stack arrays at both v4/v6 egress sites and the option read in `try_geneve_decap_return`; adds one `rewrite_ip_port` call to each of the two egress bodies and removes one from each of the two return-decap bodies (net roughly neutral). UNVERIFIED: whether the backend egress path can rewrite `src` to an address the backend does not own without tripping local checks (the redirect to `geneve0` bypasses routing, same pattern as `:2095-2106`); measure with the smoke on a 2-node run. Return leg matters most for QUIC (server-to-client bulk), so this is independently valuable. Compat: wire break on the return leg; the doc's design statement ("un-DNAT on the ingress, step 7") changes and the flow-key reasoning at `docs/design/ebpf-lb-dataplane.md:162-169` needs an edit.

**C. Shrink the forward option: -12 B (v4 pod) to -24 B (no option).**
- C1. v4-pod variant (4 B hdr + 4 B addr + 2 B port + 2 B pad = 12 B): decap reads the option into a 24 B buffer and uses the length returned by `bpf_skb_get_tunnel_opt` to pick v4 vs v6 (today it requires exactly 24, `:1556`); the encap site knows the family so the size is a per-site const. Cost: one more length class in the decode helper, two encodes. v6 pods unchanged (24 B). No new maps; no drift hazard.
- C2. Endpoint id instead of address (4 B hdr + 4 B data = 8 B, -16 B; or id packed into the 24-bit VNI with no option, -24 B): backend resolves `(front, generation, slot)` -> pod and port from its own `FRONT_ENDPOINTS`. Real trade-off: per-node slot/generation drift can deliver a flow to the wrong pod/port (the existing `is_pod_target` gate no longer protects the port), and VNI packing loses the "unknown VNI is dropped" filter. Operator decision; the design doc explicitly rejected this ("map-ordering/id-collision surface", `:319-320`).

**D. Alternatives to Geneve.**
- IPIP/SIT/ip6tnl `external`: 20 B (v4) / 40 B (v6), the smallest option, but no VNI (direction must be signalled another way, e.g. two devices or TOS), no options (so A/B/C are prerequisites, not alternatives), no UDP entropy for underlay ECMP, no UDP port for NAT/security groups (IP protocol 4/41 is blocked more often than UDP 6081), and v4-in-v6 needs a second device type, doubling the attach/verifier surface. Saves 16 B vs the best Geneve. DEFER.
- FOU/GUE: 28-32 B; per-device (not per-skb) encap config conflicts with `external` mode on at least some kernels (UNVERIFIED). Saves 4-8 B vs Geneve; not worth a new datapath. DEFER.
- Keeping kernel `geneve0` receive: needed by A-C; the alternatives above replace it entirely, which is the larger cost.

**E. Other findings.**
- UDP checksum: outer UDP csum is already left to the kernel; no saving.
- Outer IPv4 has no options; nothing to trim. Geneve base is fixed 8 B.
- 2 B pad inside each option exists only to hit the 4 B multiple (RFC 8926 3.4); a 16+2 payload cannot shrink without dropping 2 B of data.
- The README MTU table and `geneve_overhead` doc comment are the only places the numbers live; both need updating together with whichever step lands.

## 3. Effect on a 1280 B underlay (`tailscale0`)

Inner IP packet limit = 1280 - overhead. Fit tests use inner IP sizes: 1228 B (v4 Initial: 1200 + 8 + 20), 1248 B (v6 Initial: 1200 + 8 + 40), 1278 B (Chrome-size, taken as inner IP size as given; if that was a UDP payload add 28/48 B and nothing below fits).

| Scenario | Overhead v4 / v6 underlay | Max inner v4-underlay / v6-underlay | 1228 | 1248 | 1278 |
|---|---|---|---|---|---|
| Today | 74 / 94 | 1206 / 1186 | no | no | no |
| A | 60 / 80 | 1220 / 1200 | no | no | no |
| A + B (return leg) | fwd 60 / 80, ret 36 / 56 | ret 1244 / 1224, fwd 1220 / 1200 | ret: v4 yes (v4 underlay) | no | no |
| A + B + C1 (v4 pods, v4 underlay) | fwd 48, ret 36 | fwd 1232, ret 1244 | yes (both legs) | no | no |
| A + B + C2 (id option 8 B, v4 underlay) | fwd 44, ret 36 | fwd 1236, ret 1244 | yes | no | no |
| A + B + C2 (id in VNI) | 36 / 56 both legs | 1244 / 1224 | yes on v4 underlay; v6 underlay no (1224) | no | no |
| IPIP (D) | 20 / 40 | 1260 / 1240 | yes | v4 underlay yes | no |

Conclusions: a 1228 B inner packet fits on a v4 1280 underlay only with A plus both options reduced (A+B+C1 suffices for v4 pods; v6 pods need C2); no Geneve variant fits 1248 B inner on a v6 underlay (floor 56 B -> 1224) nor 1248 B anywhere (v4-underlay floor 36 B -> 1244); 1278 B fits no scenario here (it would need an overhead of 2 B). Pod-MTU planning on wg0 (1420) is unaffected in kind: A alone moves it from 1346 to 1360.

## 4. Ranked options

| Pri | Option | Saves | Decision needed? |
|---|---|---|---|
| HIGH | A. L3 Geneve (inner proto inherit) | 14 B both legs | No for design; kernel floor check first |
| MED | B. Backend un-DNAT, drop return option | 24 B return leg | Operator: changes the documented NAT placement |
| MED | C1. 12 B v4-pod forward option | 12 B fwd (v4 pods) | Low risk; no new maps |
| LOW | C2. Endpoint id in option or VNI | 16-24 B fwd | Operator: drift/misdelivery trade-off, previously rejected |
| DEFER | D. IPIP / FOU / GUE | 16-24 B more | Operator: loses UDP entropy/NAT-friendliness and VNI |

## 5. Measurements that would settle open questions

1. `ip link add t0 type geneve external innerprotoinherit` on the Lima guest kernel, CI runner and node OS images (kernel floor for A).
2. After A on a 2-node run: `bpftool prog` verifier stats and `tcpdump -ni <uplink> udp port 6081` showing outer length 14 B smaller.
3. For B: smoke round trip with the backend rewriting `src` at hook 3; confirm no `kfree_skb` drop reason at the backend egress.
