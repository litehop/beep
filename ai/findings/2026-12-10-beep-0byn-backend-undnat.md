# Backend un-DNAT vs symmetric return

Bead: beep-0byn

**Recommendation: adopt (b), backend-side un-DNAT, after the L3 Geneve change lands: the backend already holds every datum it needs, so it needs no new state, no new map and no new trust, and it takes 24 B off the return leg; but treat it as a modest, header-ratio win (about 1.6 % of a 1400 B return packet), not an MTU win, and do not rank it above the forward-leg trims.**

Nothing was built or run. Claims not read from this repo are marked UNVERIFIED. Line numbers are against `main` at 847f5ea. The audit this builds on (option B, `ai/findings/2026-12-10-beep-6em9-encap-overhead.md`) is on the open PR for beep-6em9 and not yet on `main`.

## 1. The two designs

**(a) Today.** Backend hook 3 (`try_uplink_egress_return_headers_v4`, `ebpf/src/main.rs:2340`; v6 `:2493`) un-remaps the client port (`:2402`), then stamps a 24 B option carrying `rev.front_ip:rev.front_port` (`:2413-2418`) and redirects to `geneve0`. The ingress (`try_geneve_decap_return`, `:1918`) reads the option (`:1930-1947`), rebuilds `(client, cport, front, fport, Forward)` (`:2057-2065`), finds its forward row, rewrites `src` from `pod:tport` to `front:fport` (`:2084`), marks and redirects to the client uplink (`:2116-2123`). Documented as step 6-7 (`docs/design/ebpf-lb-dataplane.md:71-77`) and "un-DNAT on the ingress" (`:323-325`).

**(b) Backend un-DNAT.** Hook 3 additionally rewrites `src` to `front_ip:front_port` and sends with no option. The ingress keys on inner `(dst=client:cport, src=front:fport)`, the same tuple it builds today, then redirects as today.

## 2. Where the state lives in (b)

The backend needs nothing new. The forward option carries only `pod_ip:target_port` (`common/src/lib.rs:425-433`), but the backend does not take the front from it: decap reads `FRONT_IP` off the untouched inner dst before DNAT (`:1601`, v6 `:1797`; design doc `:65-67`) and writes it into the reverse row. `RevFlowValue` (`common/src/lib.rs:644-652`) already holds `ingress_node_ip`, `front_ip`, `front_port`, `original_client_port`. Hook 3 already looks that row up (`:2392-2396`) and already uses it twice, for the port un-remap and for the echo. (b) just applies `rev.front_*` to the packet instead of the option. Port remap composes cleanly: un-remap and un-DNAT both finish on the backend before encap, and the ingress never sees a remapped port (it does not today either, `:2398-2401`).

## 3. What the client sees, and routing pitfalls

The client sees the same source in both designs: the ingress rewrites or receives `src=front`, and the redirect to the client uplink is unchanged (`:2123`). The ingress still needs `ctx.set_mark(REDIRECTED_RETURN_MARK)` and `bpf_redirect_neigh` (`:2095-2123`): the decapped packet still has `src` equal to a local address, which the kernel martian-drops (`IP_LOCAL_SOURCE`) if it is not redirected. That code path does not shrink.

Asymmetric routing: none introduced. The return still goes backend to ingress inside Geneve, and the outer source is the backend node's own underlay address. The inner `src=front` is never exposed to the underlay, so the anti-spoof / uRPF / NAT objections that rejected DSR (`docs/decisions/servicelb-symmetric-geneve-return.md:31-41`) do not apply: no packet leaves a node on a wire sourced as an address it does not own. What does change is the ADR's literal sentence "The backend node never sources a packet as the front IP" (`:18`) and its un-DNAT-at-ingress wording (`:20`); both need an edit, and the ADR's Consequences stay true.

UNVERIFIED: that the backend egress path may rewrite `src` to a non-owned address on a packet redirected to `geneve0` without a local drop. The existing precedent is the reverse direction (`:2095-2106`, redirect bypasses the receive-side routing check). Measure with a 2-node smoke and `kfree_skb` drop reasons.

A residual hazard that exists in both designs, not worse in (b): hook 3 passes on a reverse-row miss (`egress_return_early_verdict`, `common/src/lib.rs:1067`), so a lost backend row leaks the pod's raw reply.

## 4. Interactions

- **`loadBalancerSourceRanges`**: enforced on the ingress, on new flows only, before any rewrite (`docs/design/ebpf-lb-dataplane.md:113-140`). The return leg is not touched. No change.
- **FLOW_TABLE capacity/eviction**: no new rows, no new row width; the reverse role already writes the row at decap. `FLOW_TABLE` is a `HashMap` of 16384 (`ebpf/src/main.rs:387`) that refuses rather than evicts (`docs/design/ebpf-lb-dataplane.md:178-179`), so the "dual-role node's reverse burst LRU-evicts a forward row" concern in beep-szr describes an earlier map type and, from the code, does not apply as written (beep-szr's text still says LRU; UNVERIFIED whether a separate eviction path exists). Either way (b) neither adds nor removes reverse writes.
- **Admission strength**: the ingress forward-row lookup keyed by peer-supplied data is unchanged. Today the key's front half comes from the echo, which the peer chose; in (b) it comes from the inner src, which the peer also chose. Both are gated by `NODE_ALLOW` source admission (`:1922`) and a forward-row hit (`forward_row_for_return`, `:1995`). Equal.
- **Dual-role node**: a node that is ingress for one flow and backend for another holds forward and reverse rows distinguished by the direction tag (`docs/design/ebpf-lb-dataplane.md:201-204`). (b) moves no key across that boundary. How a same-node ingress+backend flow traverses Geneve is UNVERIFIED (not read).
- **hostNetwork backend**: the `front == pod_ip` case that forced the mark (`:2110-2115`) is unchanged, because the mark stays on the ingress.

## 5. Failure modes

| Event | (a) | (b) |
|---|---|---|
| Backend restart / reverse-row loss | Hook 3 misses, passes the raw reply; flow dies. | Same. |
| Ingress restart / forward-row loss | Return decap drops (`forward_row_for_return` miss). | Same. |
| Backend row says front X, ingress pinned front Y | Echo X misses the ingress key, drop. | Inner src X misses the key, drop. |
| Mixed-version nodes | n/a | Old ingress reads no option and drops; wire break on the return leg, deploy atomically. Acceptable pre-1.0. |

The failure surface is identical because in (a) the echo was itself derived from the same backend row. Nothing new can diverge between the two nodes.

## 6. Code, verifier and test impact

- Delete `GENEVE_OPT_TYPE_FRONT_ECHO` (`:101`), the two 24 B stack arrays (`:2413`, `:2555`), and the option read plus the `front_ip_v6`/`front_port` parameters of `try_geneve_decap_return` and its v4/v6 bodies (`:1930-1951`, `:2033`, `:2128`). The return decap dispatches directly on the inner family, then reads `front` from inner `IP_SRC`/`L4_SPORT` it already loads (`:2049-2050`).
- Add one `rewrite_ip_port` (v4) / `rewrite_ipv6_port` (v6) to each of the two egress bodies, in place of `rewrite_l4_port` (`:2402`), and remove one from each return-decap body. Net near zero lines; the 512 B stack gets a 24 B array relief on the egress side, where `redirect_to_geneve`'s option argument also goes (`:2420`).
- The egress hook is the more verifier-fragile site (packet-pointer/`Option` merge warnings, `:2438-2442`); the rewrite uses the `ctx.load`/`store` helper form, not `load_direct`, so expect one verifier iteration. UNVERIFIED until built.
- `redirect_to_geneve` may then take a zero-length option on the return call; that is a small branch in a shared helper. UNVERIFIED how it handles an empty option today (not read in detail).
- Tests: `forward_option_needs_no_more_underlay_headroom_than_the_return_echo` (`common/src/lib.rs:2541-2547`) asserts a return option that no longer exists; it is replaced by a return-leg overhead assertion (50 B v4 / 70 B v6 with the inner Ethernet, 24 B less than today). The port-remap and un-remap logic is already unit-tested in common; the new behaviour (src rewrite on egress, key from inner src on ingress) is dataplane-only and covered by `scripts/smoke.sh` and the 2-node smoke, not by host tests.

## 7. Bytes saved

Return leg only: 24 B per packet, on 74 B (v4 underlay) or 94 B (v6) of overhead, giving 50 B or 70 B. For a 1400 B inner packet that is 1474 to 1450 on the wire, 1.6 %. The return leg carries the bulk (QUIC downloads, TCP responses); the forward leg (requests, ACKs) is unchanged.

It is not an MTU win on its own. A pod has one MTU, and the forward leg still pays 74/94 B, so the usable pod MTU stays set by the forward leg unless the operator also sets the pod MTU above the forward limit, which would break large client-to-pod packets. A client QUIC Initial travels the forward leg. UNVERIFIED how clients' MSS/PMTU react to an asymmetric path; do not claim the README MTU table improves from (b) alone (the audit table's "ret" columns assume the pod MTU can exploit the return slack).

## 8. Third options

- **(c) Smaller return echo, no placement change.** Shrink the echo to 12 B for v4 fronts (same length-dispatch trick as C1 in the audit): -12 B on the return leg, ingress un-DNAT unchanged, no ADR edit, and one more decode class. Half the saving of (b), none of the doc churn.
- **(d) Front index in the echo (4 B hdr + 4 B data = 8 B, -16 B).** The ingress maps `(generation, slot)` to a front from its own tables. Rejected for the same reason the design doc rejected id-based options (`docs/design/ebpf-lb-dataplane.md:319-320`: "map-ordering/id-collision surface"): ids are per-node, so controller lag between nodes can mis-resolve the front and misdeliver a reply to the wrong client flow, a correctness risk, where (b) has none.
- **(e) Ingress keyed on `(client, cport, pod, tport)` with no echo.** The ingress forward row already stores `pod_ip` and `target_port` (`ForwardFlowValue`, `common/src/lib.rs:537-546`), so a secondary index could work. It doubles ingress rows and cannot disambiguate two fronts that share `pod:tport` with a reused client port, which is exactly the collision the backend's port remap exists to resolve. Rejected.

## 9. Decision

Choose (b) if the operator accepts editing the documented NAT placement (design doc `:71-77`, `:162-169`, `:323-325`; ADR `:18-20`). Choose (c) if they want the saving without moving NAT. Do either after beep-qr7w, because both change the return-leg encap and decap offsets that the L3 change is rewriting, and run the `src`-rewrite smoke (section 3) first.
