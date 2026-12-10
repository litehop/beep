# Code quality audit after L3 Geneve and 12 B options

Bead: beep-tlgt

**The standalone quickstart in `README.md:92` still creates an Ethernet-framed `geneve0` that the L3 dataplane silently black-holes (the one HIGH); the audit found no wrong offset left from the removed 14 B prefix, and 1 HIGH, 6 MED, 11 LOW, 2 DEFER findings across 5 clusters.**

Scope: `main` at 0f72fc5 (v0.11.0), audit only, no code changed. Nothing was run on a VM; claims are from reading the code and the `git show e0707d5 0f72fc5` diffs, and anything not confirmed is marked UNVERIFIED. Line numbers are against 0f72fc5.

## What was checked and found clean

- Every packet offset in `ebpf/src/main.rs` is either `L2_HLEN + n` (uplink hooks) or a bare L3 offset (`geneve0` decap: `IP_*`, `IP6_*`, `L4_*` at `:105-132`). No stray `+ 14` or 12/14 literal remains outside `ETH_HLEN`/`ETH_P_*` uses on the uplink path; `egress_fragment` (`:2384-2403`) offsets are consistent.
- The 24 B option is no longer assumed anywhere: both decode sites (`:1502`, `:1880`) hand a 24 B buffer plus the helper's reported length to `decode_addr_option` (`common/src/lib.rs:484`), which accepts exactly 12 B/word 2 or 24 B/word 5.
- Overheads 48/68 and 60/80 match across `common::geneve_overhead` (`:514`), `README.md:19`, `deploy/README.md:488-506` (table arithmetic re-checked for 1500/1460/1280/9000), `docs/design/ebpf-lb-dataplane.md:321-325` and CHANGELOG 0.10.0/0.11.0.
- Conventions: no bead ids in `.rs/.sh/.yaml/.toml` outside `ai/` and `CHANGELOG.md`; no Python files tracked; only `politeia` is a git dependency; no shared type lives outside `beep-common`.
- Reconcile: `apply_reconcile` (`controller/src/main.rs:372`) is called from five handlers, but all run inside one `tokio::join!` (`:1282`), i.e. one task, and the body is synchronous, so the snapshot/apply/`last_applied` sequence cannot interleave. No race found. The invariant is implicit (finding 4.3).
- ADRs: none is contradicted by L3 Geneve or the 12/24 B options (the ADRs do not state the wire layout), so no superseding ADR is required by the code as it stands. See finding 5.2 for a recommended new ADR.

## Cluster 1: standalone loader and `geneve0` bring-up

### 1.1 HIGH: README quickstart builds an Ethernet `geneve0`, and the standalone loader does not notice

- `README.md:89-96` says `ip link add geneve0 type geneve external` and "the loader only attaches classifiers to `geneve0`". Since 0.10.0 the dataplane parses L3 at offset 0 (`ebpf/src/main.rs:1530`, `:1896`), so every decapsulated packet is read from the wrong byte and dropped or passed.
- The DaemonSet path is safe: `ensure_geneve_iface` (`src/lib.rs:1209`) recreates a non-L3 device. The standalone `src/main.rs:565` path never calls it, and nothing checks `geneve_is_l3`.
- Why it matters: a user following the only standalone instructions gets a loader that starts clean, attaches, and forwards nothing. Fail-silent on the first documented step.
- Fix: add `innerprotoinherit` to the README commands (and state Linux >= 5.18); have the standalone loader call the same L3 check and exit non-zero with the exact `ip link` command. Add a short README sentence that the controller creates it.

### 1.2 MED: `geneve_is_l3` has never seen a real kernel's output for its `link_type":"none"` half

- `src/lib.rs:1283-1292`, test `:1822-1829`. The "l3" fixture contains BOTH `"inner_proto_inherit":true` and `"link_type":"none"`, so deleting either `||` operand leaves the test green: neither half is proven on its own (review item 7b). The `none` half exists for an iproute2 that omits `inner_proto_inherit`; its fixture is a constructed capture.
- Why it matters: if a real L3 device prints neither marker on some iproute2, `ensure_geneve_iface` deletes and recreates `geneve0` on every controller start, severing the pinned TCX links (`is_severed_link`, `src/lib.rs:1625`) and every in-flight flow's tunnel.
- Fix: split the fixture into two captures, each carrying only one marker, with assertion messages naming the restart-churn consequence; capture real `ip -d -j link show` output from the Debian 13 Lima image and a k3s node into the fixtures (marked as captured); in a controller smoke, pre-create an L3 `geneve0` and assert the log does not contain "recreating as L3".
- Also the assertions at `:1828-1839` carry no message (Rule 9).

### 1.3 LOW: `ensure_geneve_iface` is five near-identical `ip` shell-out blocks

`src/lib.rs:1209-1276`: each repeats `Command::new("ip")...status check...Err(anyhow!(...))`. A 10-line `run_ip(&[..]) -> Result<()>` helper removes about 40 lines and the chance of one block drifting. Low value, no behaviour change.

## Cluster 2: eBPF dataplane (`ebpf/src/main.rs`)

### 2.1 MED: v4/v6 asymmetry in pod-family handling on forward decap

- v4 path (`:1704-1713`) does `unmap_ipv4(&pod_ip_v6)?`, dropping a v6 pod behind a v4 front, but only AFTER `commit_reverse_row` has already inserted the reverse row (`:1685-1692`), leaving an orphan row until LRU/GC.
- v6 path (`:1838-1853`, `rewrite_ipv6_port`) has no check: a v4-mapped pod behind a v6 front is DNATed to `::ffff:a.b.c.d` inside an IPv6 header and delivered to nothing.
- The controller filters by family (`controller/src/reconcile.rs:554`, `:779`), so only a loader `--fixture` can hit this.
- Fix: validate pod/front family agreement once in `try_geneve_decap_forward` before the `match` on the version nibble (`:1530`), symmetric for both, before any map write. Add a pure `family_agrees(front, pod)` in `beep-common` with a test.

### 2.2 MED: duplicated v4/v6 bodies that can share a value-only helper

- Forward decap: `_v4` `:1538-1731` vs `_v6` `:1733-1860`. The port-memo / probe / remap block (v4 `:1569-1690`, v6 `:1750-1827`) is identical once addresses are `[u8; 16]`; v4 already converts to mapped form first. Candidate: `fn resolve_backend_flow(client_ip, client_port, pod_ip, target_port, front_ip, front_port, proto) -> Option<(reverse_key, backend_src_port)>` taking and returning plain values, so no packet pointer is live across the call. The file's own comments (`:2378-2382`) record that value-only `#[inline(never)]` calls are verifier-safe, unlike `&TcContext` arguments. Saves roughly 70 lines and removes the v4/v6 drift that finding 2.1 is an instance of.
- Return decap: `_v4` `:1985` vs `_v6` `:2080`: key construction + `forward_row_for_return` + final redirect repeat; same helper shape.
- Ingress parse tails (`:1225-1234` vs `:1282-1291`): the TCP flags/ack loads are identical modulo `l4_off`; only the load offsets must stay literals, so this one is NOT safely shareable (const generics). Leave.
- Do not attempt without a VM verifier run; verifier cost is UNVERIFIED.

### 2.3 LOW: stale comments naming the removed EtherType dispatch and history

- `:1700` and `:2033` say "dispatched here on ETH_P_IPV4"; the `geneve0` side dispatches on the IP-version nibble (`:1530`, `:1896`).
- `:1869-1871` narrates "this branch used to take `tkey` unused" (Rule 16: history belongs in git).
- Module doc `:8-16` still describes "Phase 2/3" and "real Service/EndpointSlice watching is Phase 5" though the controller exists.
- `scripts/smoke-wg-2node-ethclient.sh:192` says `try_geneve_decap_return` synthesizes the L2 header; that is now `redirect_client_bound` (`ebpf/src/main.rs:1920`).

### 2.4 LOW: `FRONT_MISSES` holds four unrelated counters

`ebpf/src/main.rs:197`, `common/src/lib.rs:1939-1951`, `src/lib.rs:55`, `controller/src/apply.rs:185-198`. Slots: front miss, table-full refusal, new-flow promotion, egress-fragment drop. Rename is tracked by beep-nxzt (P4), whose text says "three counters"; it is now four. Neither 0.10.0 nor 0.11.0 changed a map layout, so the "rename at the next layout break" condition has not fired. No action beyond updating that bead's description.

### 2.5 LOW: `AddrOption`/`decode_addr_option` round-trip is lossless for `::ffff:a.b.c.d`, but the key collides

Review leftover 7a, resolved: a v6 flow whose front is the literal `::ffff:a.b.c.d` is encoded as a 12 B option (`AddrOption::new` -> `unmap_ipv4`), decoded back to the same 16 bytes, so correctness holds and the 12 B option is smaller than the sizing option (no MTU risk; the node is sized for the maximum). The real issue is older: that front's `LbFrontKey` bytes equal the v4 front `a.b.c.d`'s, so two Services collide in `FRONT_META`. The module doc (`ebpf/src/main.rs:17-20`) claims "a real v6 address can't carry the `::ffff:0:0/96` prefix", which only holds if something rejects it. Nothing in `controller/src/reconcile.rs` or `src/lib.rs` does (UNVERIFIED that the Kubernetes API server rejects such Service IPs). Fix: reject `Ipv6Addr::to_ipv4_mapped().is_some()` for fronts and pods at the controller/loader boundary, with a test; no dataplane change.

## Cluster 3: tests and smoke assertions

### 3.1 MED: return-leg smoke asserts only frame length, not the echo option

`scripts/smoke-remote.sh:692` selects the return frame by VNI 200, inner protocol type and `len = FULL_FRAME_BYTES`; `:724-731` then only checks the capture file is non-empty. The forward leg's option bytes are checked exactly (`:719-723`). A regression that sends the wrong echo type (0x01 instead of 0x02), a wrong length word, or a 24 B echo padded to the same total length with a 12 B pod would still pass the return leg. Fix: capture the return frame with `-xx` and assert `${opt_words}00${ethertype}00..c800ffff02<len_word>`-style bytes the way `:719` does for the forward leg (VNI 200, type 02, the front address and port, not the pod's).

### 3.2 MED: the L3 offset arithmetic has no host test

The very thing #435 changed (offsets relative to `L2_HLEN`, the IP-version dispatch, `IP_*`/`IP6_*` constants at `ebpf/src/main.rs:105-132`) is only exercised by VM smoke. The `ebpf` crate cannot be host-tested. Fix sketch: move the header-offset constants into `beep-common` (they are layout facts shared in spirit) and add a test that builds a minimal IPv4 and IPv6 TCP packet byte array and reads every field via those offsets for `l2 = 0` and `l2 = 14`; this fails if an offset drifts by one, which the current suite cannot see.

### 3.3 LOW: `decode_addr_option` edge cases

Coverage is good (`common/src/lib.rs:2581-2691`: round trip, wire layouts, v4-as-v6 confusion, class/type/word/length rejects, negative length). Gaps: non-zero padding bytes are accepted silently (policy unstated and untested; pick accept or reject and pin it); a 12 B option followed by stale non-zero bytes in the 24 B buffer is untested (the helper does not zero the tail; the eBPF side zero-initialises `opt`, `:1502`, which is the invariant worth a test comment); the Geneve critical bit (0x80 in the type byte) is untested; `::ffff:` v6 round trip is covered only via `v4_pod()`.

### 3.4 LOW: tests that state WHAT, not WHY

- `src/lib.rs:1822-1839` (`geneve_is_l3`): bare asserts, no messages.
- `common/src/lib.rs:2694-2708` (`pod_mtu_budget_...`): pins constants (1452/1432/1440/1420/1232) copied from the docs; the name carries the WHY but a drift in the formula and the doc table together would pass. Assert against `deploy/README.md`'s table rows by parsing, or leave as a doc-sync tripwire and say so.
- `v4_option_is_12_bytes_and_v6_stays_24` is the right shape; keep as the model.

### 3.5 LOW: smoke `wait` swallows failures

`scripts/smoke-remote.sh:700`: `wait "$opt_pid" "$fwd_pid" "$ret_pid" || true` returns only the last status and discards it; correctness relies entirely on the `-s` file checks below, which is sufficient only while 3.1 stays open. Note only.

## Cluster 4: controller and loader robustness

### 4.1 LOW: `Mutex::lock().unwrap()` on every shared handle

`controller/src/main.rs:328-398` and `controller/src/watch.rs:1408`, `event.rs:346`. A panic in any one handler poisons the lock and the next `unwrap` panics, taking the controller down in a cascade rather than surfacing the first fault. With a single-task `join!` this is mostly theoretical; if the handlers are ever spawned, it matters. Fix: `parking_lot`-style non-poisoning is a new crate (resisted); prefer `lock().unwrap_or_else(PoisonError::into_inner)` behind one helper or keep as is.

### 4.2 LOW: blocking syscalls and `std::sync::Mutex` held on the async executor

`apply_reconcile` runs map syscalls synchronously inside `tokio::join!` branches. Acceptable at current scale; it also is what makes 4.3's invariant hold. Do not "fix" by spawning without reading 4.3.

### 4.3 DEFER: the no-interleaving invariant of `apply_reconcile` is undocumented

The snapshot (`:382`) / apply (`:390`) / `last_applied` store (`:398`) sequence is race-free only because all callers share one task. Add one comment above `apply_reconcile` (a WHY, Rule 16) or a debug assertion, so a future `tokio::spawn` of a handler does not reintroduce a stale-apply window.

### 4.4 DEFER: rolling upgrade across the wire breaks

CHANGELOG states "Nodes must run the same version" for both 0.10.0 and 0.11.0; a DaemonSet rolling update therefore black-holes flows whose backend is on a not-yet-upgraded node until the rollout ends. Accepted under the pre-1.0 stance; DEFER anything beyond a `maxUnavailable: 100%` hint in `deploy/README.md` until a non-breaking wire version field exists.

## Cluster 5: docs drift

### 5.1 MED: `docs/design/ebpf-lb-dataplane.md` line 333 and the NAT-placement bullet

- `:331-333` "Front-IP<->PodIP NAT placement: DNAT on the backend (step 4), un-DNAT on the ingress (step 7) ... Gates Phase 2 (mayor-g7jh2)" carries a stale tracker id and phase gate, and `:327-329` "the echo is load-bearing (see Conntrack)" is the premise `ai/findings/2026-12-10-beep-0byn-backend-undnat.md` recommends dropping. Both are correct today; they become wrong the moment beep-0byn lands, and that change needs a new ADR (never an edit of the accepted `servicelb-symmetric-geneve-return.md`).
- Fix now: delete the `mayor-g7jh2` clause. Fix at beep-0byn time: a new ADR superseding the symmetric-return ADR's un-DNAT placement.

### 5.2 LOW: the wire-format decisions have no ADR

L3 Geneve (`innerprotoinherit`, Linux >= 5.18, same-version fleet) and the 12/24 B length-word-discriminated options are documented only in CHANGELOG, the design doc and `deploy/README.md`. They are the two decisions future readers will trip on. Recommend one new ADR (`docs/decisions/servicelb-l3-geneve-variable-options.md`), not an edit to any accepted ADR.

### 5.3 LOW: `FRONT_MISSES` slot table in the design doc

`docs/design/ebpf-lb-dataplane.md:218` documents slots 0-2; slot 3 (egress fragment drops) appears only at `:301`. Add slot 3 to the table row.

## Cluster 6: smaller review leftovers (resolved here)

- 7a (v6 flow with `::ffff:` front echoing 12 B): not a sizing problem, see 2.5; the real issue is key collision plus no validation.
- 7b (`link_type":"none"` tested only by a constructed capture): confirmed, and worse than stated, see 1.2.

## Summary table

| ID | Sev | Cluster | One line |
|----|-----|---------|----------|
| 1.1 | HIGH | loader | README quickstart creates an Ethernet `geneve0`; standalone loader does not check |
| 1.2 | MED | loader | `geneve_is_l3` halves unproven, recreate-per-start risk |
| 2.1 | MED | dataplane | v4/v6 pod-family check asymmetry, orphan reverse row |
| 2.2 | MED | dataplane | duplicated backend-flow resolve block, value-only helper possible |
| 3.1 | MED | tests | return smoke asserts length only, not echo type/length word |
| 3.2 | MED | tests | L3 offsets have no host test |
| 5.1 | MED | docs | stale tracker id; NAT-placement text pre-empts beep-0byn ADR |
| 1.3, 2.3, 2.4, 2.5, 3.3, 3.4, 3.5, 4.1, 4.2, 5.2, 5.3 | LOW | various | see sections |
| 4.3, 4.4 | DEFER | controller | undocumented serialisation invariant; mixed-version rollout |

Counts by the table: 1 HIGH, 6 MED, 11 LOW, 2 DEFER.

## Dispatch clusters (follow-on beads)

1. Loader/geneve bring-up: 1.1, 1.2, 1.3.
2. Dataplane correctness and dedupe: 2.1, 2.2, 2.5.
3. Tests and smoke: 3.1, 3.2, 3.3, 3.4, 3.5.
4. Docs/comments cleanup: 2.3, 2.4, 5.1, 5.2, 5.3.
5. Controller hygiene (DEFER): 4.1-4.4.
