# Performance audit after L3 Geneve and 12 B options (beep-1gcs)

Bead: beep-1gcs
Date: 2026-12-10 (UTC); main @ 0f72fc5 (v0.11.0); beep-smoke, Lima aarch64, 1 vCPU, kernel 6.12.118

**Answer:** steady-state packets are cheap (about 100 ns in `uplink_ingress`, 80-95 ns in `uplink_egress_return`, 150-170 ns in `geneve_ingress`, all dominated by 15 ns hash lookups and a ~45 ns tunnel-stamp), new connections cost 5-7x more (LRU mint plus promote), and the single best change is a diet of the `geneve_ingress` decap path: direct packet loads plus two redundant lookups removed, worth about 20-45 ns of ~160 ns per packet AND 11.9 KB of ELF, which matters because the stripped object is already at 127,552 B of the 131,072 B CI ceiling (3,520 B left).

Nothing here trades correctness; every proposal keeps the fail-closed behaviour. Prototypes were scratch builds, never committed.

## 1. Measured per-hook cost

Method. `uplink_ingress` and `uplink_egress_return`: `bpftool prog run` (BPF_PROG_TEST_RUN) against the real loaded programs in a smoke fixture, 100,000 repeats per run, 5 runs; TEST_RUN skbs have dev=lo, so `UPLINK_CONFIG` got scratch rows for ifindex 0 and 1, and forward/reverse `FLOW_TABLE` rows were inserted by hand. `geneve_ingress` cannot be test-run (no tunnel metadata: it returns at its first helper in 25 ns), so its numbers come from `kernel.bpf_stats_enabled=1` deltas (`run_time_ns / run_cnt`) over real curl traffic, with GSO/GRO/TSO off so packets are 1.5 KB. bpf_stats adds two ktime reads per run (tens of ns); TEST_RUN does not.

Test-run, ns per packet (min / median of 5 runs; the first run is often 2-4x slower from cold caches):

| Hook / packet | retval | min | median |
|---|---|---|---|
| ingress: non-IP (ARP), floor | OK | 8 | 8 |
| ingress: v4 ICMP | OK | 9 | 9 |
| ingress: v4 TCP, not a front (front miss) | OK | 18 | 18 |
| ingress: v6 TCP, not a front | OK | 20 | 20 |
| ingress: v4 first fragment of a front | SHOT | 19 | 19 |
| ingress: v4 non-first fragment | OK | 9 | 9 |
| ingress: v4 SYN, new flow mint (400 distinct ports, repeat=1) | REDIRECT | 1,250 | 3,666 (upper bound, see below) |
| ingress: v6 SYN, new flow mint | REDIRECT | 1,166 | 3,459 |
| ingress: v4 SYN, pending hit (retransmit) | REDIRECT | 91 | 93 |
| ingress: v6 SYN, pending hit | REDIRECT | 92 | 167 |
| ingress: v4 ACK/PSH, established | REDIRECT | 79 | 116 |
| ingress: v6 ACK/PSH, established | REDIRECT | 80 | 82 |
| egress: non-IP floor | OK | 8 | 10 |
| egress: v4 non-backend src (POD_TARGETS miss) | OK | 14 | 14 |
| egress: v6 non-backend src | OK | 18 | 18 |
| egress: v4 pod reply, no reverse row | OK | 34 | 35 |
| egress: v4 pod reply, established | REDIRECT | 77 | 80 |
| egress: v6 pod reply, established | REDIRECT | 91 | 93 |
| egress: v4 fragment from non-pod | OK | 50 | 59 |
| geneve_ingress: no tunnel metadata (floor) | OK | 24 | 25 |

The mint rows are one run per packet (timer overhead and cold lines included), so treat 1.25 us as the floor and 3.7 us as an upper bound for a SYN that inserts into `FWD_PENDING`. Cost of the tunnel stamp (`set_tunnel_key`, `set_tunnel_opt`, `bpf_redirect`): egress established (80) minus no-row (35) is about 45 ns for the stamp plus un-remap check plus the `CONFIG` read, i.e. roughly 15 ns per helper. The 14 B placeholder `bpf_skb_change_head` on the return path is not visible as a hotspot: the return-dominated download phase of `geneve_ingress` (136-158 ns) is no slower than the forward-dominated upload phase (150-172 ns). `bpf_redirect_neigh`'s FIB/neighbour work runs after the program returns and is outside every number here.

bpf_stats over real traffic, ns per invocation (3 reps; includes stats overhead and every packet the hook saw):

| Phase | uplink_ingress | geneve_ingress | uplink_egress_return |
|---|---|---|---|
| 100 short v4 connections (~5/10/10 invocations per connection) | 1,328 / 1,615 / 1,526 | 892 / 3,092 (outlier) / 948 | 277 / 301 / 285 |
| 50 short v6 connections | 1,334 / 1,554 / 1,683 | 937 / 1,008 / 1,059 | 274 / 308 / 307 |
| v4 upload 8 MiB, established, no GSO | 167 / 104 / 99 | 622 (cold) / 195 / 176 | 150 / 102 / 60 |
| v4 download 8 MiB, established, no GSO | 161 / 350 / 192 | 181 / 258 / 176 | 32 / 39 / 31 |

Stability: established-flow test-run medians repeat within about 10% apart from the cold first run; bpf_stats on a shared 1-vCPU VM shows occasional 2-4x outliers (one 3,092 and one 584 sample) and about +-15% otherwise. A/B on `geneve_ingress` used 9 samples per variant interleaved over 3 rounds and compares medians. The `uplink_egress_return` download average (31-39 ns) is below its test-run established cost (80 ns) because the hook also runs on the marked, already-un-DNATed redirect-back and on non-beep egress; read it as a mean over mixed invocations.

Connection setup vs steady state (in situ, upper bound): 5 ingress + 10 geneve + 10 egress invocations per short connection cost about 7.5 + 9.5 + 2.8 = ~20 us of eBPF time, against about 0.5 + 1.6 + 0.5 = ~2.6 us if every packet were an established-flow packet. The difference is LRU inserts and deletes (`FWD_PENDING`, `REV_PENDING` mint, plus `FLOW_TABLE` insert and pending delete on promote), measured at ~1.2 us minimum per mint; the in-situ number is inflated by a cold 1-vCPU cache shared with curl and nc.

## 2. Verifier and size (kernel 6.12.118, verifier stats via a scratch aya patch)

| Version | Program | xlated B | jited B | processed insns (limit 1,000,000) | stack (limit 512, combined) |
|---|---|---|---|---|---|
| 09e8304 (L2, before #435) | uplink_ingress | 14,016 | 8,224 | 6,786 | 432+8 = 440 |
| | geneve_ingress | 50,040 | 30,408 | 42,043 | 472+0+8 = 480 |
| | uplink_egress_return | 38,744 | 22,992 | 19,578 | 264+32+0+104+0+8 = 408 |
| e0707d5 (L3, #435) | uplink_ingress | 13,424 | 7,880 | 3,352 | 384+8 = 392 |
| | geneve_ingress | 50,168 | 30,504 | 42,075 | 480 |
| | uplink_egress_return | 38,504 | 22,792 | 19,544 | 408 |
| 0f72fc5 (12 B options, #437) | uplink_ingress | 14,368 | 8,464 | 3,867 | 440+8 = 448 |
| | geneve_ingress | 50,704 | 30,784 | 42,110 | 480 |
| | uplink_egress_return | 41,368 | 24,672 | 21,341 | 416 |

Stripped ELF object (`OUT_DIR/beep-ebpf`): 123,776 B (L2) -> 122,848 B (#435, -928 B) -> 127,552 B (#437, +4,704 B). The thl0 audit measured 93,216 B on 2026-12-01.

- Verifier work: highest is 42,110 (4.2% of 1M); #435 and #437 did not grow it meaningfully (+0.1%). No per-kernel limit is near; the 6.6 floor was not measured.
- Stack is the tightest kernel resource: `geneve_ingress` combines 480 of 512 B (32 B slack, thl0 measured 456). A change that adds 32 B of locals there will be rejected.
- The binding constraint is the repo's 128 KiB ELF ceiling (`scripts/assert-ebpf-object-stripped.sh`): 3,520 B (2.7%) left at HEAD on aarch64; x86_64 CI can drift by about 100 B. The next feature that adds a v4/v6 x L2 variant will break CI, not the kernel.
- #437 grew `uplink_egress_return` by 2,864 B (+7%) because the 12 B and 24 B option variants are instantiated in each of the four L2 x family copies.

## 3. Per-packet work (read from `ebpf/src/main.rs`)

Established-flow paths, v4 Ethernet uplink:

| Hook | Hash lookups | Array lookups (inlined) | Helper calls |
|---|---|---|---|
| uplink_ingress | UPLINK_CONFIG, FRONT_META, FLOW_TABLE fwd | CONFIG x2, plus gc_parity | set_tunnel_key, set_tunnel_opt, redirect |
| geneve_ingress forward (backend) | NODE_ALLOW, POD_TARGETS, FLOW_TABLE memo (miss), REV_PENDING memo (miss), FLOW_TABLE rev (probe), FLOW_TABLE rev again (commit) = 6 | CONFIG (gc_parity) | get_tunnel_key, get_tunnel_opt, ~9 skb_load_bytes, l3_csum_replace, 2 l4_csum_replace, 2 skb_store_bytes, change_type |
| geneve_ingress return (ingress node) | NODE_ALLOW, FLOW_TABLE fwd | CONFIG | get_tunnel_key, get_tunnel_opt, ~8 skb_load_bytes, csum + store as above, set_mark, change_head, redirect_neigh, UPLINK_CONFIG |
| uplink_egress_return | UPLINK_CONFIG, POD_TARGETS, FLOW_TABLE rev | CONFIG x2 | set_tunnel_key, set_tunnel_opt, redirect |

Checked and fine: no per-packet timestamp or counter write on established flows (flags are stored only when a bit changes, `touch_forward_row` / `flow_table_set_flags`; the GC works by parity flip); `FRONT_MISSES` is per-CPU; the FIN/closed bit is written once.

Findings:
- Redundant lookups on the backend forward path (see H1): the port-memo probe misses in both `FLOW_TABLE` and `REV_PENDING` for every non-remapped flow (the common case), and `commit_reverse_row` re-reads the row `reverse_row_get` just read.
- `get_tunnel_key` tries the v4 form first and the v6 form second, so on an IPv6 underlay every packet pays one failing helper call. Not measured (no v6-underlay rig); expected below 10 ns.
- v6 DNAT issues 4 + 1 `l4_csum_replace` calls where a `bpf_csum_diff` over the 16 B address plus one replace would do (3 fewer calls, about 6 ns); not worth the clarity cost.
- `flow_hash` (12 multiply-mix rounds) is computed before the established check; whether LLVM sinks it into the new-flow branch was not verified (the xlated dump was not inspected).

## 4. Maps (`bpftool map show`, defaults)

| Map | Type | max | key B | value B | memlock |
|---|---|---|---|---|---|
| FLOW_TABLE | hash (prealloc) | 16,384 | 38 | 40 | 2,360,360 (144 B/row) |
| FWD_PENDING | lru_hash | 2,048 | 37 | 48 | 312,224 |
| REV_PENDING | lru_hash | 2,048 | 38 | 48 | 312,224 |
| FRONT_ENDPOINTS | hash (no-prealloc) | 8,192 | 28 | 40 | 134,560 (smoke fixture rows) |
| FRONT_META | hash (no-prealloc) | 1,024 | 20 | 12 | 19,136 |
| POD_TARGETS / NODE_ALLOW / UPLINK_CONFIG / CONFIG / FRONT_MISSES / SOURCE_RANGES | | | | | ~21 KB together |

About 3.2 MB total, loader RSS 2,824 kB (smoke sample). Hash vs LRU is sound: the flood-exposed tiers are LRU, the confirmed tier is a plain hash (a flood cannot evict established flows). Keys are 16 B dual-stack unions, so v4 flows hash 38 B instead of 14 B; the cost is a few ns per lookup at most and the unification is a design choice (DEFER). The 38 B key is padded by the kernel to 40 for memory only. Per-CPU maps would break the rendezvous design (documented on `FWD_PENDING`). On a multi-core node the two LRU maps share one LRU list per map (`BPF_F_NO_COMMON_LRU` is not set), which can serialize SYN-flood inserts; not measurable on this 1-vCPU VM.

## 5. Userspace (read, not measured)

- Controller reconcile is already well shaped: 75 ms debounce, `needs_apply` skips unchanged desired state, front maps use a generation-swap that rewrites only fronts whose endpoint set changed.
- Each applied reconcile reads back the whole `FRONT_META`, `FRONT_ENDPOINTS` and `POD_TARGETS` (`PinnedMaps::apply`, `apply_fronts`: `meta.iter()` and `endpoints.iter()` collected into HashMaps; aya's `iter()` costs about two syscalls per row). With every node a front, rows scale as nodes x ports x endpoints x up to 2 generations (e.g. 50 x 40 x 20 x 2 = 80k rows); at ~1 us per syscall that is on the order of 100-200 ms of controller CPU and a held `PinnedMaps` mutex per rollout batch. Estimated, not measured (no k3s or populated rig in this audit).
- An endpoint change rewrites every slot of every front of that Service under `g+1` (O(fronts x endpoints) writes); correct and bounded, but also grows with node count.
- Memory: gated in CI (`controller-rss.sh`: 16 MiB baseline, 4 MiB growth ceilings); not re-measured here.

## 6. Ranked hotspots

HIGH

- **H1. `geneve_ingress` forward path does 6 hash lookups where 3 suffice.** Measured: each extra 38 B-key `FLOW_TABLE` hit costs about 15 ns (A/B with 2 added lookups: upload median 152 -> 180 ns). Proposal: probe the natural reverse row first; when it is the flow's own row (same front and original client port) it cannot be remapped, so skip both memo lookups and hand the same row pointer to `commit_reverse_row`. Expected: -30 to -45 ns of ~160 (-20 to -28%) on every backend-bound packet. Correctness risk: the memo must still be consulted when the natural slot is free or held by another flow (LRU can evict a pending memo; the doc on `backend_port_resolution` is why the memo exists); needs a pure decision function in `beep-common` with tests for own/other/free occupant plus a remap smoke leg. Clarity cost: moderate.
- **H2. Replace `ctx.load` helper reads on the `geneve_ingress` inner-IPv4 paths with one `pull_data` plus `load_direct`.** Measured by prototype (v4 forward and return, nothing else): median per-packet 172 -> 152 ns upload and 158 -> 136 ns download (about -12%); stripped object 127,552 B -> 115,632 B (-11.9 KB, takes headroom from 3.5 KB to 15 KB); verifier processed insns 42,110 -> 42,448; stack unchanged at 480; smoke traffic passed in both directions. Per skb_load_bytes call the saving is small (~2 ns), the bulk of the gain is code size and fewer spills. Risk: fail-closed on `pull_data` failure (prototype drops), v6 paths and fragment/GRO'd skbs untested; must run the full smoke including the v6 legs. Clarity cost: low (matches the uplink hooks' existing `load_direct` idiom). Ship H2 first: it relieves the ELF ceiling that the next feature will hit.

MED

- **M1. New-connection cost is 5-7x an established packet** (about 20 us of eBPF time per short connection in situ, 1.2 us minimum per mint). The LRU insert + delete pairs are inherent to the admission design. Do not change the design; first measure on a multi-core rig whether `BPF_F_NO_COMMON_LRU` or map sizing matters under a SYN flood and under high connection-per-second load (this audit's 1-vCPU VM cannot show lock contention).
- **M2. Controller apply reads the full front maps on every applied reconcile.** Estimated 100-200 ms at 80k rows. Proposal: event-driven applies diff against `LastApplied` and touch only changed fronts; keep the full read-back on the existing `ResyncDue` / re-pin / retry ticks so drift and crash leftovers are still repaired. Risk: a drift the incremental path misses until the next resync; clarity cost moderate.

LOW

- L1. Failing v4 `get_tunnel_key` attempt per packet on a v6 underlay (<10 ns, unmeasured).
- L2. v6 DNAT checksum calls (about 6 ns).
- L3. `uplink_egress_return` is 41 KB xlated (4 copies); worth deduplicating only when ELF headroom binds again.
- L4. Confirm `flow_hash` is sunk off the established path in the xlated dump.

DEFER

- Dual-stack 16 B union keys (hash cost of a few ns per lookup, a design choice).
- Per-CPU conntrack tiers (conflicts with the rendezvous design).
- `change_head` placeholder on the return path (not visible in the measurements above).
- Skipping the `FRONT_META` lookup for established flows (would let pinned flows keep forwarding after a front is deleted; behaviour change).

## 7. Caveats

- aarch64, 1 vCPU, virtualised: absolute ns do not transfer to x86_64 hardware; ratios between paths should. No multi-core, NIC, XDP-offload or real-wire run.
- `geneve_ingress` per-path costs are derived from bpf_stats means over mixed directions, not isolated per packet class. v6 `geneve_ingress` was not A/B-ed.
- Verifier counts come from a scratch aya patch (STATS log level) on the three loaders; the `verified_insns` field is not exposed by bpftool 7.5 JSON on this VM. Kernel floor 6.6 not checked.
- Controller RSS and reconcile cost were not measured; section 5 is a code reading with arithmetic.
- Prototypes live only in a gitignored scratch copy; nothing in this PR changes code.
