# CI wall-clock audit (beep-fg74)

Bead: beep-fg74
Date: 2026-12-10 (UTC); window 03:56Z-09:24Z, 60 `ci.yaml` runs (14 merged PRs), `gh run view --json jobs`

**Answer:** a CI run is ~4.6 min (merge-queue p50 274 s to test-gate green) and is not slow from queueing or cold caches (runner queue p50 3 s, every sampled rust-cache restore a hit); the time is the serial smoke fixture (121 s native, ~150 s in a guest) plus the build that gates it, and each PR pays that three times (PR run, merge-queue run, push-to-main run); the single biggest saving is shortening the smoke fixture's fixed waits, which sits on both required-check critical paths (about -40 s per run).

## Measured (merge_group, n=16 jobs each; PR and push within +/-5 s except where noted)

| job | p50 s | p90 s | queue p50/p90 s | note |
|---|---|---|---|---|
| fmt | 27 | 33 | 3/3 | 15 s is toolchain install |
| lint-matrix (beep-common) | 24 | 27 | 3/3 | 14 s toolchain + 4 s cache for ~1 s of work |
| lint-matrix (beep) / (beep-ebpf) | 40 / 37 | 42 / 39 | 3/10, 3/12 | |
| lint-matrix (beep-controller) | 73 | 77 | 3/28 | clippy step 43 s |
| test-matrix (beep-common) | 24 | 28 | 3/31 | `cargo test` 1 s |
| test-matrix (beep) | 37 | 42 | 3/6 | |
| test-matrix (beep-controller) | 89 | 96 | 3/15 | test step 60 s |
| shell-logic-tests | 87 | 100 | 3/3 | one step, 89 s |
| controller-cross-aarch64 | 53 | 57 | 3/12 | |
| container-smoke | 83 | 93 | 3/3 | controller release build 47 s |
| build-loader | 78 | 83 | 3/4 | build 55 s, toolchain 14 s |
| memory-smoke | 244 | 250 | 2/3 | see below |
| kernel-smoke x3 | 171 | 181 | 87/98 (waits on build-loader) | fixture step 147-157 s |
| lint-gate / test-gate | 3 | 4 | 83 / 272 (waiting on needs) | |

Time from run creation to each required check green (p50/p90 s): merge_group fmt 30/32, lint-gate 86/126, memory-smoke 246/252, test-gate 274/304. pull_request: 33/109, 84/148, 263/312, 286/394. push: 27/38, 78/100, 253/266, 283/295. PR-run p90s are inflated by runner contention (job queue p90 50-87 s on PR runs vs 3-30 s on merge_group/push, i.e. overlapping runs of 19 jobs each).

Cache: rust-cache logged `Cache hit` in all 4 job logs read (test-matrix controller, build-loader, on a PR run and a merge_group run) and no `rust-cache` step or compile step in any of the 50 runs shows a cold-build time (max build-loader build 62 s, max controller test 73 s; a cold build would be minutes). Not read: the other jobs' logs (inferred from step durations). Cache is not the problem; the cached part is only dependencies, so workspace crates (beep-controller especially) recompile in every job.

## Critical path (merge_group p50)

- test-gate path: runner queue 3 s -> build-loader 78 s (toolchain 14, build 55: nested eBPF cross-build 16 + `beep-controller` release/LTO 38) -> ~6 s scheduling gap -> kernel-smoke 172 s (apt/QEMU install 18-23, fixture 150-157) -> test-gate 3 s = ~274 s.
- memory-smoke path (parallel): toolchain 13, build 47, fixture 121, apt 10, k3s install 26, assertions ~11, RSS gate 8 = 246 s.
- fmt (30 s) and lint-gate (86 s) are never the bottleneck. The two long paths are within 28 s of each other, so shortening only one buys at most ~28 s until the other is also cut.

## Cycles per PR

14 merged PRs cost 60 runs (4.3 per PR: 2.1 PR runs including 6 cancelled/superseded, 1.2 merge-queue runs, 1.0 push-to-main). Happy path: PR run ~4.7 min, enqueue gap 20 s-2 min (PR #422: 08:56:48 PR green -> 08:57:08 queue run), merge-queue run ~4.6 min, then a push-to-main run (4.8 min) that gates nothing: ~9.7 min to merge and ~24 runner-min per run (sum of job durations 1435-1519 s), ~75 per PR even on the happy path. 2 of 16 merge-queue runs failed, both on the kernel-smoke apt step (PR #424 is addressing apt/timeouts; not recommended again here).

## Duplicated work

- `beep-controller` compiles in 6 jobs per run (test 60 s step, clippy 43 s, build-loader and memory-smoke ~38 s each, container-smoke 47 s, cross-aarch64 18 s); the eBPF nested cross-build (`build.rs`/aya-build, ~16 s, recompiles aya-ebpf and friends from scratch each time) runs in every job that builds `beep`: test(beep, controller), lint(beep, controller), build-loader, memory-smoke, container-smoke, cross (about 8 times per run). That the nested target dir under OUT_DIR is dropped by rust-cache is inferred from the recompile log, not verified.
- build-loader and memory-smoke run the identical `cargo build --release -p beep -p beep-controller` (55 s and 47 s). build-loader's only consumer is kernel-smoke, which uses just `beep`, yet it pays for the controller.
- Rust toolchain install: 13-15 s in each of 19 jobs ("downloading 9 components", incl. rust-analyzer that `rust-toolchain.toml` itself says CI does not use) = ~4 runner-min per run and the first 14 s of both critical paths.
- Six small matrix legs (lint/test x common/beep/ebpf, fmt) each pay ~20 s of toolchain+cache setup for 1-15 s of work.
- The same fixture runs 4x per run (memory-smoke + 3 kernels) and the same tree is tested by the PR run, the merge-queue run and the push run.
- `kernel-smoke` (needs: build-loader) cannot overlap its own 20-25 s setup (apt, caches, kvm) with the build; that setup is serialized after build-loader.

## Savings

Smoke-fixture sections, from the memory-smoke log: table-full 27 s, port-remap 19 s, backend-reply-fragments 11 s, table-capacity 10 s, count-0 drop 9 s = 76 s of 121 s; the rest is 41 sections of 0-6 s.

1. **HIGH - cut fixed waits in `scripts/smoke-remote.sh` (poll for the condition, shrink sleeps, run independent netns sections concurrently).** On both critical paths and run 4x. ~30-45 s per run, ~60-90 s per PR wall (two gating runs). Risk MED: these are timing/negative tests (sweep passes, held flows, table-full), so each wait needs a real readiness signal, not just a shorter sleep.
2. **HIGH - build-loader builds `-p beep` only.** kernel-smoke consumes only `beep`; the controller compile is ~38 s of its 55 s build. ~35 s off the test-gate path per run (~70 s per PR), but realized gain is capped at ~28 s until memory-smoke is also cut (item 3). Risk LOW.
3. **MED - overlap memory-smoke's k3s install (26 s) and apt/bpftool (~11 s) with its cargo build (background step, join before the RSS gate).** ~35 s off memory-smoke, now the post-item-2 critical path. Risk LOW-MED (CPU contention during the build; readiness ordering). Alternative: split the RSS gate into its own job (+~60 runner-s, ~-85 s wall on memory-smoke).
4. **MED, operator decision - push-to-main run.** It gates nothing and tests the commit the queue just tested; keep it only when `Cargo.lock`/`rust-toolchain.toml`/`ci.yaml` change (rust-cache `save-if` main, so those need seeding). Saves ~24 runner-min per PR (a third of all CI time) and reduces the overlap that inflates PR job queue p90 to 50-87 s. 0 s on PR wall time. Risk: loses a post-merge main signal; verify the merged main commit equals the tested queue commit before relying on this.
5. **MED, operator decision - memory-smoke and kernel-smoke only in merge_group (plus docs-only PRs skip them).** The PR run becomes fmt/lint/test/build (~1.5 min p50 vs 4.7), so time-to-merge falls from ~9.7 to ~6.2 min (-3.5 min per PR) and ~14 runner-min per PR (smoke jobs total ~13 min per run); at least 5 of the 14 merged PRs were docs/beads-only. This changes the required checks (test-gate, memory-smoke) and defers smoke failures to the queue (cost: one failed queue run, ~4.6 min plus requeue). Path-filtering a required check at workflow level leaves it permanently pending, so it needs job-level `if:` conditions.
6. **LOW - toolchain install and small matrix legs.** Drop unused components (rust-analyzer; aarch64 std outside cross) from `rust-toolchain.toml`/install (unmeasured, est. 3-6 s per job on the critical path); merge the three test legs and four lint legs into one job each (~-100 runner-s per run, fewer jobs against the runner-contention p90). Wall effect small; DEFER the matrix merge, the component trim is cheap.

Combined, items 1-3 take a run from ~274 s to ~200 s (-27%); adding 4 and 5 takes a PR from ~14.5 min of CI wall (including the non-blocking push run) and ~75 runner-min to ~6.2 min and ~37.

The operator's "~10x" does not reproduce for wall time: the floor for a Rust build plus a 2-minute load-and-round-trip fixture is roughly 3 min, so CI is ~1.5x that. It is closer to 10x on runner-minutes and on repeated cycles per PR (items 4, 5).

## Not measured

Billing/concurrency limits of the plan (job queue p90 suggests contention, the cause is not confirmed); the rust-cache purge of the nested eBPF target dir; whether main's merge commit equals the queue-tested commit; the in-flight PR #424 changes.

## Follow-on beads

- Item 1: beep-mlpn
- Item 2: beep-3oi3
- Item 3: beep-b99y
- Item 4 (operator decision): beep-5oru
- Item 5 (operator decision): beep-5tw7
- Item 6 (LOW/DEFER): not filed.
