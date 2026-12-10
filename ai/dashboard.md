# Dashboard

**Updated 2026-12-10 17:50 JST.** Session closed. Main @ `e3ac484`. **v0.9.0 released** (`8d4c297`, `beep-lb:v0.9.0@sha256:c68a066a…5d0c`; sent to u7s). 0 workers · loops stopped. Resume: paste `ai/prompts/mayor-bootstrap.md`, re-arm loops. **Stance** `bd recall project-stance-2026-10-13`.

## 🙋 Needs the operator
- **`8uk1` Tailscale docs decision:** document `--netfilter-mode=nodivert` + an operator ACCEPT (geneve0, 100.64/10 → pod CIDR) ahead of the ts-input jump as the supported setup? It passes and survives tailscaled restarts. The bare rule doesn't survive a restart; `=off` loses the anti-spoof DROP. Proposed: one docs PR with the `o515` fix.

## ▶ Open
- #420 `vhew` Tailscale rig: LGTM, **auto-merge enabled** (queues itself once CI is green). Check it merged.
- `o515` (P2): README:513-515 "decap drops fragments … stalls silently" is WRONG (also in v0.9.0's README). Kernel reassembles the outer before geneve0, so an oversized pod MTU costs fragmentation, not a stall. Confirmed by the #420 review.
- `tkqj` (P2): same-node tailnet client flaky 1/3; capture per-rule counters + pcaps on the failing run.
- CI: `l214` (P2, apt-sources grep matches comments), `cpwc` (P3, sibling apt step retries + kernel-smoke job timeout).
- u7s: bundling beep v0.9.0 for `903.7` run 2 (u7s `mayor-fpvxx`); its PR #2604 lands independently.

## ⏭ Next
- `nxzt` (P4): rename FRONT_MISSES at the next layout break. `rx0l`: real-flannel fragment control. Blocked externally: `oxzr`, `903`. Seven v1.x beads deferred, including `4gp` (IPVS redesign).

## ✅ Merged / decided this session
- **v0.9.0 released** 2026-12-10 (operator tag): #413 new-flow counter · #415 scoped egress fragment drop (fails open; CONFIG 16→96 B) · #416 evidence collector · #419 mark **0x3000** + SELF-BACKEND smoke · #418 1280 MTU docs.
- CI: #417 + #421 fix the kernel-smoke flake (some Ubuntu 26.04 runners have no Ubuntu apt sources). #409 deterministic flood-vs-Lease test. #410 smoke harness. #411 tick survives failed cleanup. #412 triager reads notes. #414 stale finding removed.
- Decided: `xfa.27` = (a)+scoped(d); `903.7` uplinks = ens4 + wg0, release v0.9.0; `xfa.20` not doing; `xfa.22` noise; `xfa.5` perf half dropped; `eix`/`.10`/`.12` closed. Audit `fbpm`: wg0 is not a faithful Tailscale stand-in.

## Cron loops
<!-- BEGIN AUTO: cron-loops -->
15m mayor tick (`scripts/mayor-tick.sh`) · 60m reread posture · 60m worktree hygiene
<!-- END AUTO: cron-loops -->

## Open PRs
<!-- BEGIN AUTO: open-prs -->
- #420 test(smoke): headscale tailnet rig, beep over real tailscale0 (beep-vhew) (`worker/agent-a3f972ec3a6641188`, CLEAN, auto-merge)
<!-- END AUTO: open-prs -->

## Repo state
<!-- BEGIN AUTO: repo-state -->
As of 2026-12-10T08:44:22Z (last tick) — Branch `main` @ `e3ac484`, dirty, up to date with origin/main.
<!-- END AUTO: repo-state -->

## 🌲 Worktrees
<!-- BEGIN AUTO: worktrees -->
- `/Users/balint.erdos/litehop/beep/ai/worktrees/agent-a0b11b0750708fd7c` (`fix-420`)
- `/Users/balint.erdos/litehop/beep/ai/worktrees/agent-a3f972ec3a6641188` (`worker/agent-a3f972ec3a6641188`)
- `/Users/balint.erdos/litehop/beep/ai/worktrees/agent-aa84726a7cf5178b6` (`fix-419`)
<!-- END AUTO: worktrees -->

## 📋 Review queue
<!-- BEGIN AUTO: review-queue -->
0 pending review-queue entries.
<!-- END AUTO: review-queue -->
