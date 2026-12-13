# Dashboard

**Updated 2026-12-13 17:29 JST.** Session closed. Main @ `04afbba` (0.11.0 unreleased; ready to tag). Loops and beep VMs stopped. Resume: paste `ai/prompts/mayor-bootstrap.md`, re-arm loops. **Stance** `bd recall project-stance-2026-10-13`.

## 🙋 Needs the operator
- **🎯 `xxvl.2` (c):** a forged uid can still suppress reuse sweeps (MED, cross-tenant). Accept + document, or take the uid from a Pod watch (decide with hostNetwork)? Mayor leans Pod watch.
- **🎯 Keep hostNetwork backends?** Dropping them closes `xxvl.9` and `xxvl.3`.
- `xxvl.16` (5 design calls) · `xxvl.6`/`.7` read-only check? · `xxvl.19` repo-admin actions · 0.11.0 tag · aya upstream.

## ⏭ Next session
- `7bhv` (P2): not-Ready via the marker only while NODE_ALLOW is over capacity; the Lease, ingress and fronts continue.
- `3kaf` (P2): a per-PR stack-depth guard; main sits exactly at the 6.6 limit. Do it before ebpf/ stack growth.
- `ey68` (P2): the tick must not re-queue an ejected PR on an unchanged head.
- ebpf (beep-smoke): `09l9`, `nbcc`, `xxvl.14`/`.15`/`.8`/`.11`, `3sct`. Controller: `xxvl.1`, `.10`, `7lgg`.
- `y1iz`: stale loaders (killed today) are the probable cause; close if nothing recurs by 2026-12-25.

## ⏭ Deferred
- Until 2027-03: `0hsf`, `dtpj`, `4ykl`, `n0zk`, `tkqj`, `nxzt`, `datl`, `mayor-elmno`. External: `oxzr`, `903`, `903.7`. Operator: `88n36`.

## ✅ Merged this session
- Security: #457 front quota · #462 endpoint trust · #460 family check · #456/#469 loader hardening · #465/#468 NODE_ALLOW capacity signal
- Perf: #450, #461 (decap 163 → 143 ns/pkt) · Fixes: #445, #463, #444
- Smoke/CI: #449, #451, #459, #464, #467, #455/#458 `--locked`, #466 · Renovate: #436, #452–#454
- Decided: over-quota → truncate + Condition · no gates for platform guarantees · NODE_ALLOW stays 32, over capacity → not-Ready.

## Cron loops
<!-- BEGIN AUTO: cron-loops -->
stopped at session close
<!-- END AUTO: cron-loops -->

## Open PRs
<!-- BEGIN AUTO: open-prs -->
none
<!-- END AUTO: open-prs -->

## Repo state
<!-- BEGIN AUTO: repo-state -->
Branch `main` @ `04afbba` at session close.
<!-- END AUTO: repo-state -->

## 🌲 Worktrees
<!-- BEGIN AUTO: worktrees -->
Reaped by hygiene once merged.
<!-- END AUTO: worktrees -->

## 📋 Review queue
<!-- BEGIN AUTO: review-queue -->
0 pending review-queue entries.
<!-- END AUTO: review-queue -->
