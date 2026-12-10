# Dashboard

**Updated 2026-12-11 02:14 JST.** Session closed. Main @ `e85d565` (0.11.0 unreleased; v0.9.0 is the latest release). 0 workers · loops stopped. Resume: paste `ai/prompts/mayor-bootstrap.md`, re-arm loops. **Stance** `bd recall project-stance-2026-10-13`.

## 🙋 Needs the operator
- **`17q5` security audit was stopped by model safeguards ([cyber]); no output.** Choose: a narrow defensive static review, or the Cyber Verification Program first. The repo is public with no SECURITY.md, so results must not go into a PR or beads (`bd recall security-audit-public-repo-safeguards-2026-12-11`).
- aya upstream (the operator's own action): offer to implement aya#221 and aya#432; open tickets for kptr/BTF type tags and for bpf-linker dropping kfunc args.

## ▶ Pick up next session
- **#439** `tlgt` code-quality audit: needs-changes. Recalibrate the severities per review 6284478687 (1.2/2.1/2.2/5.1 → LOW), then merge. Corrections are recorded on `tlgt`/`dv0p`/`s3ig`.
- **#440** `1gcs` perf audit: not yet reviewed. ELF 127.5/131 KB (3.5 KB left) and stack 480/512 B are the tight limits.
- **`dv0p` (P1):** README.md:89-96 creates an L2 geneve0, and the standalone loader never checks its mode, so traffic drops silently. A regression from #435, unreleased.
- **`cveq`:** pull_data + load_direct in the geneve_ingress decap (prototype −11.9 KB ELF, −12% ns per packet, v4 only). Do it before the next feature hits the ELF ceiling.
- Then `8qfr` (backend forward path, 6 → 3 lookups), `s3ig`, `nbcc` (smoke asserts the echo type, plus L3 offset host tests), `3sct`, `7lgg`, `datl`, `y1iz` (a smoke flake seen once).
- Cut a release (0.11.0: L3 Geneve + 12 B v4 options, wire break) once `dv0p` lands. That is the operator's tag.

## ⏭ Deferred
- Until lazer needs it (2027-03): `0hsf`, `dtpj`, `4ykl`. `n0zk` (pre-queue kernel matrix): add a workflow_dispatch the first time the queue ejects a PR for a kernel-specific reason. `tkqj` open (not reproduced). `nxzt` (P4; says 3 counters, there are now 4). Blocked externally: `oxzr`, `903`, `903.7`. `88n36` is waiting on the operator.

## ✅ Merged / decided this session
- #420–#438: Tailscale rig + docs · CI speed cluster (queue-only smokes, docs-only skip, cache-warm main, 10 min jobs) · smoke fixture 119 → 60 s · flannel fragment leg · **L3 Geneve** (#435, 60/80 B) · **12 B v4 options** (#437, 48/68 B) · rig exit codes (#438). All green on 6.6/6.12/latest.
- Decided: nodivert + ACCEPT (`8uk1`) · no 25 min timeouts · `5tw7`/`5oru` CI shape · floor 6.10+ for QUIC-LB, then deferred, going upstream via aya · L3 Geneve go · `0byn` rejected (no MTU gain) · `szr` closed (stale). Rules saved: compatibility is never a cost; ADRs are superseded, not rewritten.

## Cron loops
<!-- BEGIN AUTO: cron-loops -->
stopped at session close
<!-- END AUTO: cron-loops -->

## Open PRs
<!-- BEGIN AUTO: open-prs -->
- #440 docs(findings): performance audit after L3 Geneve (beep-1gcs)
- #439 docs(findings): code quality audit after L3 Geneve (beep-tlgt) — needs-changes
- #436 chore(deps): Renovate taiki-e/install-action bump
<!-- END AUTO: open-prs -->

## Repo state
<!-- BEGIN AUTO: repo-state -->
Branch `main` @ `e85d565` at session close.
<!-- END AUTO: repo-state -->

## 🌲 Worktrees
<!-- BEGIN AUTO: worktrees -->
Open-PR worktrees only (#439, #440); the rest are reaped by hygiene.
<!-- END AUTO: worktrees -->

## 📋 Review queue
<!-- BEGIN AUTO: review-queue -->
0 pending review-queue entries.
<!-- END AUTO: review-queue -->
