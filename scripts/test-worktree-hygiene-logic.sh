#!/usr/bin/env bash
# Unit test for scripts/worktree-hygiene.sh's pure functions.
#
# Exercises the REAL script as a subprocess via its `__call <fn> [args...]`
# entry point (same "real script, not a reimplementation" technique the
# sibling scripts/test-*-logic.sh suites use) -- a reimplementation of the
# branch-guard logic or patch-id check would keep passing even if the real
# logic regressed.
#
# Covers the three areas the extraction from mayor-bootstrap.md is
# load-bearing for:
#   1. STEP C's in-flight guard (checked_out_branches / is_checked_out) --
#      the mechanism that keeps a worker mid-dispatch from having its
#      branch force-deleted out from under it.
#   2. STEP C's patch-id merge check (is_unmerged_by_patch_id) -- the only
#      thing that distinguishes "safe to delete" from "would silently
#      destroy unmerged work," including the squash-merge case
#      `git branch --merged` would misjudge.
#   3. STEP D's gone-upstream match (gone_upstream_branches) -- must only
#      match branches whose upstream is actually `[gone]`, not ones with no
#      upstream configured at all (e.g. `investigation/*`).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$REPO/scripts/worktree-hygiene.sh"

PASS=0
FAIL=0

assert() {
  local label="$1" ok="$2"
  if [ "$ok" = "1" ]; then
    echo "PASS: $label"
    PASS=$(( PASS + 1 ))
  else
    echo "FAIL: $label"
    FAIL=$(( FAIL + 1 ))
  fi
}

call() {  # runs the real script's __call entry point, capturing stdout
  bash "$SCRIPT" __call "$@"
}

new_sandbox() {
  local dir="$1"
  git init -q -b main "$dir"
  git -C "$dir" config user.email test@example.com
  git -C "$dir" config user.name "Test"
}

SANDBOX_ROOT=$(mktemp -d)
trap 'rm -rf "$SANDBOX_ROOT"' EXIT

# ---------------------------------------------------------------------------
# 2. STEP C -- in-flight guard.
# ---------------------------------------------------------------------------

PORCELAIN='worktree /repo
HEAD abc123
branch refs/heads/main

worktree /worktrees/agent-live
HEAD def456
branch refs/heads/worker/agent-live'

CHECKED_OUT=$(call checked_out_branches "$PORCELAIN")
assert "checked_out_branches extracts every worktree's checked-out branch" \
  "$(printf '%s\n' "$CHECKED_OUT" | grep -qxF 'worker/agent-live' && printf '%s\n' "$CHECKED_OUT" | grep -qxF 'main' && echo 1 || echo 0)"

RC=0
call is_checked_out 'worker/agent-live' "$CHECKED_OUT" || RC=$?
assert "a branch checked out in a live worktree is guarded as in-flight (must not be force-deleted)" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

RC=0
call is_checked_out 'worker/agent-gone' "$CHECKED_OUT" || RC=$?
assert "a branch NOT checked out in any worktree is not guarded by the in-flight check" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 3. STEP C -- patch-id merge check. Runs real git (not synthetic text)
#    against a disposable sandbox repo with a real `origin` remote, since
#    patch-id comparison genuinely needs two commit graphs.
# ---------------------------------------------------------------------------

BARE="$SANDBOX_ROOT/origin.git"
git init -q --bare "$BARE"

S="$SANDBOX_ROOT/patchid-repo"
new_sandbox "$S"
printf 'line one\n' > "$S/file.txt"
git -C "$S" add -A
git -C "$S" commit -q -m initial
git -C "$S" remote add origin "$BARE"
git -C "$S" push -q origin main

# Genuinely unmerged: a worker branch with a commit `origin/main` has never
# seen at all.
git -C "$S" branch worker/agent-unmerged main
git -C "$S" checkout -q worker/agent-unmerged
printf 'line one\nunmerged addition\n' > "$S/file.txt"
git -C "$S" commit -q -am 'unmerged work'
git -C "$S" checkout -q main

RC=0
WORKTREE_HYGIENE_REPO_ROOT="$S" call is_unmerged_by_patch_id worker/agent-unmerged >/dev/null 2>&1 || RC=$?
assert "a branch with commits origin/main has never seen at all is flagged unmerged (skip deletion)" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

# Genuinely merged: a branch that is a literal ancestor of origin/main (its
# commit was pushed straight to main) -- `git cherry` reports no output at
# all, since every commit in the branch is already reachable from upstream.
git -C "$S" branch worker/agent-ff-merged main
printf 'line one\nff merged addition\n' > "$S/file.txt"
git -C "$S" commit -q -am 'ff-mergeable work'
git -C "$S" push -q origin main
RC=0
WORKTREE_HYGIENE_REPO_ROOT="$S" call is_unmerged_by_patch_id worker/agent-ff-merged >/dev/null 2>&1 || RC=$?
assert "a branch whose commits are already an ancestor of origin/main is NOT flagged unmerged (safe to delete)" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

# The squash-merge case mayor-bootstrap.md's design specifically calls out:
# origin/main gains a NEW commit with the same net patch as the branch's
# commit (a different SHA, as a real squash-merge produces) --
# `git branch --merged` would call this branch unmerged (its commit SHA
# isn't an ancestor), but `git cherry` detects the patch-id match and still
# produces output (a `-`-prefixed line) -- so this branch is ALSO guarded
# as "has output, skip" under the loop body's literal semantics, same as
# the genuinely-unmerged case above (the loop is a conservative backstop,
# not the primary merge-cleanup path -- that's the merge/dashboard script's
# job once a PR is confirmed merged).
git -C "$S" checkout -q -b worker/agent-squashed main
printf 'line one\nsquash payload\n' > "$S/file.txt"
git -C "$S" commit -q -am 'squash payload'
git -C "$S" checkout -q main
printf 'line one\nsquash payload\n' > "$S/file.txt"
git -C "$S" commit -q -am 'squash payload (squash-merged onto main under a new SHA)'
git -C "$S" push -q origin main
RC=0
WORKTREE_HYGIENE_REPO_ROOT="$S" call is_unmerged_by_patch_id worker/agent-squashed >/dev/null 2>&1 || RC=$?
assert "a squash-merged branch (same patch, different SHA) still produces cherry output and is guarded, matching mayor-bootstrap.md's literal 'any output -> skip' rule" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 3b. STEP C -- open-PR guard. Observed 2026-08-28: PR #1433's
#    commits reached main via a DIFFERENT PR (#1435) while #1433 itself was
#    still open -- patch-id alone would call #1433's branch safe to delete,
#    but deleting it would auto-close the still-open PR and destroy its
#    review state. This must be judged on PR state, not patch-id.
# ---------------------------------------------------------------------------
OPEN_PRS='worker/agent-has-open-pr
worker/agent-other-open-pr'

RC=0
call has_open_pr 'worker/agent-has-open-pr' "$OPEN_PRS" || RC=$?
assert "a branch with an open PR is guarded, even though its commits might already be merged elsewhere by patch-id" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

RC=0
call has_open_pr 'worker/agent-no-pr' "$OPEN_PRS" || RC=$?
assert "a branch with no open PR is not guarded by the open-PR check" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 3c. STEP C -- live-worktree-directory guard. Observed
#    2026-08-28: a worker switched its worktree to a scratch branch
#    mid-dispatch, leaving worker/agent-<id> checked out nowhere --
#    is_checked_out alone is blind to this since it only sees what's
#    checked out RIGHT NOW, not which worktree directories still exist.
# ---------------------------------------------------------------------------
LIVE_AGENT_DIR="$SANDBOX_ROOT/live-agent-worktrees/ai/worktrees/agent-live123"
mkdir -p "$LIVE_AGENT_DIR"

RC=0
call has_live_worktree_dir 'worker/agent-live123' "$SANDBOX_ROOT/live-agent-worktrees" || RC=$?
assert "a worker/agent-<id> branch with a live worktree directory is guarded, regardless of what that worktree currently has checked out" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

RC=0
call has_live_worktree_dir 'worker/agent-gone456' "$SANDBOX_ROOT/live-agent-worktrees" || RC=$?
assert "a worker/agent-<id> branch with no matching worktree directory is not guarded by this check" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

RC=0
call has_live_worktree_dir 'main' "$SANDBOX_ROOT/live-agent-worktrees" || RC=$?
assert "a non-worker/agent-* branch name (e.g. main) never matches this check, even if a coincidentally-named directory existed" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 3d. STEP C -- --live-agents guard. THE only reliable liveness signal for
#    an in-process worker sub-agent (a sub-agent cannot call ListAgents on
#    itself, and `claude agents --json` doesn't enumerate in-process
#    subagents -- both confirmed directly). Fires FIRST and unconditionally,
#    ahead of every other STEP C guard, since it's the only one that isn't
#    itself derivable from stale git/filesystem state.
# ---------------------------------------------------------------------------

RC=0
call is_live_agent_branch 'worker/agent-abc123' 'xyz999,abc123,def456' || RC=$?
assert "a worker/agent-<id> branch whose id is ANY entry in a comma-separated --live-agents list is protected" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

RC=0
call is_live_agent_branch 'worker/agent-gone999' 'abc123,def456' || RC=$?
assert "a worker/agent-<id> branch whose id is NOT in --live-agents is not protected by this guard -- a genuinely stale branch must still be reapable" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

RC=0
call is_live_agent_branch 'worker/agent-abc123' '' || RC=$?
assert "an empty --live-agents set protects nothing -- an unknown agent must never be assumed live" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

RC=0
call is_live_agent_branch 'main' 'main' || RC=$?
assert "a non-worker/agent-* branch name never matches, even if it coincidentally equals a --live-agents entry" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 3e. Whitespace-tolerant --live-agents membership match. A comma-space-
#    joined list (e.g. "a, b, c") must protect EVERY id, not just the
#    first -- without normalization, the naive ",${live_agents}," substring
#    match leaves a leading space on every id after the first, so only the
#    first id in the list ever matches and every subsequent live worker is
#    left unprotected/reapable.
# ---------------------------------------------------------------------------

RC=0
call agent_id_is_live 'abc123' 'abc123, def456, ghi789' || RC=$?
assert "sanity: a comma-space-joined --live-agents list protects the FIRST id" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

RC=0
call agent_id_is_live 'def456' 'abc123, def456, ghi789' || RC=$?
assert "...and it protects the MIDDLE id too -- fails without normalization, since \", \" leaves the id as \" def456\", which never equals the bare \"def456\" the substring match searches for" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

RC=0
call agent_id_is_live 'ghi789' 'abc123, def456, ghi789' || RC=$?
assert "...and it protects the LAST id too, proving every id in a comma-space-joined list is protected, not just the first" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

RC=0
call is_live_agent_branch 'worker/agent-def456' 'abc123, def456, ghi789' || RC=$?
assert "the same whitespace tolerance holds at the STEP C/D branch-guard level (is_live_agent_branch) -- this is what actually protects a live worker's branch from force-delete" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

# End-to-end: a worker branch that is ALREADY MERGED (ff-mergeable, so
# is_unmerged_by_patch_id says false), has no open PR, and no live worktree
# directory -- by every OTHER STEP C guard this branch is indistinguishable
# from a genuinely stale, safe-to-delete one. Only --live-agents membership
# can save it, proving the guard fires "unconditionally, regardless of dir
# existence or merge state" (the exact original bug: a ListAgents-confirmed-
# live worker's branch was force-deleted anyway because every OTHER signal
# said "safe").
BARE_LIVE="$SANDBOX_ROOT/origin-live.git"
git init -q --bare "$BARE_LIVE"

L="$SANDBOX_ROOT/step-c-live-agent-repo"
new_sandbox "$L"
printf 'line one\n' > "$L/file.txt"
git -C "$L" add -A
git -C "$L" commit -q -m initial
git -C "$L" remote add origin "$BARE_LIVE"
git -C "$L" push -q origin main

git -C "$L" branch worker/agent-liveagent456 main
printf 'line one\nmore work on main\n' > "$L/file.txt"
git -C "$L" commit -q -am 'advance main'
git -C "$L" push -q origin main

STUB_GH_NO_OPEN_PRS="$SANDBOX_ROOT/stub-gh-no-open-prs"
mkdir -p "$STUB_GH_NO_OPEN_PRS"
cat > "$STUB_GH_NO_OPEN_PRS/gh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$STUB_GH_NO_OPEN_PRS/gh"

LIVE_AGENTS="liveagent456" WORKTREE_HYGIENE_REPO_ROOT="$L" PATH="$STUB_GH_NO_OPEN_PRS:$PATH" \
  call step_c_stale_worker_branches >/dev/null 2>&1
assert "STEP C protects a worker/agent-<id> branch whose id IS in --live-agents even though it's already merged, has no open PR, and no live worktree directory -- every other guard alone would have called it safe to delete" \
  "$(git -C "$L" branch --list worker/agent-liveagent456 | grep -q worker/agent-liveagent456 && echo 1 || echo 0)"

LIVE_AGENTS="" WORKTREE_HYGIENE_REPO_ROOT="$L" PATH="$STUB_GH_NO_OPEN_PRS:$PATH" \
  call step_c_stale_worker_branches >/dev/null 2>&1
assert "...the SAME branch, with no matching --live-agents entry, is force-deleted -- proving the guard (not some accident of the other checks) is what protected it above" \
  "$(! git -C "$L" branch --list worker/agent-liveagent456 | grep -q worker/agent-liveagent456 && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 4. STEP D -- gone-upstream match.
# ---------------------------------------------------------------------------

FOR_EACH_REF='main [ahead 1]
worker/agent-done [gone]
investigation/scratch
worker/agent-active [behind 2]'

GONE=$(call gone_upstream_branches "$FOR_EACH_REF")
assert "a branch with a [gone] upstream is matched for deletion" \
  "$(printf '%s\n' "$GONE" | grep -qxF 'worker/agent-done' && echo 1 || echo 0)"
assert "a branch with no upstream configured at all (no track field) is NOT matched (only [gone] counts, not merely absent)" \
  "$(! printf '%s\n' "$GONE" | grep -qxF 'investigation/scratch' && echo 1 || echo 0)"
assert "a branch that is merely behind (not gone) is NOT matched" \
  "$(! printf '%s\n' "$GONE" | grep -qxF 'worker/agent-active' && echo 1 || echo 0)"
assert "a branch that is ahead (not gone) is NOT matched" \
  "$(! printf '%s\n' "$GONE" | grep -qxF 'main' && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 4b. STEP D -- checked-out guard, exercised end-to-end (not via a
#    reimplemented text check) against a disposable sandbox repo with a real
#    worktree, since the bug is a genuine `git branch -d` refusal, not a
#    text-matching mistake. Regression: observed 2026-09-06 twice (PRs
#    #1595, #1599) -- a worker branch's upstream goes `[gone]` the instant
#    the merge queue deletes its remote head, which can race ahead of the
#    tick that reaps its worktree. Unlike STEP C, STEP D had no
#    is_checked_out guard, so `git branch -d` on that still-checked-out
#    branch made git refuse, and this script's `set -e` turned that refusal
#    into a whole-run abort (skipping STEP E) on what is actually a benign,
#    self-resolving race.
# ---------------------------------------------------------------------------

BARE_D="$SANDBOX_ROOT/origin-d.git"
git init -q --bare "$BARE_D"

D="$SANDBOX_ROOT/step-d-repo"
new_sandbox "$D"
printf 'line one\n' > "$D/file.txt"
git -C "$D" add -A
git -C "$D" commit -q -m initial
git -C "$D" remote add origin "$BARE_D"
git -C "$D" push -q origin main

# A branch checked out in a second worktree, then merged and its remote
# head deleted -- exactly the merge-queue race: local upstream tracking
# still points at origin/worker/agent-gone, but that ref is gone.
git -C "$D" branch worker/agent-gone main
git -C "$D" push -q -u origin worker/agent-gone
git -C "$D" worktree add -q "$SANDBOX_ROOT/step-d-worktree" worker/agent-gone
git -C "$D" push -q origin --delete worker/agent-gone
git -C "$D" fetch -q --prune origin

RC=0
WORKTREE_HYGIENE_REPO_ROOT="$D" call step_d_gone_upstream_branches >/dev/null 2>&1 || RC=$?
assert "STEP D does not abort the whole hygiene tick (skipping STEP E) when a gone-upstream branch is still checked out in a live worktree" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"
assert "...and the branch itself survives -- skipped for the tick's reap, not force-deleted out from under the live worktree" \
  "$(git -C "$D" branch --list worker/agent-gone | grep -q worker/agent-gone && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 4c. STEP D -- --live-agents guard, exercised end-to-end against a
#    gone-upstream branch that is NOT checked out anywhere (unlike 4b
#    above, which covers the is_checked_out guard specifically) -- by
#    STEP D's only OTHER guard this branch is fully reapable via `-d`.
#    Only --live-agents membership can save it.
# ---------------------------------------------------------------------------

BARE_D2="$SANDBOX_ROOT/origin-d2.git"
git init -q --bare "$BARE_D2"

D2="$SANDBOX_ROOT/step-d-live-agent-repo"
new_sandbox "$D2"
printf 'line one\n' > "$D2/file.txt"
git -C "$D2" add -A
git -C "$D2" commit -q -m initial
git -C "$D2" remote add origin "$BARE_D2"
git -C "$D2" push -q origin main

git -C "$D2" branch worker/agent-liveagent789 main
git -C "$D2" push -q -u origin worker/agent-liveagent789
git -C "$D2" push -q origin --delete worker/agent-liveagent789
git -C "$D2" fetch -q --prune origin

LIVE_AGENTS="liveagent789" WORKTREE_HYGIENE_REPO_ROOT="$D2" call step_d_gone_upstream_branches >/dev/null 2>&1
assert "STEP D protects a gone-upstream worker/agent-<id> branch whose id IS in --live-agents, even though it's not checked out anywhere (STEP D's only other guard)" \
  "$(git -C "$D2" branch --list worker/agent-liveagent789 | grep -q worker/agent-liveagent789 && echo 1 || echo 0)"

LIVE_AGENTS="" WORKTREE_HYGIENE_REPO_ROOT="$D2" call step_d_gone_upstream_branches >/dev/null 2>&1
assert "...the SAME branch, with no matching --live-agents entry, is deleted -- proving the guard is what saved it above" \
  "$(! git -C "$D2" branch --list worker/agent-liveagent789 | grep -q worker/agent-liveagent789 && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 4d. STEP C2 -- finished fix-round worktrees keyed on the ai/worktrees/agent-<id>
#    PATH. A fix-round worker checks out the PR branch under a local name
#    (fix-<N>), so a worker/agent-* branch match never sees it and finished
#    worktrees pile up until the mayor removes them by hand.
# ---------------------------------------------------------------------------

BARE_C2="$SANDBOX_ROOT/origin-c2.git"
git init -q --bare "$BARE_C2"

C2="$SANDBOX_ROOT/step-c2-repo"
new_sandbox "$C2"
printf 'line one\n' > "$C2/file.txt"
git -C "$C2" add -A
git -C "$C2" commit -q -m initial
git -C "$C2" remote add origin "$BARE_C2"
git -C "$C2" push -q origin main
git -C "$C2" fetch -q origin

mkdir -p "$C2/ai/worktrees"
for pair in merged:fix-154 live:fix-156 dirty:fix-157 unmerged:fix-158; do
  git -C "$C2" worktree add -q -b "${pair#*:}" "$C2/ai/worktrees/agent-${pair%%:*}" origin/main
done
printf 'local edit\n' > "$C2/ai/worktrees/agent-dirty/file.txt"
printf 'new work\n' > "$C2/ai/worktrees/agent-unmerged/new.txt"
git -C "$C2/ai/worktrees/agent-unmerged" add new.txt
git -C "$C2/ai/worktrees/agent-unmerged" commit -q -m 'unmerged work'

C2_OUT=$(LIVE_AGENTS="live" WORKTREE_HYGIENE_REPO_ROOT="$C2" PATH="$STUB_GH_NO_OPEN_PRS:$PATH" \
  call step_c2_stale_agent_worktrees 2>&1)
assert "a finished, merged, non-live fix-<N> worktree is removed -- otherwise the mayor must clean it by hand every fix round" \
  "$([ ! -d "$C2/ai/worktrees/agent-merged" ] && echo 1 || echo 0)"
assert "...and its local fix-<N> branch is deleted with it, not left dangling" \
  "$(! git -C "$C2" branch --list fix-154 | grep -q fix-154 && echo 1 || echo 0)"
assert "a worktree whose agent id is in --live-agents is kept even though its HEAD is merged -- reaping it would destroy a running worker's cwd" \
  "$([ -d "$C2/ai/worktrees/agent-live" ] && git -C "$C2" branch --list fix-156 | grep -q fix-156 && echo 1 || echo 0)"
assert "a dirty worktree is kept with its uncommitted work intact -- reaping it would lose edits" \
  "$([ -f "$C2/ai/worktrees/agent-dirty/file.txt" ] && git -C "$C2" branch --list fix-157 | grep -q fix-157 && echo 1 || echo 0)"
assert "...and the dirty worktree is reported loudly on stdout, not skipped silently" \
  "$(printf '%s' "$C2_OUT" | grep -q 'dirty-worktree: .*agent-dirty' && echo 1 || echo 0)"
assert "a worktree with commits not in origin/main is kept (awaiting merge) and logged, never reaped" \
  "$([ -d "$C2/ai/worktrees/agent-unmerged" ] && printf '%s' "$C2_OUT" | grep -q 'keep-worktree: .*agent-unmerged' && echo 1 || echo 0)"

C2_MAIN_RC=0
LIVE_AGENTS="" WORKTREE_HYGIENE_REPO_ROOT="$C2" PATH="$STUB_GH_NO_OPEN_PRS:$PATH" \
  bash "$SCRIPT" --live-agents "live" >/dev/null 2>&1 || C2_MAIN_RC=$?
assert "worktree-hygiene exits non-zero while a merged-but-dirty non-live worktree remains -- the mayor must notice it" \
  "$([ "$C2_MAIN_RC" -ne 0 ] && echo 1 || echo 0)"

# A live worker's clean, merged worktree must survive when the mayor passes
# its id as agent-<id> or worker/agent-<id>: the bare-id comparison would
# otherwise miss it and reap a running worker's cwd.
for form in agent-live worker/agent-live; do
  LIVE_AGENTS="" WORKTREE_HYGIENE_REPO_ROOT="$C2" PATH="$STUB_GH_NO_OPEN_PRS:$PATH" \
    bash "$SCRIPT" --live-agents "$form" >/dev/null 2>&1 || true
  assert "--live-agents $form still protects the live worker's clean merged worktree -- a prefix mismatch must never make a running worker reapable" \
    "$([ -d "$C2/ai/worktrees/agent-live" ] && git -C "$C2" branch --list fix-156 | grep -q fix-156 && echo 1 || echo 0)"
done

C2_BAD_RC=0
C2_BAD_OUT=$(LIVE_AGENTS="" WORKTREE_HYGIENE_REPO_ROOT="$C2" PATH="$STUB_GH_NO_OPEN_PRS:$PATH" \
  bash "$SCRIPT" --live-agents "live,bad/id!" 2>&1) || C2_BAD_RC=$?
assert "a malformed --live-agents entry exits 2 naming the bad id, before any destructive step" \
  "$([ "$C2_BAD_RC" -eq 2 ] && printf '%s' "$C2_BAD_OUT" | grep -q 'bad/id!' && echo 1 || echo 0)"
C2_NONE_RC=0
C2_NONE_OUT=$(LIVE_AGENTS="" WORKTREE_HYGIENE_REPO_ROOT="$C2" PATH="$STUB_GH_NO_OPEN_PRS:$PATH" \
  bash "$SCRIPT" --live-agents "__none_live__" 2>&1) || C2_NONE_RC=$?
assert "the deprecated --live-agents __none_live__ placeholder exits 2 pointing at --no-live-workers, so an old cron line learns the replacement instead of a generic id-shape error" \
  "$([ "$C2_NONE_RC" -eq 2 ] && printf '%s' "$C2_NONE_OUT" | grep -q 'deprecated' && printf '%s' "$C2_NONE_OUT" | grep -q -- '--no-live-workers' && echo 1 || echo 0)"
assert "...and nothing is reaped by the refused run" \
  "$([ -d "$C2/ai/worktrees/agent-live" ] && [ -d "$C2/ai/worktrees/agent-dirty" ] && [ -d "$C2/ai/worktrees/agent-unmerged" ] && echo 1 || echo 0)"

# A worktree whose only unpushed work is a merge commit (main merged into the
# branch, e.g. a conflict resolution): `git cherry` skips merge commits and
# calls it merged, but the commit is not on origin/main and reaping loses it.
BARE_C3="$SANDBOX_ROOT/origin-c3.git"
git init -q --bare "$BARE_C3"

C3="$SANDBOX_ROOT/step-c3-repo"
new_sandbox "$C3"
printf 'line one\n' > "$C3/file.txt"
git -C "$C3" add -A
git -C "$C3" commit -q -m initial
git -C "$C3" remote add origin "$BARE_C3"
git -C "$C3" push -q origin main
mkdir -p "$C3/ai/worktrees"
git -C "$C3" worktree add -q -b fix-mergeonly "$C3/ai/worktrees/agent-mergeonly" origin/main
git -C "$C3" worktree add -q -b fix-livemain "$C3/ai/worktrees/agent-livemain" origin/main
printf 'advance\n' > "$C3/other.txt"
git -C "$C3" add other.txt
git -C "$C3" commit -q -m 'main advances'
git -C "$C3" push -q origin main
git -C "$C3" fetch -q origin
git -C "$C3/ai/worktrees/agent-mergeonly" merge -q --no-ff -m 'merge main into branch' origin/main

C3_OUT=$(LIVE_AGENTS="livemain" WORKTREE_HYGIENE_REPO_ROOT="$C3" PATH="$STUB_GH_NO_OPEN_PRS:$PATH" \
  call step_c2_stale_agent_worktrees 2>&1)
assert "a worktree whose sole unpushed work is a merge commit is kept -- patch-id comparison skips merge commits and would reap it, losing the commit" \
  "$([ -d "$C3/ai/worktrees/agent-mergeonly" ] && git -C "$C3" branch --list fix-mergeonly | grep -q fix-mergeonly && echo 1 || echo 0)"
assert "...and the keep is logged as not-ancestor, not skipped silently" \
  "$(printf '%s' "$C3_OUT" | grep -q 'keep-worktree: .*agent-mergeonly.*not-ancestor' && echo 1 || echo 0)"
assert "a live agent's clean worktree whose HEAD is an ancestor of origin/main (fresh worker, nothing committed yet) is kept -- it looks merged but --live-agents must protect it" \
  "$([ -d "$C3/ai/worktrees/agent-livemain" ] && git -C "$C3" branch --list fix-livemain | grep -q fix-livemain && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 5. run_cmd dry-run gate -- the mechanism that keeps THIS test suite (and
#    any manual dry-run) from ever killing a real process or deleting a
#    real branch.
# ---------------------------------------------------------------------------

MARKER="$SANDBOX_ROOT/marker"
OUT=$(DRY_RUN=1 call run_cmd touch "$MARKER")
assert "DRY_RUN=1 logs the command instead of running it" \
  "$(printf '%s' "$OUT" | grep -q 'would run: touch' && echo 1 || echo 0)"
assert "...and the gated command genuinely did not execute" \
  "$([ ! -e "$MARKER" ] && echo 1 || echo 0)"

call run_cmd touch "$MARKER" >/dev/null
assert "without DRY_RUN, run_cmd executes the real command" \
  "$([ -e "$MARKER" ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 6. STEP E -- findings-enforcement drift backstop. The pure functions
#    (bead-id extraction and staleness classification, which together fully
#    capture the branching logic) are covered directly here.
#    step_e_stale_findings() itself is covered further below (6b) against a
#    disposable sandbox repo with `bd` stubbed rather than live -- a real
#    bead ID's status can change at any moment, which would make a test
#    against LIVE bd state silently flip PASS/FAIL as unrelated bead
#    lifecycle events occur elsewhere.
# ---------------------------------------------------------------------------

# Fixture suffixes below are intentionally 2 chars, one below the real
# generator's 3-5 char range (see check-bead-id-refs.sh), so these
# synthetic bead-ID-shaped strings don't trip that guard's rot check --
# they're placeholders for the parser test, not references to real beads.
FINDING_CLOSED="$SANDBOX_ROOT/finding-closed.md"
printf 'Bead: mayor-fx\n\nBody text.\n' > "$FINDING_CLOSED"
assert "bead_id_from_finding extracts the bead id from a well-formed header" \
  "$([ "$(call bead_id_from_finding "$FINDING_CLOSED")" = "mayor-fx" ] && echo 1 || echo 0)"

# Regression: the regex used to match only `mayor-*` (the u7s-monorepo
# prefix this script was imported with), silently skipping every finding
# using this project's own `beep-*` prefix -- making step E a no-op here.
FINDING_BEEP="$SANDBOX_ROOT/finding-beep.md"
printf 'Bead: beep-zz\n\nBody text.\n' > "$FINDING_BEEP"
assert "bead_id_from_finding also extracts a beep-* bead id, not just mayor-* -- otherwise step E never fires on this project's own findings" \
  "$([ "$(call bead_id_from_finding "$FINDING_BEEP")" = "beep-zz" ] && echo 1 || echo 0)"

FINDING_NO_HEADER="$SANDBOX_ROOT/finding-no-header.md"
printf 'Just prose, no bead reference.\n' > "$FINDING_NO_HEADER"
assert "bead_id_from_finding returns empty for a file with no Bead: header (must not be treated as a match for any bead)" \
  "$([ -z "$(call bead_id_from_finding "$FINDING_NO_HEADER")" ] && echo 1 || echo 0)"

# Regression: `Bead: beep-zy. Written ...` was parsed as "beep-zy." (the
# trailing '.' swallowed into the ID), so bd showed no live record and a live
# finding was flagged for deletion. Dotted child suffixes (`beep-zx.4`) must
# still survive.
check_extract() {  # <label> <header line> <expected id; empty = unparseable>
  local label="$1" line="$2" want="$3" f="$SANDBOX_ROOT/extract.md"
  printf '%s\n\nBody.\n' "$line" > "$f"
  assert "bead_id_from_finding: $label" \
    "$([ "$(call bead_id_from_finding "$f")" = "$want" ] && echo 1 || echo 0)"
}
check_extract "trailing sentence period is not part of the id (live finding must not be flagged stale)" \
  'Bead: beep-zy. Written 2026-10-13' "beep-zy"
check_extract "dotted child suffix is kept" 'Bead: beep-zx.4' "beep-zx.4"
check_extract "trailing period after a dotted child id is stripped" 'Bead: beep-zx.4.' "beep-zx.4"
check_extract "HTML-comment header form is accepted" '<!-- Bead: mayor-zw.22 -->' "mayor-zw.22"
check_extract "trailing comma is stripped" 'Bead: beep-zv,' "beep-zv"
check_extract "garbage header yields no id" 'Bead: !!! not a bead' ""

FINDING_GARBAGE="$SANDBOX_ROOT/finding-garbage.md"
printf 'Bead: !!! not a bead\n' > "$FINDING_GARBAGE"
RC=0
call finding_has_bead_header "$FINDING_GARBAGE" || RC=$?
assert "an unparseable Bead: header is still recognised as a header so step E can say 'unparseable' instead of 'no live record'" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

# Regression: a header with trailing descriptive text (e.g. a parenthetical
# naming related beads) used to be slurped whole, whitespace stripped, into
# one mangled compound token that matches no live bd record -- so a real,
# still-open finding got flagged stale and recommended for deletion. The
# parser must stop at the first bead-ID token and ignore everything after.
FINDING_TRAILING="$SANDBOX_ROOT/finding-trailing.md"
printf 'Bead: mayor-tp (decision-prep for mayor-ab Phase 3 / mayor-cd)\n\nBody text.\n' > "$FINDING_TRAILING"
EXTRACTED_TRAILING=$(call bead_id_from_finding "$FINDING_TRAILING")
assert "bead_id_from_finding stops at the bead-ID token instead of slurping trailing text (incl. other mayor-* mentions) into a mangled string that would never match any live bead" \
  "$([ "$EXTRACTED_TRAILING" = "mayor-tp" ] && echo 1 || echo 0)"

# Feeding the correctly-extracted id's status through is_stale_bead_status
# as "open" proves the fix, not a coincidental match, is what keeps a live
# finding with a trailing-parenthetical header from being flagged stale.
RC=0
call is_stale_bead_status "open" || RC=$?
assert "a trailing-parenthetical header for an open bead ($EXTRACTED_TRAILING) is NOT flagged stale once the id is extracted correctly" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

RC=0
call is_stale_bead_status "closed" || RC=$?
assert "is_stale_bead_status flags a closed bead as stale (the case check-findings-closed-bead-refs.sh already catches via the export)" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

RC=0
call is_stale_bead_status "" || RC=$?
assert "is_stale_bead_status flags an empty (no live bd record) status as stale -- the pruned-bead hole the export-based CI check cannot see" \
  "$([ "$RC" -eq 0 ] && echo 1 || echo 0)"

RC=0
call is_stale_bead_status "open" || RC=$?
assert "is_stale_bead_status does NOT flag an open bead -- must not warn on every routine in-flight finding" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

RC=0
call is_stale_bead_status "in_progress" || RC=$?
assert "is_stale_bead_status does NOT flag an in_progress bead" \
  "$([ "$RC" -eq 1 ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 6b. STEP E end-to-end, `bd` stubbed (not live) so the outcome never
#    depends on real bead lifecycle. Regression for two bugs observed
#    together on the 2026-09-11 hygiene tick:
#      (1) bead_id_from_finding's regex recognized only the mayor prefix,
#          making this whole step a no-op for beep-* findings (fixed above
#          at the unit level; here it must actually surface as a printed
#          [hygiene] line end-to-end).
#      (2) once a beep-* header DID match, an unmatched grep elsewhere in
#          bead_id_from_finding exits non-zero, and under this script's
#          `set -e -o pipefail` the caller's bare `bead_id=$(...)`
#          assignment turned that into a silent whole-script abort with NO
#          [hygiene] line at all -- even for headers that turn out NOT to be
#          stale. step_e_stale_findings must also return non-zero itself
#          exactly when it printed such a line, so main() can propagate a
#          meaningful exit code instead of an unexplained one.
# ---------------------------------------------------------------------------

STUB_BD_CLOSED="$SANDBOX_ROOT/stub-bd-closed"
mkdir -p "$STUB_BD_CLOSED"
cat > "$STUB_BD_CLOSED/bd" <<'EOF'
#!/usr/bin/env bash
echo '[{"status":"closed"}]'
EOF
chmod +x "$STUB_BD_CLOSED/bd"

E_REPO="$SANDBOX_ROOT/step-e-repo"
new_sandbox "$E_REPO"
mkdir -p "$E_REPO/ai/findings"
printf 'Bead: beep-zz\n\nBody text.\n' > "$E_REPO/ai/findings/scratch-finding.md"
git -C "$E_REPO" add -A
git -C "$E_REPO" commit -q -m "seed finding"

STALE_RC=0
STALE_OUT=$(WORKTREE_HYGIENE_REPO_ROOT="$E_REPO" PATH="$STUB_BD_CLOSED:$PATH" call step_e_stale_findings) || STALE_RC=$?
assert "step_e_stale_findings detects a beep-* Bead: header referencing a closed bead as stale (fails if the bead-ID regex still recognizes only the mayor prefix)" \
  "$(printf '%s' "$STALE_OUT" | grep -qF '[hygiene] stale-finding: ai/findings/scratch-finding.md references beep-zz, which is closed' && echo 1 || echo 0)"
assert "...and step_e_stale_findings itself exits non-zero when it printed that anomaly, so main() can't silently swallow it" \
  "$([ "$STALE_RC" -ne 0 ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 7. main()'s fail-safe refusal without --live-agents. STEP C/D are
#    destructive (branch delete); dir-existence and merge-state checks
#    alone already proved insufficient to tell a live worker apart from a
#    stale one, so a missing flag must abort the whole run rather than
#    guess "assume none live" or "assume all live". This permanently
#    forecloses the reap-a-live-worker bug class via mis-invocation.
#    Invokes the real script directly (not via __call, which bypasses
#    main()'s own argv parsing and this exact gate) with no args at all --
#    safe because the refusal fires before any step runs, so no real git
#    state is ever touched.
# ---------------------------------------------------------------------------

FAILSAFE_RC=0
FAILSAFE_OUT=$(bash "$SCRIPT" 2>&1) || FAILSAFE_RC=$?
assert "worktree-hygiene refuses to run at all when --live-agents is omitted, exiting non-zero instead of silently defaulting" \
  "$([ "$FAILSAFE_RC" -eq 2 ] && echo 1 || echo 0)"
assert "...and the refusal is explained on stderr naming the missing flag, not a silent no-op" \
  "$(printf '%s' "$FAILSAFE_OUT" | grep -q -- '--live-agents' && echo 1 || echo 0)"
assert "...and no destructive-step log output appears at all -- STEP B/C/D/E never even started" \
  "$(! printf '%s' "$FAILSAFE_OUT" | grep -qE '\[hygiene\]|worktree prune' && echo 1 || echo 0)"

# Same fail-safe, but for a PRESENT --live-agents flag whose VALUE is empty
# or whitespace-only -- the flag TOKEN appearing in argv is not enough on
# its own; without checking the value too, `--live-agents ""` (e.g. a
# ListAgents call that returned zero running agents, mis-joined into an
# empty string instead of omitting the flag) would sail past a
# presence-only check and run the destructive steps with an effectively
# empty live set, reaping any genuinely live worker.
FAILSAFE_EMPTY_RC=0
FAILSAFE_EMPTY_OUT=$(bash "$SCRIPT" --live-agents "" 2>&1) || FAILSAFE_EMPTY_RC=$?
assert "worktree-hygiene refuses to run when --live-agents is present but its value is the empty string, exiting non-zero rather than treating it as a valid (if empty) live set" \
  "$([ "$FAILSAFE_EMPTY_RC" -eq 2 ] && echo 1 || echo 0)"
assert "...and no destructive-step log output appears at all for the empty-value case either" \
  "$(! printf '%s' "$FAILSAFE_EMPTY_OUT" | grep -qE '\[hygiene\]|worktree prune' && echo 1 || echo 0)"

FAILSAFE_WS_RC=0
FAILSAFE_WS_OUT=$(bash "$SCRIPT" --live-agents "   " 2>&1) || FAILSAFE_WS_RC=$?
assert "worktree-hygiene also refuses to run when --live-agents is whitespace-only -- a value that is non-empty as a raw string but carries no actual agent id must not bypass the fail-safe" \
  "$([ "$FAILSAFE_WS_RC" -eq 2 ] && echo 1 || echo 0)"
assert "...and no destructive-step log output appears at all for the whitespace-only case either" \
  "$(! printf '%s' "$FAILSAFE_WS_OUT" | grep -qE '\[hygiene\]|worktree prune' && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 8. main()'s --no-live-workers flag -- the affirmative alternative to
#    --live-agents for the idle state, so a hygiene cron tick with zero
#    running workers doesn't have to fake a placeholder --live-agents id
#    just to get past the fail-safe guard above (which previously made
#    every zero-worker tick exit non-zero even on a verifiably clean repo).
# ---------------------------------------------------------------------------

STUB_GH_EMPTY="$SANDBOX_ROOT/stub-gh-empty"
mkdir -p "$STUB_GH_EMPTY"
cat > "$STUB_GH_EMPTY/gh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$STUB_GH_EMPTY/gh"

# Hermetic: main() must never reach the developer's real Lima VMs.
STUB_LIMACTL_NONE="$SANDBOX_ROOT/stub-limactl-none"
mkdir -p "$STUB_LIMACTL_NONE"
printf '#!/usr/bin/env bash\nexit 0\n' > "$STUB_LIMACTL_NONE/limactl"
chmod +x "$STUB_LIMACTL_NONE/limactl"

NLW_REPO="$SANDBOX_ROOT/no-live-workers-repo"
new_sandbox "$NLW_REPO"
printf 'line one\n' > "$NLW_REPO/file.txt"
git -C "$NLW_REPO" add -A
git -C "$NLW_REPO" commit -q -m initial

NLW_RC=0
NLW_OUT=$(DRY_RUN=1 WORKTREE_HYGIENE_REPO_ROOT="$NLW_REPO" PATH="$STUB_LIMACTL_NONE:$STUB_GH_EMPTY:$PATH" bash "$SCRIPT" --no-live-workers 2>&1) || NLW_RC=$?
assert "worktree-hygiene --no-live-workers runs STEP B/C/D/E (not the fail-safe refusal) on a verifiably clean zero-worker tree, exiting 0 instead of crying wolf on every idle cron tick" \
  "$([ "$NLW_RC" -eq 0 ] && echo 1 || echo 0)"
assert "...proven by dry-run step output actually appearing, not just a bare exit 0 that could equally mean 'refused before running anything'" \
  "$(printf '%s' "$NLW_OUT" | grep -q -- '\[dry-run\] would run' && echo 1 || echo 0)"

# A bare empty --live-agents value must still refuse even now that
# --no-live-workers exists -- an omitted/empty --live-agents is
# indistinguishable from "the caller forgot the flag", and only the
# affirmative --no-live-workers flag above may waive the fail-safe.
NLW_STILL_EMPTY_RC=0
DRY_RUN=1 WORKTREE_HYGIENE_REPO_ROOT="$NLW_REPO" PATH="$STUB_GH_EMPTY:$PATH" bash "$SCRIPT" --live-agents "" >/dev/null 2>&1 || NLW_STILL_EMPTY_RC=$?
assert "worktree-hygiene still refuses to run on a bare empty --live-agents value now that --no-live-workers exists as the only valid zero-workers path" \
  "$([ "$NLW_STILL_EMPTY_RC" -eq 2 ] && echo 1 || echo 0)"

# Passing BOTH flags is a usage error, not "one wins" -- there is no way to
# tell which of two contradictory affirmative claims about the live-agent
# set the caller meant, and silently picking one risks reaping a live
# worker's branch if --live-agents was the intended (correct) flag.
NLW_BOTH_RC=0
NLW_BOTH_OUT=$(DRY_RUN=1 WORKTREE_HYGIENE_REPO_ROOT="$NLW_REPO" PATH="$STUB_GH_EMPTY:$PATH" bash "$SCRIPT" --live-agents "someagent" --no-live-workers 2>&1) || NLW_BOTH_RC=$?
assert "worktree-hygiene refuses to run when both --live-agents and --no-live-workers are passed together" \
  "$([ "$NLW_BOTH_RC" -eq 2 ] && echo 1 || echo 0)"
assert "...and the mutual-exclusion refusal names both flags on stderr, distinct from the missing-flag refusal message" \
  "$(printf '%s' "$NLW_BOTH_OUT" | grep -q -- 'mutually exclusive' && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 9. Full end-to-end regression for the 2026-09-11 bug: a verifiably clean
#    repo (no stray branches, valid --no-live-workers) that also has a
#    beep-* Bead: header finding for a genuinely OPEN bead must exit 0.
#    This is deliberately NOT the "no findings at all" case already covered
#    by 8. above -- the crash this regresses against fired on ANY beep-*
#    finding, stale or not, the instant bead_id_from_finding's regex
#    matched nothing under the old mayor-prefix-only pattern (a `grep` with
#    no match, non-zero under `pipefail`, tripping `set -e` via the bare
#    `bead_id=$(...)` assignment with no [hygiene] line ever printed). A
#    test using only a closed-bead fixture couldn't distinguish "correctly
#    detected as stale" from "crashed before ever checking" -- both print
#    nothing else and both used to exit non-zero for a different reason.
# ---------------------------------------------------------------------------

STUB_BD_OPEN="$SANDBOX_ROOT/stub-bd-open"
mkdir -p "$STUB_BD_OPEN"
cat > "$STUB_BD_OPEN/bd" <<'EOF'
#!/usr/bin/env bash
echo '[{"status":"open"}]'
EOF
chmod +x "$STUB_BD_OPEN/bd"

CLEAN_E_REPO="$SANDBOX_ROOT/clean-with-open-finding-repo"
new_sandbox "$CLEAN_E_REPO"
mkdir -p "$CLEAN_E_REPO/ai/findings"
printf 'Bead: beep-yy\n\nBody text.\n' > "$CLEAN_E_REPO/ai/findings/open-finding.md"
git -C "$CLEAN_E_REPO" add -A
git -C "$CLEAN_E_REPO" commit -q -m "seed finding"

CLEAN_RC=0
CLEAN_OUT=$(DRY_RUN=1 WORKTREE_HYGIENE_REPO_ROOT="$CLEAN_E_REPO" PATH="$STUB_LIMACTL_NONE:$STUB_BD_OPEN:$STUB_GH_EMPTY:$PATH" bash "$SCRIPT" --no-live-workers 2>&1) || CLEAN_RC=$?
assert "worktree-hygiene exits 0 on a verifiably clean repo with a beep-* finding for a genuinely open bead -- fails if the spurious no-message exit 1 returns" \
  "$([ "$CLEAN_RC" -eq 0 ] && echo 1 || echo 0)"
assert "...and no [hygiene] anomaly line is printed for a genuinely open bead (nothing to act on)" \
  "$(! printf '%s' "$CLEAN_OUT" | grep -q '\[hygiene\]' && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 10. STEP F -- per-VM disk report. A VM above 80% is what precedes kubelet
#     evictions mid-smoke, so it must flip the exit code; report lines must
#     never delete anything.
# ---------------------------------------------------------------------------

assert "df_pcent parses the percent out of df --output=pcent" \
  "$([ "$(call df_pcent $'Use%\n 93%')" = "93" ] && echo 1 || echo 0)"
assert "80% exactly is NOT over the threshold (stop is strictly above 80)" \
  "$(call vm_over_threshold 80 && echo 0 || echo 1)"
assert "81% is over the threshold" \
  "$(call vm_over_threshold 81 && echo 1 || echo 0)"

STUB_LIMACTL_FULL="$SANDBOX_ROOT/stub-limactl-full"
mkdir -p "$STUB_LIMACTL_FULL"
cat > "$STUB_LIMACTL_FULL/limactl" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  list) printf 'beep-client Running\nbeep-node-a Stopped\nlima-other Running\n' ;;
  shell)
    case "$*" in
      *df*) printf 'Use%%\n 93%%\n' ;;
      *du*) printf '/home/lima.guest/work/abc123\n/home/lima.guest/work/dead9\n' ;;
      *) printf '/home/lima.guest/fix3.tgz\n' ;;
    esac ;;
esac
EOF
chmod +x "$STUB_LIMACTL_FULL/limactl"

F_OUT=$(PATH="$STUB_LIMACTL_FULL:$PATH" LIVE_AGENTS="abc123" bash "$SCRIPT" __call step_f_vm_disk 2>&1)
assert "a running beep-* VM at 93% is reported with its percent" \
  "$(printf '%s' "$F_OUT" | grep -q 'beep-client / at 93%' && echo 1 || echo 0)"
assert "stopped and non-beep VMs are not probed" \
  "$(! printf '%s' "$F_OUT" | grep -qE 'beep-node-a|lima-other' && echo 1 || echo 0)"
assert "a live agent's work dir is tagged live, a dead one is not" \
  "$(printf '%s' "$F_OUT" | grep 'work/abc123' | grep -q '(live)' && printf '%s' "$F_OUT" | grep 'work/dead9' | grep -q 'not live' && echo 1 || echo 0)"
assert "legacy top-level build artefacts are listed" \
  "$(printf '%s' "$F_OUT" | grep -q 'vm-legacy-dir: beep-client /home/lima.guest/fix3.tgz' && echo 1 || echo 0)"

F_MAIN_RC=0
(cd "$NLW_REPO" && DRY_RUN=1 WORKTREE_HYGIENE_REPO_ROOT="$NLW_REPO" PATH="$STUB_LIMACTL_FULL:$STUB_GH_EMPTY:$PATH" bash "$SCRIPT" --no-live-workers >/dev/null 2>&1) || F_MAIN_RC=$?
assert "worktree-hygiene exits non-zero when a running VM is above 80% disk -- the mayor must see it" \
  "$([ "$F_MAIN_RC" -ne 0 ] && echo 1 || echo 0)"

# An unreadable df must not abort the loop: later VMs still need reporting.
STUB_LIMACTL_EMPTYDF="$SANDBOX_ROOT/stub-limactl-emptydf"
mkdir -p "$STUB_LIMACTL_EMPTYDF"
cat > "$STUB_LIMACTL_EMPTYDF/limactl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$LIMACTL_LOG"
case "$1" in
  list) printf 'beep-client Running\nbeep-node-b Running\n' ;;
  shell)
    case "$*" in
      *beep-client*df*) ;;
      *df*) printf 'Use%%\n 42%%\n' ;;
      *) ;;
    esac ;;
esac
EOF
chmod +x "$STUB_LIMACTL_EMPTYDF/limactl"
LIMACTL_LOG="$SANDBOX_ROOT/limactl-emptydf.log"
: > "$LIMACTL_LOG"
G_RC=0
G_OUT=$(LIMACTL_LOG="$LIMACTL_LOG" PATH="$STUB_LIMACTL_EMPTYDF:$PATH" bash "$SCRIPT" __call step_f_vm_disk 2>&1) || G_RC=$?
assert "empty df output reports the VM as unreadable -- fails if df_pcent aborts the script under pipefail" \
  "$(printf '%s' "$G_OUT" | grep -q 'beep-client df unreadable' && echo 1 || echo 0)"
assert "a VM after an unreadable-df VM is still reported -- one bad VM must not hide the rest" \
  "$(printf '%s' "$G_OUT" | grep -q 'beep-node-b / at 42%' && echo 1 || echo 0)"
assert "unreadable df step exits 0 (the anomaly is counted, not a crash)" \
  "$([ "$G_RC" -eq 0 ] && echo 1 || echo 0)"

# Real `limactl shell` reads stdin; a stub that does too proves STEP F's VM
# iteration cannot be truncated after the first VM.
STUB_LIMACTL_STDIN="$SANDBOX_ROOT/stub-limactl-stdin"
mkdir -p "$STUB_LIMACTL_STDIN"
cat > "$STUB_LIMACTL_STDIN/limactl" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  list) printf 'beep-client Running\nbeep-node-a Running\nbeep-node-b Running\nbeep-smoke Running\n' ;;
  shell)
    cat >/dev/null
    case "$*" in
      *df*) printf 'Use%%\n 30%%\n' ;;
    esac ;;
esac
EOF
chmod +x "$STUB_LIMACTL_STDIN/limactl"
H_OUT=$(PATH="$STUB_LIMACTL_STDIN:$PATH" bash "$SCRIPT" __call step_f_vm_disk 2>&1)
assert "every running beep-* VM is reported even when limactl shell drains stdin -- fails if STEP F stops after the first VM" \
  "$([ "$(printf '%s\n' "$H_OUT" | grep -c 'vm-disk: beep-.* / at 30%')" -eq 4 ] && echo 1 || echo 0)"

# STEP F is report-only: the only limactl verbs allowed are list and read-only df/du/ls inside shell.
: > "$LIMACTL_LOG"
LIMACTL_LOG="$LIMACTL_LOG" PATH="$STUB_LIMACTL_EMPTYDF:$PATH" bash "$SCRIPT" __call step_f_vm_disk >/dev/null 2>&1 || true
assert "STEP F issues no destructive limactl command (rm/delete/stop/start/prune/mv)" \
  "$(! grep -qE '(^| )(rm|delete|stop|start|prune|mv|remove|restart)( |$)' "$LIMACTL_LOG" && [ -s "$LIMACTL_LOG" ] && echo 1 || echo 0)"
assert "every STEP F limactl call is list or a shell running only df/du/ls" \
  "$(! grep -vE '^(list |shell [^ ]+ -- (df |sh -c (du|ls) ))' "$LIMACTL_LOG" | grep -q . && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# 11. STEP G -- stray loaders. Old standalone loaders hold the smoke pin dir
#     and interfaces, so a later run silently attaches against stale state.
# ---------------------------------------------------------------------------

PS_CANNED=$'    PID ELAPSED COMMAND
      1  225489 /usr/lib/systemd/systemd --system
  11111  172800 /tmp/beep-old --iface eth0
  11112  172800 /tmp/beep-proto2
  22222    7200 /home/lima.guest/work/acef4368ec12a1860/beep --iface eth0
  33333    7200 /home/lima.guest/work/acef4368ec12a1860extra/beep
  44444     600 /tmp/beep-fresh
  55555    7200 /usr/bin/other /tmp/beep-arg
  66666    7200 /home/lima.guest/work/dead00/target/release/beep-smoke-helper'
SG_OUT=$(call stray_loader_lines beep-smoke "$PS_CANNED" "acef4368ec12a1860")
assert "/tmp loaders older than 30 min are flagged with pid and age in hours" \
  "$(printf '%s' "$SG_OUT" | grep -qF '[hygiene] stray-loader: beep-smoke pid=11111 age=48h /tmp/beep-old' && printf '%s' "$SG_OUT" | grep -q 'pid=11112' && echo 1 || echo 0)"
assert "a live worker's work-dir loader is not flagged -- fails if live workers get reported" \
  "$(! printf '%s' "$SG_OUT" | grep -q 'pid=22222' && echo 1 || echo 0)"
assert "live-agent match is on the full id, so a longer dir sharing the live id as prefix is flagged" \
  "$(printf '%s' "$SG_OUT" | grep -q 'pid=33333' && echo 1 || echo 0)"
assert "a loader under 30 min old is not flagged" \
  "$(! printf '%s' "$SG_OUT" | grep -q 'pid=44444' && echo 1 || echo 0)"
assert "only argv[0] is matched, not later arguments" \
  "$(! printf '%s' "$SG_OUT" | grep -q 'pid=55555' && echo 1 || echo 0)"
assert "a dead worker's old work-dir loader is flagged" \
  "$(printf '%s' "$SG_OUT" | grep -q 'pid=66666' && echo 1 || echo 0)"
SG_NONE=$(call stray_loader_lines beep-smoke "$PS_CANNED" "")
assert "/tmp loaders are flagged even when the live set claims everything else" \
  "$(printf '%s' "$(call stray_loader_lines beep-smoke "$PS_CANNED" "acef4368ec12a1860,dead00")" | grep -q 'pid=11111' && [ "$(printf '%s\n' "$SG_NONE" | wc -l)" -eq 5 ] && echo 1 || echo 0)"

STUB_LIMACTL_STRAY="$SANDBOX_ROOT/stub-limactl-stray"
mkdir -p "$STUB_LIMACTL_STRAY"
cat > "$STUB_LIMACTL_STRAY/limactl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$LIMACTL_LOG"
case "$1" in
  list) printf 'beep-smoke Running\nbeep-node-a Stopped\nlima-other Running\n' ;;
  shell)
    case "$*" in
      *df*) printf 'Use%%\n 30%%\n' ;;
      *ps*) printf '    PID ELAPSED COMMAND\n  11111  172800 /tmp/beep-old\n' ;;
    esac ;;
esac
EOF
chmod +x "$STUB_LIMACTL_STRAY/limactl"
: > "$LIMACTL_LOG"
SG_RC=0
SG_STEP=$(LIMACTL_LOG="$LIMACTL_LOG" PATH="$STUB_LIMACTL_STRAY:$PATH" bash "$SCRIPT" __call step_g_stray_loaders 2>&1) || SG_RC=$?
assert "STEP G reports the stray on a running beep-* VM and probes nothing else" \
  "$(printf '%s' "$SG_STEP" | grep -q 'stray-loader: beep-smoke pid=11111' && [ "$(grep -c '^shell' "$LIMACTL_LOG")" -eq 1 ] && echo 1 || echo 0)"
assert "STEP G issues only list and a read-only ps (never kills)" \
  "$(! grep -vE '^(list |shell beep-smoke -- ps -eo pid,etimes,args$)' "$LIMACTL_LOG" | grep -q . && echo 1 || echo 0)"
SG_MAIN_RC=0
(cd "$NLW_REPO" && DRY_RUN=1 WORKTREE_HYGIENE_REPO_ROOT="$NLW_REPO" LIMACTL_LOG="$LIMACTL_LOG" PATH="$STUB_LIMACTL_STRAY:$STUB_GH_EMPTY:$PATH" bash "$SCRIPT" --no-live-workers >/dev/null 2>&1) || SG_MAIN_RC=$?
assert "worktree-hygiene exits non-zero when a stray loader exists -- the mayor must see it" \
  "$([ "$SG_MAIN_RC" -ne 0 ] && echo 1 || echo 0)"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
if [ "$FAIL" -gt 0 ]; then
  exit 1
fi
