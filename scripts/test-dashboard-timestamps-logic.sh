#!/usr/bin/env bash
# Unit test for scripts/guard-dashboard-timestamps.sh (PreToolUse) and
# scripts/stamp-dashboard-updated.sh (PostToolUse). Runs the real scripts with
# hook-shaped JSON on stdin.
#
# Why: the mayor hand-typed a future wall-clock time into the ai/dashboard.md
# "**Updated ...**" header; the operator then reads a wrong "last updated".
# The clock must be hook-owned.
set -uo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
GUARD="$REPO/scripts/guard-dashboard-timestamps.sh"
STAMP="$REPO/scripts/stamp-dashboard-updated.sh"

PASS=0
FAIL=0
assert() {
  if [ "$2" = "1" ]; then echo "PASS: $1"; PASS=$((PASS + 1)); else echo "FAIL: $1"; FAIL=$((FAIL + 1)); fi
}

SANDBOX=$(mktemp -d)
trap 'rm -rf "$SANDBOX"' EXIT
mkdir -p "$SANDBOX/ai"
DASH="$SANDBOX/ai/dashboard.md"
OTHER="$SANDBOX/ai/other.md"

edit_json() { # file old new
  jq -n --arg f "$1" --arg o "$2" --arg n "$3" '{tool_name: "Edit", tool_input: {file_path: $f, old_string: $o, new_string: $n}}'
}
guard_rc() { printf '%s' "$1" | bash "$GUARD" >/dev/null 2>"$SANDBOX/err"; echo $?; }
is() { [ "$1" = "$2" ] && echo 1 || echo 0; }

# --- PreToolUse guard ---
rc=$(guard_rc "$(edit_json "$DASH" "x" "done (operator 16:15 JST)")")
assert "hand_typed_future_timestamp_is_rejected (HH:MM JST misleads the operator)" "$(is "$rc" 2)"
assert "guard message says timestamps are hook-owned" "$(grep -q 'timestamps are hook-owned' "$SANDBOX/err" && echo 1 || echo 0)"

rc=$(guard_rc "$(edit_json "$DASH" "x" "at 2026-12-03T16:15 merged")")
assert "iso_datetime_with_time_is_rejected" "$(is "$rc" 2)"

rc=$(guard_rc "$(edit_json "$DASH" "x" "at 09:05Z merged")")
assert "utc_z_time_is_rejected" "$(is "$rc" 2)"

rc=$(guard_rc "$(edit_json "$DASH" "x" "closed 2026-12-03")")
assert "date_without_time_is_allowed" "$(is "$rc" 0)"

rc=$(guard_rc "$(edit_json "$DASH" "old (16:15 JST) text" "old text")")
assert "removing_a_stale_time_is_allowed" "$(is "$rc" 0)"

rc=$(guard_rc "$(edit_json "$DASH" "a (16:15 JST)" "b (16:15 JST)")")
assert "editing_a_line_with_an_unchanged_time_is_allowed" "$(is "$rc" 0)"

rc=$(guard_rc "$(edit_json "$DASH" "x" "<!-- BEGIN AUTO: repo-state -->
As of 2026-12-04T13:21:00Z 16:15 JST
<!-- END AUTO: repo-state -->")")
assert "mayor_tick_auto_sections_are_not_flagged" "$(is "$rc" 0)"

rc=$(guard_rc "$(edit_json "$DASH" "**Updated 2026-12-04 13:21 JST.** a" "**Updated 2026-12-04 13:50 JST.** a")")
assert "header_edit_is_not_rejected_because_the_stamp_overwrites_it" "$(is "$rc" 0)"

rc=$(guard_rc "$(jq -n --arg f "$DASH" '{tool_name:"MultiEdit", tool_input:{file_path:$f, edits:[{old_string:"a",new_string:"b"},{old_string:"c",new_string:"at 4:05 UTC"}]}}')")
assert "multiedit_hides_no_typed_time_in_a_later_edit" "$(is "$rc" 2)"

rc=$(guard_rc "$(edit_json "$OTHER" "x" "at 16:15 JST")")
assert "non_dashboard_files_are_ignored" "$(is "$rc" 0)"

# --- PostToolUse stamp ---
stamp_json() { jq -n --arg f "$1" '{tool_name: "Edit", tool_input: {file_path: $f}}'; }
printf '# Dashboard\n\n**Updated 2026-12-04 13:50 JST.** Main @ `abc`. 13:21 JST ok\nbody\n' > "$DASH"
t0=$(TZ=Asia/Tokyo date '+%Y-%m-%d %H:%M')
stamp_json "$DASH" | bash "$STAMP"
t1=$(TZ=Asia/Tokyo date '+%Y-%m-%d %H:%M')
line=$(sed -n 3p "$DASH")
case "$line" in "**Updated $t0 JST.** "* | "**Updated $t1 JST.** "*) ok=1 ;; *) ok=0 ;; esac
assert "fabricated_header_time_is_overwritten_with_real_jst_now" "$ok"
assert "stamp_keeps_rest_of_header_and_body_verbatim" "$(is "${line#*JST.\*\* }" 'Main @ `abc`. 13:21 JST ok')"
assert "stamp_leaves_other_lines_alone" "$(is "$(sed -n '1,2p;4p' "$DASH")" "$(printf '# Dashboard\n\nbody')")"
before=$(cat "$DASH")
stamp_json "$DASH" | bash "$STAMP"
assert "stamp_is_idempotent_within_the_same_minute" "$(is "$(cat "$DASH")" "$before")"

printf '# Dashboard\n\n**Updated 2026-10-14 · SESSION CLOSED.** Main @ `x`\n' > "$DASH"
stamp_json "$DASH" | bash "$STAMP"
assert "date_only_header_with_suffix_gets_a_time_and_keeps_suffix" "$([[ "$(sed -n 3p "$DASH")" =~ ^\*\*Updated\ [0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}\ JST\ ·\ SESSION\ CLOSED\.\*\*\ Main ]] && echo 1 || echo 0)"

printf 'no header\nUpdated 2000-01-01 00:00\n' > "$DASH"
stamp_json "$DASH" | bash "$STAMP"
assert "stamp_adds_nothing_without_a_header" "$(is "$(cat "$DASH")" "$(printf 'no header\nUpdated 2000-01-01 00:00')")"

printf '**Updated 2000-01-01 00:00 JST.** x\n' > "$OTHER"
stamp_json "$OTHER" | bash "$STAMP"
assert "stamp_ignores_non_dashboard_files" "$(is "$(cat "$OTHER")" '**Updated 2000-01-01 00:00 JST.** x')"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
