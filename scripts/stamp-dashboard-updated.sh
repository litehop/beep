#!/usr/bin/env bash
# PostToolUse hook for Edit|Write|MultiEdit. After any edit to ai/dashboard.md, rewrites the
# leading "**Updated <date> [<time> [JST]]" of the header (first 10 lines) to the current
# JST time, so the mayor never types it. The rest of the header line is kept verbatim.
# Does nothing when there is no such header. The tick script only touches AUTO sections.
set -euo pipefail

FILE_PATH=$(jq -r '.tool_input.file_path // empty')
case "$FILE_PATH" in
  ai/dashboard.md | */ai/dashboard.md) ;;
  *) exit 0 ;;
esac
[ -f "$FILE_PATH" ] || exit 0

STAMP=$(TZ=Asia/Tokyo date '+%Y-%m-%d %H:%M JST')
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
sed -E "1,10s/^\*\*Updated [0-9]{4}-[0-9]{2}-[0-9]{2}( [0-9]{2}:[0-9]{2})?( JST)?/**Updated $STAMP/" "$FILE_PATH" > "$TMP"
cmp -s "$TMP" "$FILE_PATH" || cat "$TMP" > "$FILE_PATH"
exit 0
