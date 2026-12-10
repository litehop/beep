#!/usr/bin/env bash
# Logic test for scripts/ci-docs-only.sh. A false "true" skips memory-smoke and
# kernel-smoke for a code change, so a dataplane regression would merge
# unsmoked; a false "false" only costs CI time. Every ambiguous case must
# therefore resolve to "false".
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$REPO/scripts/ci-docs-only.sh"

PASS=0
FAIL=0
check() {
  local name="$1" want="$2" input="$3" got
  got=$(printf '%s' "$input" | bash "$SCRIPT")
  if [ "$got" = "$want" ]; then
    PASS=$((PASS + 1)); echo "ok: $name"
  else
    FAIL=$((FAIL + 1)); echo "FAIL: $name (want $want, got $got)" >&2
  fi
}

check "docs, ai and markdown only skips the smokes" true $'docs/design/x.md\nai/findings/y.md\nREADME.md\nsub/dir/NOTES.md\n'
check "ai non-markdown file still counts as docs" true $'ai/worktrees/foo.txt\n'
check "one source file among docs forces the smokes" false $'docs/a.md\nsrc/main.rs\n'
check "workflow change forces the smokes" false $'.github/workflows/ci.yaml\n'
check "script change forces the smokes" false $'scripts/smoke-remote.sh\n'
check "empty diff forces the smokes (unknown diff fails safe)" false ''
check "prefix lookalike dir is not docs" false $'docsx/a.rs\n'
check "md-suffix lookalike is not markdown" false $'foo.mdx\n'

echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
