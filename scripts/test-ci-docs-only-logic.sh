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

check_git() {
  local name="$1" want="$2" setup="$3" base="$4" got repo
  repo=$(mktemp -d)
  (
    cd "$repo"
    git init -q
    git config user.email t@example.com
    git config user.name t
    mkdir -p src docs
    seq 1 50 >src/a.rs
    seq 1 50 >docs/old.md
    git add -A
    git commit -q -m base
    eval "$setup"
    git add -A
    git commit -q -m change
  )
  got=$(cd "$repo" && bash "$SCRIPT" "$base" HEAD)
  rm -rf "$repo"
  if [ "$got" = "$want" ]; then
    PASS=$((PASS + 1)); echo "ok: $name"
  else
    FAIL=$((FAIL + 1)); echo "FAIL: $name (want $want, got $got)" >&2
  fi
}

check_git "code file renamed into docs forces the smokes (rename hides the source path)" false 'git mv src/a.rs docs/a.md' HEAD~1
check_git "docs-to-docs rename still skips the smokes" true 'git mv docs/old.md docs/new.md' HEAD~1
check_git "unresolvable base revision fails closed" false 'echo x >docs/old.md' deadbeefdeadbeefdeadbeefdeadbeefdeadbeef

echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
