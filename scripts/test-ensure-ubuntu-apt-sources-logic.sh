#!/usr/bin/env bash
# Runs the REAL scripts/ensure-ubuntu-apt-sources.sh against fake apt dirs.
# Without the restore, a runner whose apt sources lack the Ubuntu archive
# cannot resolve qemu/virtme-ng/socat and kernel-smoke fails on every retry;
# without the no-op case, healthy runners would get duplicate sources.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$REPO/scripts/ensure-ubuntu-apt-sources.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

PASS=0
FAIL=0
assert() {
  if [ "$2" = ok ]; then PASS=$((PASS + 1)); echo "ok: $1"; else FAIL=$((FAIL + 1)); echo "FAIL: $1" >&2; fi
}

echo 'VERSION_CODENAME=resolute' > "$tmp/os-release"
: > "$tmp/keyring.gpg"

run() { # run <aptdir> [keyring]
  APT_DIR="$1" OS_RELEASE="$tmp/os-release" KEYRING="${2:-$tmp/keyring.gpg}" "$SCRIPT" 2>&1
}

# Missing: only a Microsoft source.
a="$tmp/missing"
mkdir -p "$a/sources.list.d"
echo 'deb https://packages.microsoft.com/ubuntu/26.04/prod resolute main' > "$a/sources.list.d/microsoft-prod.list"
out=$(run "$a")
f="$a/sources.list.d/ubuntu.sources"
[ -f "$f" ] && grep -q 'URIs: http://azure.archive.ubuntu.com/ubuntu/' "$f" \
  && grep -q 'Suites: resolute resolute-updates resolute-backports' "$f" \
  && grep -q 'Suites: resolute-security' "$f" \
  && grep -q 'Components: main universe' "$f" \
  && grep -q "Signed-By: $tmp/keyring.gpg" "$f" \
  && assert "missing archive: deb822 ubuntu.sources written with codename, universe, signed-by" ok \
  || assert "missing archive: deb822 ubuntu.sources written with codename, universe, signed-by" no
grep -q 'restored missing Ubuntu apt sources' <<<"$out" \
  && assert "missing archive: log says sources were restored" ok \
  || assert "missing archive: log says sources were restored" no

# Missing and no keyring: must fail, never fall back to trusted=yes.
a="$tmp/nokey"
mkdir -p "$a"
if run "$a" "$tmp/absent.gpg" >/dev/null; then rc=0; else rc=$?; fi
{ [ "$rc" -ne 0 ] && [ ! -e "$a/sources.list.d/ubuntu.sources" ]; } \
  && assert "missing keyring: fails without writing unsigned sources" ok \
  || assert "missing keyring: fails without writing unsigned sources" no

# Present (legacy sources.list): untouched.
a="$tmp/present"
mkdir -p "$a"
echo 'deb http://azure.archive.ubuntu.com/ubuntu resolute main universe' > "$a/sources.list"
out=$(run "$a")
{ [ ! -e "$a/sources.list.d/ubuntu.sources" ] && ! grep -q "'universe' component" <<<"$out"; } \
  && assert "present archive with universe: no-op" ok \
  || assert "present archive with universe: no-op" no

# Present without universe: reported, not modified.
a="$tmp/nouniverse"
mkdir -p "$a/sources.list.d"
printf 'Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: resolute\nComponents: main\n' > "$a/sources.list.d/ubuntu.sources"
before=$(cat "$a/sources.list.d/ubuntu.sources")
out=$(run "$a")
{ grep -q "'universe' component is not enabled" <<<"$out" && [ "$before" = "$(cat "$a/sources.list.d/ubuntu.sources")" ]; } \
  && assert "present archive lacking universe: reported, file unchanged" ok \
  || assert "present archive lacking universe: reported, file unchanged" no

# Only commented-out archive lines (one-line and deb822): apt ignores them, so
# the restore must still run or universe packages stay unresolvable.
a="$tmp/commented"
mkdir -p "$a/sources.list.d"
echo '# deb http://archive.ubuntu.com/ubuntu resolute main universe' > "$a/sources.list"
printf '# URIs: http://azure.archive.ubuntu.com/ubuntu/\n  # Components: main universe\n' > "$a/sources.list.d/old.sources"
out=$(run "$a")
{ [ -f "$a/sources.list.d/ubuntu.sources" ] && grep -q 'restored missing Ubuntu apt sources' <<<"$out"; } \
  && assert "commented-out archive lines only: treated as missing, sources restored" ok \
  || assert "commented-out archive lines only: treated as missing, sources restored" no

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
