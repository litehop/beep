#!/usr/bin/env bash
# Some ubuntu-latest runners ship apt sources with only packages.microsoft.com,
# so `apt-get update` succeeds but universe packages are unresolvable and no
# retry can fix it. Restore the Ubuntu archive when none is configured. Run as
# root before `apt-get update`.
#
# Overridable for tests: APT_DIR, OS_RELEASE, KEYRING.
set -euo pipefail

APT_DIR=${APT_DIR:-/etc/apt}
OS_RELEASE=${OS_RELEASE:-/etc/os-release}
KEYRING=${KEYRING:-/usr/share/keyrings/ubuntu-archive-keyring.gpg}

shopt -s nullglob
files=("$APT_DIR/sources.list" "$APT_DIR"/sources.list.d/*)
existing=()
for f in "${files[@]}"; do [ -f "$f" ] && existing+=("$f"); done

active=""
[ "${#existing[@]}" -gt 0 ] && active=$(grep -hvE '^[[:space:]]*#' "${existing[@]}" || true)

archive_re='(archive|azure\.archive|security|ports)\.ubuntu\.com'
if grep -qE "$archive_re" <<<"$active"; then
  if ! grep -qE '^(Components:.*\buniverse\b|deb .*\buniverse\b)' <<<"$active"; then
    echo "apt sources: Ubuntu archive present but 'universe' component is not enabled" >&2
  fi
  exit 0
fi

[ -r "$KEYRING" ] || { echo "FAIL: no Ubuntu archive in apt sources and keyring $KEYRING is missing" >&2; exit 1; }
codename=$(. "$OS_RELEASE" && echo "${VERSION_CODENAME:-}")
[ -n "$codename" ] || { echo "FAIL: VERSION_CODENAME not set in $OS_RELEASE" >&2; exit 1; }

mkdir -p "$APT_DIR/sources.list.d"
cat > "$APT_DIR/sources.list.d/ubuntu.sources" <<EOF
Types: deb
URIs: http://azure.archive.ubuntu.com/ubuntu/
Suites: $codename $codename-updates $codename-backports
Components: main universe restricted multiverse
Signed-By: $KEYRING

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: $codename-security
Components: main universe restricted multiverse
Signed-By: $KEYRING
EOF
echo "restored missing Ubuntu apt sources ($codename) in $APT_DIR/sources.list.d/ubuntu.sources"
