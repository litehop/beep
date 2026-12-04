#!/usr/bin/env bash
# Prints only the sha256 hex of the given files or of stdin; sha256sum on
# Linux, shasum on macOS.
set -euo pipefail

if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
"${sum[@]}" "$@" | cut -d' ' -f1
