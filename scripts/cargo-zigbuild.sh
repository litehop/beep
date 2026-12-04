#!/usr/bin/env bash
# `cargo zigbuild "$@"` with scripts/zig-shim first on PATH. The toolchain
# comes from rust-toolchain.toml (run from inside the repo). On success prints
# `RC-BUILD: <HEAD sha> <sha256 of the built binary>` so scripts/release-verify.sh
# can tie the binary a rig deploys to the commit under test. The binary is
# beep-controller with `-p beep-controller`, else beep, under
# target/<--target without a glibc suffix>/{release,debug}.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATH="$SCRIPT_DIR/zig-shim:$PATH" cargo zigbuild "$@"

bin=beep triple="" profile=debug
prev=""
for arg in "$@"; do
  case "$prev" in
    -p | --package) [ "$arg" != beep-controller ] || bin=beep-controller ;;
    --target) triple="${arg%%.*}" ;;
  esac
  [ "$arg" != --release ] || profile=release
  prev="$arg"
done
artifact="$SCRIPT_DIR/../target/${triple:+$triple/}$profile/$bin"
[ -f "$artifact" ] || { echo "FAIL: build did not produce $artifact" >&2; exit 1; }
echo "RC-BUILD: $(git -C "$SCRIPT_DIR" rev-parse HEAD) $("$SCRIPT_DIR/rc-sha256.sh" "$artifact")"
