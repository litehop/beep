#!/usr/bin/env bash
# `cargo zigbuild "$@"` with scripts/zig-shim first on PATH. The toolchain
# comes from rust-toolchain.toml (run from inside the repo). On success prints
# `RC-BUILD: <HEAD sha>` so scripts/release-verify.sh can tie the binary a rig
# deploys to the commit under test.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PATH="$SCRIPT_DIR/zig-shim:$PATH" cargo zigbuild "$@"
echo "RC-BUILD: $(git -C "$SCRIPT_DIR" rev-parse HEAD)"
