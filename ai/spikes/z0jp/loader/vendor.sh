#!/usr/bin/env bash
# Recreates loader/vendor (gitignored) from the cargo registry plus
# ../aya-syscall.patch, a hack that makes aya load `syscall` sections as
# BPF_PROG_TYPE_SYSCALL (sleepable) by reusing the SocketFilter program kind.
set -euo pipefail
cd "$(dirname "$0")"
cargo fetch --manifest-path Cargo.toml >/dev/null 2>&1 || true
REG=$(ls -d ~/.cargo/registry/src/*/ | head -1)
rm -rf vendor
mkdir vendor
cp -R "$REG/aya-0.16.0" "$REG/aya-obj-0.6.0" vendor/
patch -p0 -d vendor <../aya-syscall.patch
