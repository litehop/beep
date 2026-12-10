#!/usr/bin/env bash
# Copies the object and loader to the VM work dir. Run on the VM:
#   sudo ./z0jp-loader z0jp-ebpf.o veth1 veth0
set -euo pipefail
cd "$(dirname "$0")"
DST=${1:-beep-smoke:/home/lima.guest/work/a357fcdda15b7a9e7}
cargo zigbuild --release --manifest-path loader/Cargo.toml --bin z0jp-loader --target aarch64-unknown-linux-gnu
limactl copy loader/target/aarch64-unknown-linux-gnu/release/z0jp-loader "$DST/z0jp-loader"
limactl copy z0jp-ebpf.o "$DST/z0jp-ebpf.o"
