#!/usr/bin/env bash
# Builds the spike eBPF object and patches its BTF. --export keeps bpf-linker
# from internalizing (and dead-arg-eliminating) the undefined kfunc
# declarations; btfpatch adds the kptr type tag and extern kfunc BTF that
# Rust cannot emit.
set -euo pipefail
cd "$(dirname "$0")"
KFUNCS=bpf_crypto_ctx_create,bpf_crypto_ctx_release,bpf_crypto_decrypt,bpf_dynptr_from_skb,bpf_dynptr_adjust,bpf_rcu_read_lock,bpf_rcu_read_unlock
cargo build --release --manifest-path ebpf/Cargo.toml \
  --target bpfel-unknown-none -Z build-std=core \
  --config "build.rustflags=[\"--cfg=bpf_target_arch=\\\"aarch64\\\"\",\"-Cdebuginfo=2\",\"-Clink-arg=--btf\",\"-Clink-arg=--export=${KFUNCS}\"]" \
  --config 'target.bpfel-unknown-none.linker="bpf-linker"'

OBJCOPY=$(ls -d "$(rustc --print sysroot)"/lib/rustlib/*/bin | head -1)/llvm-objcopy
TMP=$(mktemp -d)
rustc -O --edition 2021 loader/src/bin/btfpatch.rs -o "$TMP/btfpatch"
cp ebpf/target/bpfel-unknown-none/release/z0jp-ebpf z0jp-ebpf.o
"$OBJCOPY" --strip-debug --remove-section=.rel.BTF --remove-section=.rel.BTF.ext \
  --dump-section=.BTF="$TMP/in.btf" z0jp-ebpf.o
"$TMP/btfpatch" "$TMP/in.btf" "$TMP/out.btf"
"$OBJCOPY" --update-section=.BTF="$TMP/out.btf" z0jp-ebpf.o
rm -rf "$TMP"
