# aya BPF crypto kfunc spike (AES-128-ECB decrypt from tc)

Bead: beep-z0jp

**Verdict: yes-with-workaround.** On Debian 13 / kernel 6.12.118 (arm64,
`beep-smoke`) a Rust/aya prototype creates a `skcipher`/`ecb(aes)` crypto ctx
in a `syscall` program, stores it as a kptr in a map, and a tc program
decrypts the FIPS-197 C.1 ciphertext received on a veth to the expected
plaintext. The kernel side needs no workaround; aya 0.16.0 + aya-ebpf 0.3.0 +
bpf-linker need three workarounds, none of them in the dataplane logic.

## Versions

- aya 0.16.0, aya-obj 0.6.0, aya-ebpf 0.3.0 (from `Cargo.lock`), nightly
  2026-12-07 (repo pin), `bpf-linker` from `~/.cargo/bin`.
- VM kernel `6.12.118+deb13-cloud-arm64`; `/boot/config-*` has
  `CONFIG_CRYPTO_ECB=y`, `CONFIG_CRYPTO_AES=y`, `CONFIG_BPF_SYSCALL=y`,
  `CONFIG_DEBUG_INFO_BTF=y`. Kernel BTF contains `bpf_crypto_ctx_create`,
  `bpf_crypto_ctx_release` and the other kfuncs.

## What worked (verified on the VM)

Run output (`z0jp-loader z0jp-ebpf.o veth1 veth0`):

```
create_ctx retval=0
veth result: Res { rc: 00, ctx_null: 00, out: [00, 11, 22, ... ee, ff] }
OK: veth path decrypts FIPS-197 C.1 ciphertext to expected plaintext
tc test_run retval=2 avg_ns_per_run=42   (also 41, 41)
```

- `SEC("syscall")` prog: `bpf_crypto_ctx_create` (params
  `{type="skcipher", algo="ecb(aes)", key_len=16}`, key passed via
  `ctx_in`), then `bpf_kptr_xchg` into an array-map value. Verifier accepted.
  `bpf_kptr_xchg` and `bpf_dynptr_from_mem` are already in
  `aya_ebpf::helpers::generated`.
- tc prog: `bpf_dynptr_from_skb` + `bpf_dynptr_adjust(42, 58)` for the 16-byte
  payload, `bpf_dynptr_from_mem` over the result map for the output,
  `bpf_rcu_read_lock` / kptr load / `bpf_crypto_decrypt` /
  `bpf_rcu_read_unlock`. Verifier accepted. I did not test whether the RCU
  lock is required (copied from the selftest pattern).
- Userspace: aya loads kfunc externs (`.ksyms`, resolved against kernel BTF
  with signature checking) and a kptr map from the BTF-defined `.maps`
  section. `BPF_PROG_TEST_RUN` on the syscall prog, then a raw `AF_PACKET`
  frame into `veth0`, tc ingress on `veth1`, result read from the map.
- Rough cost: ~41-42 ns per tc run (dynptr setup + AES-128 block decrypt +
  map lookups) via `BPF_PROG_TEST_RUN` with 1M repeats, 1 vCPU arm64 VM.
  Single sample set, no baseline, not a benchmark; x86 untested.

## What failed and the workaround for each

1. **bpf-linker drops kfunc call arguments.** Plain `extern "C" { fn
   bpf_crypto_ctx_create(...); }` compiles, but the linked object has
   `call -1` with no argument setup: bpf-linker internalizes the undefined
   declaration and LLVM dead-arg elimination rewrites it
   (`tail call fastcc ptr @bpf_crypto_ctx_create()` in the linked IR, no
   error or warning). Workaround: `-Clink-arg=--export=<kfunc>,...` for every
   kfunc (`build-ebpf.sh`).
2. **Rust cannot emit the BTF that kfuncs and kptrs need.** The object has no
   extern `FUNC` entries, no `.ksyms` `DATASEC`, and no `btf_type_tag("kptr")`
   (rustc has no `__kptr` equivalent); `bpf_crypto_ctx` also comes out as a
   `FWD`. Workaround: a ~190-line std-only post-link patcher
   (`loader/src/bin/btfpatch.rs`) appends the `TYPE_TAG kptr`, extern
   `FUNC`/`FUNC_PROTO` for the 7 kfuncs and the `.ksyms` `DATASEC`, via
   `llvm-objcopy --dump-section/--update-section .BTF`. It also had to emit
   empty `STRUCT`s (not `FWD`) for kernel structs, because aya's
   `types_are_compatible` requires kind equality; the first attempt failed
   with `kernel function 'bpf_crypto_ctx_create' has incompatible signature`.
   Legacy `#[map]` maps carry no BTF value type, so kptr fields need the
   `aya_ebpf::btf_maps` + `#[btf_map]` variants.
3. **aya has no `syscall` program type.** `Ebpf::load` fails with
   `error parsing BPF object: invalid program section 'syscall'`
   (documented as unsupported in `aya-obj`'s `ProgramSection` docs).
   Workaround for the spike: a 2-line patch (`aya-syscall.patch`) that maps
   the section onto the `SocketFilter` kind and loads it as
   `BPF_PROG_TYPE_SYSCALL` with `BPF_F_SLEEPABLE`. A real fix is a new
   `Program::Syscall` variant (about a dozen match sites in
   `aya/src/programs/mod.rs` plus `bpf.rs`, `aya-obj`) and a `test_run`
   helper; aya has no `BPF_PROG_TEST_RUN` API, so the loader uses raw
   `bpf(2)`.

Smaller gotchas hit: syscall-prog `BPF_PROG_TEST_RUN` rejects
`data_in/data_out/repeat` (EINVAL) and copies `ctx_in` back, so it must be
writable (EFAULT otherwise); skb test-run rejects a non-null `ctx_in` with
size 0 (EINVAL); aya 0.16 `attach`/`qdisc_add_clsact` take an ifindex or
`CStr`, not `&str`.

## What this means for the floor raise

The kernel and aya's runtime path (kfunc resolution, kptr map creation, tc and
syscall verification) work on 6.12. The cost is build-system machinery:
export list for kfuncs, a BTF patcher (or upstream aya/bpf-linker support for
extern kfunc BTF and `__kptr`), and either an aya fork/patch or an upstream
`syscall` program type. A C/libbpf control build was not needed. Not covered:
x86_64, the CVE reference in beep-26zl (unverified there, not checked here),
kernel 6.10/6.11 behaviour, concurrent ctx replacement under load, and
non-linear skbs (the dynptr path used a linear test frame).

## Reproduce

Code is under `ai/spikes/z0jp/` (throwaway, not a workspace member):
`loader/vendor.sh` (vendor + patch aya), `build-ebpf.sh`, `deploy.sh`, then on
the VM create `veth0`/`veth1` and run `sudo ./z0jp-loader z0jp-ebpf.o veth1
veth0`.
