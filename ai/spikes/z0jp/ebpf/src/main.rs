#![no_std]
#![no_main]
#![allow(non_camel_case_types, clippy::missing_safety_doc)]

use core::ffi::c_void;

use aya_ebpf::{
    bindings::{__sk_buff, bpf_dynptr, TC_ACT_OK, TC_ACT_SHOT},
    helpers::generated::{bpf_dynptr_from_mem, bpf_kptr_xchg},
    btf_maps::Array,
    macros::{btf_map, classifier},
    programs::TcContext,
};

/// Opaque kernel type; the name must match vmlinux BTF `struct bpf_crypto_ctx`.
#[repr(C)]
pub struct bpf_crypto_ctx {
    _p: [u8; 0],
}

#[repr(C)]
pub struct bpf_crypto_params {
    type_: [u8; 14],
    reserved: [u8; 2],
    algo: [u8; 128],
    key: [u8; 256],
    key_len: u32,
    authsize: u32,
}

/// Map value holding the kptr. Needs `__kptr` (btf_type_tag "kptr") on `ctx`;
/// Rust cannot emit that, the loader crate patches it into .BTF post-link.
#[repr(C)]
pub struct CtxSlot {
    pub ctx: *mut bpf_crypto_ctx,
}

#[repr(C)]
pub struct CreateIn {
    pub key: [u8; 16],
}

#[repr(C)]
pub struct Result {
    pub rc: i32,
    pub ctx_null: u32,
    pub out: [u8; 16],
}

#[btf_map]
static SLOT: Array<CtxSlot, 1, 0> = Array::new();

#[btf_map]
static RESULT: Array<Result, 1, 0> = Array::new();

extern "C" {
    fn bpf_crypto_ctx_create(
        params: *const bpf_crypto_params,
        params__sz: u32,
        err: *mut i32,
    ) -> *mut bpf_crypto_ctx;
    fn bpf_crypto_ctx_release(ctx: *mut bpf_crypto_ctx);
    fn bpf_crypto_decrypt(
        ctx: *mut bpf_crypto_ctx,
        src: *const bpf_dynptr,
        dst: *const bpf_dynptr,
        siv: *const bpf_dynptr,
    ) -> i32;
    fn bpf_dynptr_from_skb(skb: *mut __sk_buff, flags: u64, ptr: *mut bpf_dynptr) -> i32;
    fn bpf_dynptr_adjust(ptr: *const bpf_dynptr, start: u32, end: u32) -> i32;
    fn bpf_rcu_read_lock();
    fn bpf_rcu_read_unlock();
}

#[no_mangle]
#[link_section = "syscall"]
pub extern "C" fn create_ctx(input: *mut CreateIn) -> i32 {
    let mut params = bpf_crypto_params {
        type_: [0; 14],
        reserved: [0; 2],
        algo: [0; 128],
        key: [0; 256],
        key_len: 16,
        authsize: 0,
    };
    params.type_[..8].copy_from_slice(b"skcipher");
    params.algo[..8].copy_from_slice(b"ecb(aes)");
    // SAFETY: input is the BPF_PROG_RUN ctx_in buffer, 16 bytes by contract.
    params.key[..16].copy_from_slice(unsafe { &(*input).key });

    let mut err: i32 = 0;
    // SAFETY: kfunc call; params/err are valid stack pointers.
    let c = unsafe {
        bpf_crypto_ctx_create(&params, core::mem::size_of::<bpf_crypto_params>() as u32, &mut err)
    };
    if c.is_null() {
        return if err != 0 { err } else { -1 };
    }
    let Some(slot) = SLOT.get_ptr_mut(0) else {
        // SAFETY: c is an acquired reference that must be released.
        unsafe { bpf_crypto_ctx_release(c) };
        return -2;
    };
    // SAFETY: slot is a valid map value; kptr_xchg transfers ownership.
    let old = unsafe { bpf_kptr_xchg(slot as *mut c_void, c as *mut c_void) } as *mut bpf_crypto_ctx;
    if !old.is_null() {
        // SAFETY: old was owned by the map; we now own it and must release.
        unsafe { bpf_crypto_ctx_release(old) };
    }
    0
}

const PAYLOAD_OFF: u32 = 42;

#[classifier]
pub fn decrypt_cid(ctx: TcContext) -> i32 {
    let skb = aya_ebpf::EbpfContext::as_ptr(&ctx) as *mut __sk_buff;
    let Some(slot) = SLOT.get_ptr_mut(0) else {
        return TC_ACT_OK as i32;
    };
    let Some(res) = RESULT.get_ptr_mut(0) else {
        return TC_ACT_OK as i32;
    };
    // SAFETY: map value pointers are valid; dynptr/kfunc calls follow the
    // selftest sequence.
    unsafe {
        let mut src: bpf_dynptr = core::mem::zeroed();
        let mut dst: bpf_dynptr = core::mem::zeroed();
        if bpf_dynptr_from_skb(skb, 0, &mut src) != 0 {
            (*res).rc = -100;
            return TC_ACT_SHOT as i32;
        }
        if bpf_dynptr_adjust(&src, PAYLOAD_OFF, PAYLOAD_OFF + 16) != 0 {
            (*res).rc = -101;
            return TC_ACT_SHOT as i32;
        }
        if bpf_dynptr_from_mem((*res).out.as_mut_ptr() as *mut c_void, 16, 0, &mut dst) != 0 {
            (*res).rc = -102;
            return TC_ACT_SHOT as i32;
        }
        bpf_rcu_read_lock();
        let c = (*slot).ctx;
        if c.is_null() {
            (*res).ctx_null = 1;
        } else {
            (*res).rc = bpf_crypto_decrypt(c, &src, &dst, core::ptr::null());
        }
        bpf_rcu_read_unlock();
    }
    TC_ACT_SHOT as i32
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

// SAFETY: map values are only touched from BPF context.
unsafe impl Sync for CtxSlot {}
