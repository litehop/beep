//! Post-link BTF patcher: Rust/bpf-linker cannot emit `btf_type_tag("kptr")`
//! or extern kfunc FUNC/DATASEC(.ksyms) entries, so this appends them.
//! Usage: btfpatch <in.btf> <out.btf>

use std::env;
use std::fs;

const HDR: usize = 24;

struct Rec {
    off: usize,
    kind: u32,
    name_off: u32,
}

fn u32at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn extra(kind: u32, vlen: u32) -> usize {
    match kind {
        1 | 14 | 17 => 4,
        3 => 12,
        4 | 5 | 15 | 19 => vlen as usize * 12,
        6 | 13 => vlen as usize * 8,
        _ => 0,
    }
}

struct Out {
    types: Vec<u8>,
    strings: Vec<u8>,
    next_id: u32,
    str_base: u32,
}

impl Out {
    fn s(&mut self, s: &str) -> u32 {
        let o = self.str_base + self.strings.len() as u32;
        self.strings.extend_from_slice(s.as_bytes());
        self.strings.push(0);
        o
    }
    fn raw(&mut self, name_off: u32, info: u32, st: u32, extra: &[u32]) -> u32 {
        for w in [name_off, info, st].iter().chain(extra) {
            self.types.extend_from_slice(&w.to_le_bytes());
        }
        let id = self.next_id;
        self.next_id += 1;
        id
    }
    fn int(&mut self, name: &str, bits: u32, signed: bool) -> u32 {
        let n = self.s(name);
        self.raw(n, 1 << 24, bits / 8, &[(u32::from(signed)) << 24 | bits])
    }
    // aya's extern signature check requires kind equality with the kernel's
    // STRUCT (a FWD does not match), so emit empty STRUCTs.
    fn fwd(&mut self, name: &str) -> u32 {
        let n = self.s(name);
        self.raw(n, 4 << 24, 0, &[])
    }
    fn ptr(&mut self, to: u32) -> u32 {
        self.raw(0, 2 << 24, to, &[])
    }
    fn konst(&mut self, to: u32) -> u32 {
        self.raw(0, 10 << 24, to, &[])
    }
    fn proto(&mut self, ret: u32, params: &[u32]) -> u32 {
        let mut ex = vec![];
        for (i, p) in params.iter().enumerate() {
            let n = self.s(&format!("a{i}"));
            ex.push(n);
            ex.push(*p);
        }
        self.raw(0, 13 << 24 | params.len() as u32, ret, &ex)
    }
    fn extern_func(&mut self, name: &str, proto: u32) -> u32 {
        let n = self.s(name);
        self.raw(n, 12 << 24 | 2, proto, &[])
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut b = fs::read(&args[1]).unwrap();
    assert_eq!(u32at(&b, 0) & 0xffff, 0xeb9f);
    let type_off = HDR + u32at(&b, 8) as usize;
    let type_len = u32at(&b, 12) as usize;
    let str_off = HDR + u32at(&b, 16) as usize;
    let str_len = u32at(&b, 20) as usize;
    assert_eq!(type_off + type_len, str_off);
    let strtab = b[str_off..str_off + str_len].to_vec();
    let name = |o: u32| -> &str {
        let s = &strtab[o as usize..];
        std::str::from_utf8(&s[..s.iter().position(|c| *c == 0).unwrap()]).unwrap()
    };

    let mut recs = vec![];
    let mut o = type_off;
    while o < type_off + type_len {
        let info = u32at(&b, o + 4);
        let (kind, vlen) = ((info >> 24) & 0x1f, info & 0xffff);
        recs.push(Rec {
            off: o,
            kind,
            name_off: u32at(&b, o),
        });
        o += 12 + extra(kind, vlen);
    }
    let id_of = |kind: u32, n: &str| -> u32 {
        recs.iter()
            .position(|r| r.kind == kind && name(r.name_off) == n)
            .unwrap_or_else(|| panic!("type {n} (kind {kind}) not found")) as u32
            + 1
    };

    let slot = id_of(4, "CtxSlot");
    let member_ty = u32at(&b, recs[slot as usize - 1].off + 12 + 4);
    let ptr_rec = &recs[member_ty as usize - 1];
    assert_eq!(ptr_rec.kind, 2, "CtxSlot.ctx is not a pointer");
    let ctx_id = u32at(&b, ptr_rec.off + 8);
    let ctx_rec = &recs[ctx_id as usize - 1];
    assert_eq!(name(ctx_rec.name_off), "bpf_crypto_ctx");
    let ptr_off = ptr_rec.off;
    if ctx_rec.kind == 7 {
        b[ctx_rec.off + 7] = 4; // FWD -> STRUCT (size 0, no members)
    }
    let skb = id_of(4, "__sk_buff");

    let mut out = Out {
        types: vec![],
        strings: vec![],
        next_id: recs.len() as u32 + 1,
        str_base: str_len as u32,
    };

    let kptr_n = out.s("kptr");
    let tag = out.raw(kptr_n, 18 << 24, ctx_id, &[]);
    b[ptr_off + 8..ptr_off + 12].copy_from_slice(&tag.to_le_bytes());

    let i32t = out.int("int", 32, true);
    let u32t = out.int("unsigned int", 32, false);
    let u64t = out.int("unsigned long long", 64, false);
    let params_fwd = out.fwd("bpf_crypto_params");
    let dynptr_fwd = out.fwd("bpf_dynptr");
    let p_ctx = out.ptr(ctx_id);
    let p_i32 = out.ptr(i32t);
    let p_skb = out.ptr(skb);
    let c_params = out.konst(params_fwd);
    let p_params = out.ptr(c_params);
    let c_dyn = out.konst(dynptr_fwd);
    let p_cdyn = out.ptr(c_dyn);
    let p_dyn = out.ptr(dynptr_fwd);

    let defs: [(&str, u32, Vec<u32>); 7] = [
        ("bpf_crypto_ctx_create", p_ctx, vec![p_params, u32t, p_i32]),
        ("bpf_crypto_ctx_release", 0, vec![p_ctx]),
        (
            "bpf_crypto_decrypt",
            i32t,
            vec![p_ctx, p_cdyn, p_cdyn, p_cdyn],
        ),
        ("bpf_dynptr_from_skb", i32t, vec![p_skb, u64t, p_dyn]),
        ("bpf_dynptr_adjust", i32t, vec![p_cdyn, u32t, u32t]),
        ("bpf_rcu_read_lock", 0, vec![]),
        ("bpf_rcu_read_unlock", 0, vec![]),
    ];
    let mut order = vec![];
    for (n, ret, ps) in &defs {
        let pr = out.proto(*ret, ps);
        order.push(out.extern_func(n, pr));
    }
    let ksyms = out.s(".ksyms");
    let ex: Vec<u32> = order.iter().flat_map(|f| [*f, 0, 0]).collect();
    out.raw(ksyms, 15 << 24 | order.len() as u32, 0, &ex);

    let mut res = b[..HDR].to_vec();
    let new_type_len = (type_len + out.types.len()) as u32;
    res[12..16].copy_from_slice(&new_type_len.to_le_bytes());
    res[16..20].copy_from_slice(&new_type_len.to_le_bytes());
    res[20..24].copy_from_slice(&((str_len + out.strings.len()) as u32).to_le_bytes());
    res.extend_from_slice(&b[type_off..type_off + type_len]);
    res.extend_from_slice(&out.types);
    res.extend_from_slice(&strtab);
    res.extend_from_slice(&out.strings);
    fs::write(&args[2], res).unwrap();
}
