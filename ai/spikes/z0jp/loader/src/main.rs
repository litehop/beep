use std::os::fd::{AsFd, AsRawFd};

use anyhow::{bail, Context as _};
use aya::{
    maps::Array,
    programs::{tc, SchedClassifier, SocketFilter, TcAttachType},
    Ebpf,
};

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Res {
    rc: i32,
    ctx_null: u32,
    out: [u8; 16],
}
// SAFETY: plain-old-data mirror of the eBPF `Result`.
unsafe impl aya::Pod for Res {}

// FIPS-197 appendix C.1.
const KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const PLAIN: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const CIPHER: [u8; 16] = [
    0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
];

fn frame() -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[..6].copy_from_slice(&[0xff; 6]);
    f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    f[12..14].copy_from_slice(&[0x08, 0x00]);
    f[42..58].copy_from_slice(&CIPHER);
    f
}

fn ifindex(name: &str) -> anyhow::Result<u32> {
    let c = std::ffi::CString::new(name)?;
    // SAFETY: c is a valid NUL-terminated string.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    anyhow::ensure!(i != 0, "no such iface {name}");
    Ok(i)
}

/// BPF_PROG_TEST_RUN. Returns (retval, duration_ns).
fn test_run(
    prog_fd: i32,
    data_in: &[u8],
    ctx_in: &mut [u8],
    repeat: u32,
) -> std::io::Result<(u32, u32)> {
    let mut attr = [0u64; 16];
    let p = attr.as_mut_ptr().cast::<u8>();
    let mut out = vec![0u8; data_in.len() + 256];
    // SAFETY: attr is 128 zeroed bytes; offsets follow union bpf_attr.test.
    unsafe {
        (p as *mut u32).write(prog_fd as u32);
        // Syscall progs reject data_in/data_out/repeat; only ctx_in is allowed.
        if !data_in.is_empty() {
            (p.add(8) as *mut u32).write(data_in.len() as u32);
            (p.add(12) as *mut u32).write(out.len() as u32);
            (p.add(16) as *mut u64).write(data_in.as_ptr() as u64);
            (p.add(24) as *mut u64).write(out.as_mut_ptr() as u64);
            (p.add(32) as *mut u32).write(repeat);
        }
        if !ctx_in.is_empty() {
            (p.add(40) as *mut u32).write(ctx_in.len() as u32);
            (p.add(48) as *mut u64).write(ctx_in.as_ptr() as u64);
        }
        let r = libc::syscall(libc::SYS_bpf, 10, p, 128);
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(((p.add(4) as *const u32).read(), (p.add(36) as *const u32).read()))
    }
}

fn send_frame(tx: &str, f: &[u8]) -> anyhow::Result<()> {
    let idx = ifindex(tx)?;
    // SAFETY: plain libc calls with valid pointers.
    unsafe {
        let s = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
        anyhow::ensure!(s >= 0, "socket: {}", std::io::Error::last_os_error());
        let mut sll: libc::sockaddr_ll = std::mem::zeroed();
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_ifindex = idx as i32;
        let n = libc::sendto(
            s,
            f.as_ptr().cast(),
            f.len(),
            0,
            (&raw const sll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as u32,
        );
        libc::close(s);
        anyhow::ensure!(n >= 0, "sendto: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let mut a = std::env::args().skip(1);
    let obj = a.next().context("usage: z0jp-loader <obj> <rx> <tx>")?;
    let rx = a.next().context("rx iface")?;
    let tx = a.next().context("tx iface")?;
    let mut ebpf = Ebpf::load(&std::fs::read(&obj)?).context("Ebpf::load")?;

    // 1. syscall prog creates the ctx and stashes it as a kptr.
    let sys: &mut SocketFilter = ebpf.program_mut("create_ctx").context("no create_ctx")?.try_into()?;
    sys.load().context("syscall prog load")?;
    let sys_fd = sys.fd()?.as_fd().as_raw_fd();
    // The kernel copies ctx back to ctx_in after the run, so it must be writable.
    let mut key = KEY;
    let (rv, _) = test_run(sys_fd, &[], &mut key, 1).context("PROG_TEST_RUN create_ctx")?;
    println!("create_ctx retval={rv}");
    if rv != 0 {
        bail!("create_ctx returned {}", rv as i32);
    }

    // 2. tc prog on the veth.
    let rx_idx = ifindex(&rx)?;
    let _ = tc::qdisc_add_clsact(rx_idx);
    let prog: &mut SchedClassifier = ebpf.program_mut("decrypt_cid").context("no decrypt_cid")?.try_into()?;
    prog.load().context("tc load")?;
    prog.attach(rx_idx, TcAttachType::Ingress).context("tc attach")?;
    let tc_fd = prog.fd()?.as_fd().as_raw_fd();

    // 3. packet in, plaintext out.
    send_frame(&tx, &frame())?;
    std::thread::sleep(std::time::Duration::from_millis(200));
    let res: Array<_, Res> = Array::try_from(ebpf.map("RESULT").context("no RESULT")?)?;
    let r = res.get(&0, 0)?;
    println!("veth result: {r:02x?}");
    anyhow::ensure!(r.rc == 0 && r.ctx_null == 0, "decrypt failed: {r:?}");
    anyhow::ensure!(r.out == PLAIN, "plaintext mismatch (FIPS-197 C.1)");
    println!("OK: veth path decrypts FIPS-197 C.1 ciphertext to expected plaintext");

    // 4. per-packet cost via BPF_PROG_TEST_RUN repeat.
    for _ in 0..3 {
        let (rv, ns) = test_run(tc_fd, &frame(), &mut [], 1_000_000)?;
        println!("tc test_run retval={rv} avg_ns_per_run={ns}");
    }
    Ok(())
}
