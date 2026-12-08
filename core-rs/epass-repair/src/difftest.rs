//! Differential `BPF_PROG_TEST_RUN` of program versions.
//!
//! Each version (original, ePass baseline, tuned) is loaded from a freshly
//! opened object, so it owns fresh maps in the same initial state, and is run on
//! the same fixed inputs one packet at a time. Return values, output packets and
//! the final contents of the maps are compared. Only program types for which
//! the kernel offers a test-run with a plain packet and without side effects on
//! the host are exercised (see [`supported`]); tracing, raw-tracepoint, syscall,
//! kprobe and similar programs are not run: their helpers act on the real system.

use std::os::fd::AsRawFd;

use epass_core::bpf::BpfInsn;
use libbpf_sys as bpf;

use crate::drive::{open, Config, Obj};

/// Program types run by the differential test.
pub fn supported(ptype: bpf::bpf_prog_type) -> bool {
    matches!(
        ptype,
        bpf::BPF_PROG_TYPE_SOCKET_FILTER
            | bpf::BPF_PROG_TYPE_SCHED_CLS
            | bpf::BPF_PROG_TYPE_SCHED_ACT
            | bpf::BPF_PROG_TYPE_XDP
            | bpf::BPF_PROG_TYPE_CGROUP_SKB
            | bpf::BPF_PROG_TYPE_LWT_IN
            | bpf::BPF_PROG_TYPE_LWT_OUT
            | bpf::BPF_PROG_TYPE_LWT_XMIT
            | bpf::BPF_PROG_TYPE_LWT_SEG6LOCAL
            | bpf::BPF_PROG_TYPE_FLOW_DISSECTOR
    )
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn fill(&mut self, b: &mut [u8]) {
        for x in b.iter_mut() {
            *x = self.next() as u8;
        }
    }
}

fn eth(proto: u16) -> Vec<u8> {
    let mut v = vec![0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x02];
    v.extend_from_slice(&proto.to_be_bytes());
    v
}

fn ipv4(proto: u8, payload: usize, r: &mut Rng) -> Vec<u8> {
    let mut v = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, proto, 0, 0];
    v.extend_from_slice(&[10, 0, (r.next() % 4) as u8, 1]);
    v.extend_from_slice(&[10, 0, (r.next() % 4) as u8, 2]);
    let tot = (20 + payload) as u16;
    v[2..4].copy_from_slice(&tot.to_be_bytes());
    v
}

fn l4(proto: u8, r: &mut Rng, pad: usize) -> Vec<u8> {
    let mut v = Vec::new();
    match proto {
        6 => {
            v.extend_from_slice(&((1024 + r.next() % 4000) as u16).to_be_bytes());
            v.extend_from_slice(&[[80u8, 0], [0x01, 0xbb], [0x1f, 0x90], [0, 22]][(r.next() % 4) as usize]);
            v.extend_from_slice(&[0; 8]);
            v.push(0x50);
            v.push([0x02, 0x10, 0x18, 0x01, 0x04][(r.next() % 5) as usize]);
            v.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        }
        17 => {
            v.extend_from_slice(&((1024 + r.next() % 4000) as u16).to_be_bytes());
            v.extend_from_slice(&[[0u8, 53], [0, 67], [0x13, 0xc4], [0, 123]][(r.next() % 4) as usize]);
            v.extend_from_slice(&((8 + pad) as u16).to_be_bytes());
            v.extend_from_slice(&[0, 0]);
        }
        _ => v.extend_from_slice(&[8, 0, 0, 0, 0, 0, 0, 1]),
    }
    let mut p = vec![0u8; pad];
    r.fill(&mut p);
    v.extend_from_slice(&p);
    v
}

/// The fixed input set: structured IPv4/IPv6 packets of several sizes, then random bytes.
pub fn inputs() -> Vec<Vec<u8>> {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::new();
    for round in 0..3 {
        for &proto in &[6u8, 17, 1] {
            for &pad in &[0usize, 20, 200] {
                let hdr = match proto {
                    6 => 20,
                    17 => 8,
                    _ => 8,
                };
                let mut pkt = eth(0x0800);
                pkt.extend(ipv4(proto, hdr + pad, &mut r));
                pkt.extend(l4(proto, &mut r, pad));
                if round == 1 && pkt.len() > 40 {
                    let k = (r.next() as usize) % pkt.len();
                    pkt[k] ^= 0xff;
                }
                out.push(pkt);
            }
        }
    }
    for &proto in &[6u8, 17] {
        let mut pkt = eth(0x86dd);
        let mut ip6 = vec![0x60, 0, 0, 0, 0, 40, proto, 64];
        ip6.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip6.extend_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt.extend(ip6);
        pkt.extend(l4(proto, &mut r, 40));
        out.push(pkt);
    }
    let mut arp = eth(0x0806);
    arp.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    arp.extend_from_slice(&[0x02, 0, 0, 0, 0, 1, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2]);
    out.push(arp);
    for k in 0..12 {
        let len = [14usize, 15, 34, 54, 60, 64, 100, 256, 512, 1000, 1400, 1514][k];
        let mut p = vec![0u8; len];
        r.fill(&mut p);
        // Keep an IP-ish ethertype half of the time so some random packets get parsed.
        if k % 2 == 0 && len >= 14 {
            p[12] = 0x08;
            p[13] = 0x00;
            if len >= 15 {
                p[14] = 0x45;
            }
        }
        out.push(p);
    }
    out
}

/// What one version did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Behaviour {
    /// (retval or -errno, FNV of the output packet) per input.
    pub runs: Vec<(i64, u64)>,
    /// FNV of the dumped map contents.
    pub maps: u64,
    pub loaded: bool,
    /// A single test run took longer than [`SLOW_RUN_NS`] (spinning or heavy program): the rest was not run.
    pub slow: bool,
}

/// A program whose one run takes longer than this is not run further (shared host; some selftests spin on purpose).
pub const SLOW_RUN_NS: u32 = 20_000_000;

fn fnv_bytes(mut h: u64, b: &[u8]) -> u64 {
    for &x in b {
        h ^= u64::from(x);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Dump the contents of every plain map of `obj` into a hash.
unsafe fn dump_maps(obj: *mut bpf::bpf_object) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let ncpu = bpf::libbpf_num_possible_cpus().max(1) as usize;
    let mut m = bpf::bpf_object__next_map(obj, std::ptr::null());
    while !m.is_null() {
        let ty = bpf::bpf_map__type(m);
        let plain = matches!(
            ty,
            bpf::BPF_MAP_TYPE_HASH
                | bpf::BPF_MAP_TYPE_ARRAY
                | bpf::BPF_MAP_TYPE_PERCPU_HASH
                | bpf::BPF_MAP_TYPE_PERCPU_ARRAY
                | bpf::BPF_MAP_TYPE_LRU_HASH
                | bpf::BPF_MAP_TYPE_LRU_PERCPU_HASH
        );
        let fd = bpf::bpf_map__fd(m);
        if plain && fd >= 0 {
            let ks = bpf::bpf_map__key_size(m) as usize;
            let vs = bpf::bpf_map__value_size(m) as usize;
            let percpu = matches!(ty, bpf::BPF_MAP_TYPE_PERCPU_HASH | bpf::BPF_MAP_TYPE_PERCPU_ARRAY | bpf::BPF_MAP_TYPE_LRU_PERCPU_HASH);
            let vbytes = if percpu { vs.div_ceil(8) * 8 * ncpu } else { vs };
            let mut key = vec![0u8; ks.max(1)];
            let mut next = vec![0u8; ks.max(1)];
            let mut val = vec![0u8; vbytes.max(1)];
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut have = false;
            for _ in 0..4096 {
                let rc = bpf::bpf_map_get_next_key(fd, if have { key.as_ptr().cast() } else { std::ptr::null() }, next.as_mut_ptr().cast());
                if rc != 0 {
                    break;
                }
                key.copy_from_slice(&next);
                have = true;
                if bpf::bpf_map_lookup_elem(fd, key.as_ptr().cast(), val.as_mut_ptr().cast()) == 0 {
                    entries.push((key.clone(), val.clone()));
                }
            }
            // Hash iteration order is not an invariant: sort by key.
            entries.sort();
            for (k, v) in &entries {
                h = fnv_bytes(h, k);
                h = fnv_bytes(h, v);
            }
        }
        m = bpf::bpf_object__next_map(obj, m);
    }
    h
}

/// Load `insns` (or the object's own program when `None`) from a fresh object and run it.
pub fn behave(dcfg: &Config, insns: Option<&[BpfInsn]>, ins: &[Vec<u8>]) -> Result<Behaviour, String> {
    behave_hinted(dcfg, insns, &[], ins)
}

/// [`behave`] with verifier hint records sent with the load ([`Obj::load_hinted`]; none: the plain load).
pub fn behave_hinted(dcfg: &Config, insns: Option<&[BpfInsn]>, hints: &[[u8; 40]], ins: &[Vec<u8>]) -> Result<Behaviour, String> {
    let mut o: Obj = open(dcfg)?;
    let prog: Vec<BpfInsn> = insns.map_or_else(|| o.insns.clone(), <[BpfInsn]>::to_vec);
    let load = |o: &Obj| if hints.is_empty() { o.load_sized(&prog, 0, 1 << 20) } else { o.load_hinted(&prog, 0, 1 << 20, hints) };
    let mut lr = load(&o);
    if lr.fd.is_none() && o.func_type_id > 0 && crate::vlog::parse(&lr.log).msgs.iter().any(|m| m.contains("prog BTF")) {
        o.use_btf = true;
        lr = load(&o);
    }
    let mut b = Behaviour::default();
    let Some(fd) = lr.fd else { return Ok(b) };
    b.loaded = true;
    for inp in ins {
        let mut out = vec![0u8; inp.len().max(256) + 256];
        let mut opts = bpf::bpf_test_run_opts {
            sz: std::mem::size_of::<bpf::bpf_test_run_opts>() as _,
            data_in: inp.as_ptr().cast(),
            data_size_in: inp.len() as u32,
            data_out: out.as_mut_ptr().cast(),
            data_size_out: out.len() as u32,
            repeat: 1,
            ..Default::default()
        };
        // SAFETY: valid descriptor, buffers outlive the call.
        let rc = unsafe { bpf::bpf_prog_test_run_opts(fd.as_raw_fd(), &mut opts) };
        if rc == 0 && opts.duration > SLOW_RUN_NS {
            b.slow = true;
            break;
        }
        if rc != 0 {
            b.runs.push((i64::from(rc), 0));
        } else {
            let n = (opts.data_size_out as usize).min(out.len());
            b.runs.push((i64::from(opts.retval), fnv_bytes(0xcbf2_9ce4_8422_2325, out.get(..n).unwrap_or(&[]))));
        }
    }
    // SAFETY: the object is open and loaded.
    b.maps = unsafe { dump_maps(o.obj) };
    Ok(b)
}

/// Total of per-input minimum times (ns/run) for comparing versions on one input set. The repeat
/// count adapts so that one batch takes about 30 ms (a program that loops a million times is run once).
pub fn time_total_ns(dcfg: &Config, insns: Option<&[BpfInsn]>, ins: &[Vec<u8>], repeat: u32, reps: u32) -> Result<Option<f64>, String> {
    let o: Obj = open(dcfg)?;
    let prog: Vec<BpfInsn> = insns.map_or_else(|| o.insns.clone(), <[BpfInsn]>::to_vec);
    let lr = o.load_sized(&prog, 0, 1 << 20);
    let Some(fd) = lr.fd else { return Ok(None) };
    let run = |inp: &Vec<u8>, repeat: u32| -> Option<f64> {
        let mut out = vec![0u8; inp.len().max(256) + 256];
        let mut opts = bpf::bpf_test_run_opts {
            sz: std::mem::size_of::<bpf::bpf_test_run_opts>() as _,
            data_in: inp.as_ptr().cast(),
            data_size_in: inp.len() as u32,
            data_out: out.as_mut_ptr().cast(),
            data_size_out: out.len() as u32,
            repeat: repeat as _,
            ..Default::default()
        };
        // SAFETY: valid descriptor, buffers outlive the call.
        let rc = unsafe { bpf::bpf_prog_test_run_opts(fd.as_raw_fd(), &mut opts) };
        (rc == 0).then(|| f64::from(opts.duration))
    };
    let mut total = 0f64;
    let mut any = false;
    for inp in ins.iter() {
        let Some(first) = run(inp, 1) else { continue };
        if first > f64::from(SLOW_RUN_NS) / 10.0 {
            return Ok(None);
        }
        let rep = ((30_000_000.0 / first.max(1.0)) as u32).clamp(1, repeat);
        let mut best = first;
        for _ in 0..reps {
            if let Some(d) = run(inp, rep) {
                best = best.min(d);
            }
        }
        total += best;
        any = true;
    }
    Ok(any.then_some(total))
}
