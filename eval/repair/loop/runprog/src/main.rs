//! runprog OBJ PROG [--popt POPT] [--gopt GOPT] [--rawtp] INPUTS   (--rawtp: raw_tracepoint test run: ctx_in only, repeat 0)
//! INPUTS: one test per line `DATAHEX CTXHEX BSSHEX` (`-` = empty). Before every run the `.bss` map (key 0) is set to BSSHEX
//! (zero-padded to the value size); after the run its value is printed. Without --popt the relocated original is loaded
//! (reference build), with --popt the program is compiled from it by ePass (`drive::compile`, as the repair loop does).
//! Output: `LOAD loaded=.. errno=.. insns=..`, then per input `RUN i retval data_len data_fnv ctx_hex bss_hex`.
use std::os::fd::AsRawFd;
use std::ffi::CStr;
use epass_repair::drive::{compile, open, Config};
use libbpf_sys as bpf;

fn hexb(h: &str) -> Vec<u8> {
    if h == "-" { return Vec::new(); }
    (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect()
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn fnv(b: &[u8]) -> u64 { b.iter().fold(0xcbf29ce484222325u64, |h, &x| (h ^ u64::from(x)).wrapping_mul(0x100000001b3)) }

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (mut popt, mut gopt, mut pos, mut rawtp) = (None, String::new(), Vec::new(), false);
    let mut i = 1;
    while i < a.len() {
        match a[i].as_str() {
            "--popt" => { popt = Some(a[i + 1].clone()); i += 1; }
            "--gopt" => { gopt = a[i + 1].clone(); i += 1; }
            "--rawtp" => rawtp = true,
            s => pos.push(s.to_string()),
        }
        i += 1;
    }
    let (obj, prog, inputs) = (&pos[0], &pos[1], &pos[2]);
    let cfg = Config { obj: obj.clone(), prog: Some(prog.clone()), max_rounds: 0, gopt: gopt.clone(), base_popt: String::new(), verbose: false, out: None,
        prog_type: None, run_inputs: vec![], run_ctx: vec![], map_init: vec![], apply: None, level: 1, tighten: 0, ranges: None };
    let o = open(&cfg).unwrap_or_else(|e| { println!("OPEN_ERROR {e}"); std::process::exit(2) });
    let insns = match &popt {
        None => o.insns.clone(),
        Some(p) => compile(&o.insns, &gopt, p).unwrap_or_else(|e| { println!("COMPILE_ERROR {}", e.lines().next().unwrap_or("")); std::process::exit(2) }).insns,
    };
    let lr = o.load(&insns, 1);
    println!("LOAD loaded={} errno={} insns={}", u8::from(lr.fd.is_some()), lr.errno, insns.len());
    let Some(fd) = lr.fd else { std::process::exit(1) };
    // the .bss map
    let (mut bss_fd, mut vsize) = (-1i32, 0usize);
    unsafe {
        let mut m = bpf::bpf_object__next_map(o.obj, std::ptr::null());
        while !m.is_null() {
            let n = CStr::from_ptr(bpf::bpf_map__name(m)).to_string_lossy().into_owned();
            if n.ends_with(".bss") { bss_fd = bpf::bpf_map__fd(m); vsize = bpf::bpf_map__value_size(m) as usize; }
            m = bpf::bpf_object__next_map(o.obj, m);
        }
    }
    println!("BSS fd={bss_fd} value_size={vsize}");
    for (k, line) in std::fs::read_to_string(inputs).unwrap().lines().enumerate() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 { continue; }
        let (data, ctxin, mut bss) = (hexb(f[0]), hexb(f[1]), hexb(f[2]));
        let key = 0u32;
        if bss_fd >= 0 {
            bss.resize(vsize, 0);
            unsafe { bpf::bpf_map_update_elem(bss_fd, (&key as *const u32).cast(), bss.as_ptr().cast(), 0) };
        }
        let mut ctxout = vec![0u8; ctxin.len()];
        let mut out = vec![0u8; data.len().max(256) + 256];
        let mut t = bpf::bpf_test_run_opts {
            sz: std::mem::size_of::<bpf::bpf_test_run_opts>() as _,
            ctx_in: if ctxin.is_empty() { std::ptr::null() } else { ctxin.as_ptr().cast() },
            ctx_size_in: ctxin.len() as u32,
            ctx_out: if ctxin.is_empty() || rawtp { std::ptr::null_mut() } else { ctxout.as_mut_ptr().cast() },
            ctx_size_out: if rawtp { 0 } else { ctxin.len() as u32 },
            data_in: if data.is_empty() { std::ptr::null() } else { data.as_ptr().cast() },
            data_size_in: data.len() as u32,
            data_out: if data.is_empty() { std::ptr::null_mut() } else { out.as_mut_ptr().cast() },
            data_size_out: if data.is_empty() { 0 } else { out.len() as u32 },
            repeat: if rawtp { 0 } else { 1 },
            ..Default::default()
        };
        let rc = unsafe { bpf::bpf_prog_test_run_opts(fd.as_raw_fd(), &mut t) };
        let mut after = vec![0u8; vsize];
        if bss_fd >= 0 { unsafe { bpf::bpf_map_lookup_elem(bss_fd, (&key as *const u32).cast(), after.as_mut_ptr().cast()) }; }
        let n = (t.data_size_out as usize).min(out.len());
        println!("RUN {k} {} {} {:016x} {} {}", if rc == 0 { i64::from(t.retval) } else { i64::from(rc) }, t.data_size_out, fnv(&out[..n]), hex(&ctxout), hex(&after));
    }
}
