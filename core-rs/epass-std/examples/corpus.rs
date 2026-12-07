//! Host-side corpus screening (a development tool, not part of the shipped API).
//!
//! `corpus <dir|file>... [--popt P] [--runs N] [--seed S] [--threads T] [--csv out.csv]`
//!
//! Every `*.in.bin` file (a raw little-endian `bpf_insn` array, as libbpf hands
//! it to ePass) is compiled with the same entry point libepass uses
//! (`driver::compile`, default facts and pipeline). For each program it
//! prints one CSV row: name, status, input and output instruction counts, the
//! number of register reads the verifier would reject as uninitialized
//! (`epass_interp::uninit_reads`) before and after, and the result of running
//! the original and the output on `--runs` random inputs with the reference
//! interpreter (`ok`, or the first mismatch).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::{Pipeline, Policy};
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::{compare, run, Input, MapDef};
use epass_std::StdHost;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn read_prog(p: &Path) -> Vec<u64> {
    let b = std::fs::read(p).unwrap_or_default();
    b.chunks_exact(8)
        .map(|c| u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
        .collect()
}

fn make_input(rng: &mut Rng, kind: u32) -> Input {
    let mut ctx = vec![0u8; 256];
    match kind {
        0 => {}
        1 => ctx.iter_mut().for_each(|b| *b = rng.next() as u8),
        // small values: counters, flags, protocol numbers
        _ => ctx
            .iter_mut()
            .for_each(|b| *b = if rng.next().is_multiple_of(4) { (rng.next() % 8) as u8 } else { 0 }),
    }
    let mut packet = vec![0u8; 128];
    packet.iter_mut().for_each(|b| *b = rng.next() as u8);
    let mut inp = Input {
        ctx,
        packet,
        lookup_creates: kind.is_multiple_of(2),
        max_steps: 400_000,
        ..Input::default()
    };
    for fd in 0..64u32 {
        inp.maps.insert(
            fd,
            MapDef {
                key_size: 4,
                value_size: 128,
            },
        );
    }
    inp
}

fn analyze(path: &Path, popt: &str, runs: u32, seed: u64) -> String {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("?")
        .trim_end_matches(".in.bin")
        .to_string();
    let prog = read_prog(path);
    let insns: Vec<BpfInsn> = prog.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 31);
    let ctx = match Ctx::new(&heap, Limits::USERSPACE, Level::Warn) {
        Ok(c) => c,
        Err(e) => return format!("{name},error:{e},,,,,,"),
    };
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let pipeline = match Pipeline::build(&policy, popt, &heap) {
        Ok(p) => p,
        Err(e) => return format!("{name},error:{e},{},,,,,", prog.len()),
    };
    let req = Request {
        input: DInput::Bytecode(&insns),
        gopt: Gopt::default(),
        popt,
        requested: true,
        func_starts: &[],
    };
    let out = match driver::compile(&ctx, &facts, &policy, &pipeline, &req) {
        Ok(o) => o,
        Err(e) => {
            return format!("{name},fallback:{},{},,,,,", e.to_string().replace(',', ";"), prog.len());
        }
    };
    let outp: Vec<u64> = out.insns.iter().map(|i| i.to_u64()).collect();
    let ui = epass_interp::uninit_reads(&prog).len();
    let uo = epass_interp::uninit_reads(&outp).len();
    let mut res = String::from("ok");
    let mut concl = 0u32;
    if runs > 0 {
        let mut rng = Rng(seed ^ 0x9E37_79B9_7F4A_7C15 ^ prog.len() as u64);
        for k in 0..runs {
            let inp = make_input(&mut rng, k % 3);
            let a = run(&prog, &inp);
            // A run where the original faults (the interpreter cannot model
            // packet or kernel pointers) says nothing about equivalence.
            if matches!(a.outcome, epass_interp::Outcome::Fault(_)) {
                continue;
            }
            concl += 1;
            let b = run(&outp, &inp);
            if let Err(m) = compare(&a, &b) {
                res = format!("MISMATCH run {k}: {}", m.0.replace(',', ";").replace('\n', " "));
                break;
            }
        }
    }
    format!("{name},compiled,{},{},{ui},{uo},{concl},{res}", prog.len(), outp.len())
}

fn main() {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut popt = String::new();
    let mut runs = 0u32;
    let mut seed = 1u64;
    let mut threads = 4usize;
    let mut csv: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--popt" => popt = args.next().unwrap_or_default(),
            "--runs" => runs = args.next().and_then(|s| s.parse().ok()).unwrap_or(0),
            "--seed" => seed = args.next().and_then(|s| s.parse().ok()).unwrap_or(1),
            "--threads" => threads = args.next().and_then(|s| s.parse().ok()).unwrap_or(4),
            "--csv" => csv = args.next(),
            p => {
                let pb = PathBuf::from(p);
                if pb.is_dir() {
                    if let Ok(rd) = std::fs::read_dir(&pb) {
                        for e in rd.flatten() {
                            let q = e.path();
                            if q.to_string_lossy().ends_with(".in.bin") {
                                paths.push(q);
                            }
                        }
                    }
                } else {
                    paths.push(pb);
                }
            }
        }
    }
    paths.sort();
    let paths = Arc::new(paths);
    let next = Arc::new(AtomicUsize::new(0));
    let rows: Arc<Mutex<Vec<(usize, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let popt = Arc::new(popt);
    let mut hs = Vec::new();
    for _ in 0..threads.max(1) {
        let (paths, next, rows, popt) = (paths.clone(), next.clone(), rows.clone(), popt.clone());
        // Deep CFGs: the lifter is iterative, but give threads room anyway.
        hs.push(
            std::thread::Builder::new()
                .stack_size(64 << 20)
                .spawn(move || loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(p) = paths.get(i) else { break };
                    let row = analyze(p, &popt, runs, seed);
                    if let Ok(mut r) = rows.lock() {
                        r.push((i, row));
                    }
                })
                .unwrap(),
        );
    }
    for h in hs {
        let _ = h.join();
    }
    let mut rows = rows.lock().unwrap().clone();
    rows.sort();
    let mut out: Box<dyn Write> = match csv {
        Some(p) => Box::new(std::fs::File::create(p).unwrap()),
        None => Box::new(std::io::stdout()),
    };
    let _ = writeln!(out, "name,status,n_in,n_out,uninit_in,uninit_out,concl,diff");
    for (_, r) in rows {
        let _ = writeln!(out, "{r}");
    }
}
