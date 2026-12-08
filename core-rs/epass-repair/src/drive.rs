//! The repair loop. Everything runs in userspace and the kernel is unmodified:
//!
//! 1. libbpf opens the object, creates its maps and relocates the program
//!    (`bpf_object__prepare`); the relocated instructions are the *original*
//!    program for every round. The prototypes of its kfunc calls are read from
//!    the kernel's BTF ([`crate::kfunc`]), so ePass compiles it with the facts
//!    the libbpf hook gives it.
//! 2. Round 0 loads the original with `log_level=1`. If it loads, nothing else
//!    happens (zero overhead for programs the verifier accepts).
//! 3. On rejection the log is parsed ([`crate::vlog`]), the failing
//!    instruction is mapped back to the original program, [`crate::plan`] picks
//!    a repair, ePass recompiles *the original relocated bytecode* with the
//!    accumulated directives as popt, and the result is loaded again.
//!
//! Recompiling from the original each round (instead of lifting the previous
//! output) means a verifier index only ever has to be inverted through the
//! *latest* compile's origin table; [`compose_origins`] shows how maps chain
//! if a caller does re-lift transformed code.
//!
//! The kernel re-verifies every candidate; the loop stops when a candidate
//! loads, the planner gives up, or the round budget is spent.

use std::ffi::{CStr, CString};
use std::os::fd::{FromRawFd, OwnedFd};
use std::time::Instant;

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input, Outcome, Request};
use epass_core::facts::Facts;
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Limits};
use epass_std::StdHost;
use libbpf_sys as bpf;

use crate::kfunc::{Btf, KernelFacts};
use crate::plan::{plan_ctx, CallGraph, Directives, Plan, PlanCtx, PlanState, Ranges};
use crate::vlog::{self, ErrClass, Parsed};

#[derive(Clone, Debug)]
pub struct Config {
    pub obj: String,
    pub prog: Option<String>,
    pub max_rounds: u32,
    pub gopt: String,
    /// Extra popt always applied after the first rejection.
    pub base_popt: String,
    /// Apply this popt to the original program even before any rejection and
    /// load it once (no log feedback); used for the negative control.
    pub verbose: bool,
    /// Dump the final program (raw 8-byte instructions) here.
    pub out: Option<String>,
    /// Program type, as a libbpf section name (`xdp`, `socket`, `kprobe/x`), for
    /// objects whose section names libbpf cannot map.
    pub prog_type: Option<String>,
    /// After a successful load, `BPF_PROG_TEST_RUN` the program on each of
    /// these packets (xdp/socket/sched_cls programs).
    pub run_inputs: Vec<Vec<u8>>,
    /// ctx_in for each run input (parallel to `run_inputs`; empty = none), used for
    /// raw_tracepoint programs and to set __sk_buff fields.
    pub run_ctx: Vec<Vec<u8>>,
    /// (map name or name suffix, key, value) written with bpf_map_update_elem after a
    /// successful load and before the test runs.
    pub map_init: Vec<(String, Vec<u8>, Vec<u8>)>,
    /// Apply exactly this popt to the original program (no log feedback, no ladder), load it once at
    /// log level `level` and report. `Some("")` = ePass's default pipeline only.
    pub apply: Option<String>,
    /// Log level of the single `apply` load (1 or 2).
    pub level: u32,
    /// Subtract this from the bound of every `ptr:`/`size:` guard of the `apply` popt (control: a guard that can fire).
    pub tighten: u64,
    /// Oracle range table (`AT REG UMIN UMAX` per line, from the newer kernel's level-2 log of the original
    /// program); the loop falls back to a guard with that range when no rule of the ladder applies.
    pub ranges: Option<String>,
}

/// One load attempt.
#[derive(Clone, Debug)]
pub struct Round {
    pub n: u32,
    /// What was changed for this attempt.
    pub action: String,
    pub narrowing: bool,
    pub insns: usize,
    pub loaded: bool,
    pub errno: i32,
    pub class: Option<ErrClass>,
    pub fail_insn: Option<u32>,
    pub origin_insn: Option<u32>,
    pub fail_text: Option<String>,
    pub msg: String,
    pub verifier_us: Option<u64>,
    pub processed: Option<u64>,
    pub compile_us: u64,
    pub load_wall_us: u64,
    pub popt: String,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    /// libbpf program type of the selected program.
    pub ptype: u32,
    pub rounds: Vec<Round>,
    pub loaded: bool,
    pub orig_insns: usize,
    pub final_insns: Vec<BpfInsn>,
    pub gave_up: Option<String>,
    pub total_verifier_us: u64,
    pub total_compile_us: u64,
    /// Wall clock of the whole loop: the compile of the default pipeline before round 0, every round's planning, compile and load.
    pub total_us: u64,
    /// The last accepted program contains at least one narrowing repair.
    pub narrowed: bool,
    pub popt: String,
    /// Verifier log of the last rejected attempt (level 2 when fetched).
    pub last_log: String,
    /// (input hex, retval or -errno) of the requested test runs.
    pub runs: Vec<(String, i64)>,
    /// Per test run (output length, FNV-1a of data_out, FNV-1a of ctx_out).
    pub run_out: Vec<(u32, u64, u64)>,
    /// Length of the program after an ePass round trip without any repair
    /// (ePass's own code generation is the baseline for repair overhead).
    pub baseline_insns: Option<usize>,
    /// Why the default pipeline produced no program, when it did not.
    pub baseline_error: Option<String>,
}

pub struct LoadResult {
    pub fd: Option<OwnedFd>,
    pub errno: i32,
    pub log: String,
    pub wall_us: u64,
}

pub struct Obj {
    pub obj: *mut bpf::bpf_object,
    pub ptype: bpf::bpf_prog_type,
    pub attach: bpf::bpf_attach_type,
    pub flags: u32,
    pub name: CString,
    pub license: CString,
    /// The relocated original program.
    pub insns: Vec<BpfInsn>,
    /// What ePass is told about the program's calls: the hook's facts with the prototypes of its kfuncs.
    pub facts: KernelFacts,
    /// Section name of the program (`xdp`, `fentry/foo`, ...).
    pub sec: String,
    /// Vmlinux BTF id of the attach target for tracing/LSM programs (0 = none).
    pub attach_btf_id: u32,
    /// The object's BTF as loaded into the kernel (-1 = none): programs that name types of their
    /// own BTF (`bpf_obj_new` and friends) need it.
    pub btf_fd: i32,
    /// BTF id of the program's FUNC entry (0 = none).
    pub func_type_id: u32,
    /// Pass `prog_btf_fd` and a one-entry `func_info` (needed by `bpf_obj_new`; changes nothing else).
    pub use_btf: bool,
    /// BTF type ids of the FUNC records of the program (one per subprogram, in program order), as libbpf
    /// relocated them. A program with several subprograms is loaded with a full `func_info` (the start of
    /// every subprogram of the program being loaded, taken from its own bytecode), so global functions are
    /// verified as global functions, exactly as libbpf would load the original. Empty when the object has none.
    pub func_types: Vec<u32>,
    /// `(first slot, name)` of the functions of the relocated program: the program's own name at slot 0, each
    /// subprogram at its `func_info` slot with the ELF symbol name libbpf gives it ([`crate::hints::elf_func_symbols`]).
    /// Only the entry function when the object has no `func_info` (then a record in a subprogram cannot be keyed).
    pub funcs: Vec<(u32, String)>,
}

/// Start slots of the subprograms of `insns`, sorted: 0, targets of pseudo calls and of `BPF_PSEUDO_FUNC` loads
/// (what the kernel's `add_subprog_and_kfunc` collects).
pub fn subprog_starts(insns: &[BpfInsn]) -> Vec<u32> {
    let mut v: Vec<u32> = vec![0];
    let mut i = 0usize;
    while i < insns.len() {
        let raw = insns[i].to_u64();
        let code = (raw & 0xff) as u8;
        let src = ((raw >> 12) & 0xf) as u8;
        let imm = (raw >> 32) as u32 as i32;
        if (code == 0x85 && src == 1) || (code == 0x18 && src == 4) {
            v.push((i as i64 + imm as i64 + 1) as u32);
        }
        i += if code == 0x18 { 2 } else { 1 };
    }
    v.sort_unstable();
    v.dedup();
    v
}

impl Drop for Obj {
    fn drop(&mut self) {
        // SAFETY: `obj` came from bpf_object__open_file and is closed once.
        unsafe { bpf::bpf_object__close(self.obj) };
    }
}

extern "C" {
    fn vsnprintf(buf: *mut std::os::raw::c_char, n: usize, fmt: *const std::os::raw::c_char, ap: *mut bpf::__va_list_tag) -> std::os::raw::c_int;
}

/// libbpf messages kept for the current `open` (map-creation failures are parsed from them).
static LIBBPF_LOG: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

extern "C" fn capture(_l: bpf::libbpf_print_level, f: *const std::os::raw::c_char, a: *mut bpf::__va_list_tag) -> std::os::raw::c_int {
    let mut buf = vec![0u8; 1024];
    // SAFETY: libbpf passes a printf format and the matching va_list; `buf` holds `buf.len()` bytes.
    let n = unsafe { vsnprintf(buf.as_mut_ptr().cast(), buf.len(), f, a) };
    if n > 0 {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let line = String::from_utf8_lossy(buf.get(..end).unwrap_or(&[])).into_owned();
        if std::env::var_os("EPASS_LIBBPF_DEBUG").is_some() {
            eprint!("{line}");
        }
        if let Ok(mut l) = LIBBPF_LOG.lock() {
            if l.len() < 4096 {
                l.push(line);
            }
        }
    }
    0
}

/// `.license` section of an ELF64 little-endian object.
fn elf_license(path: &str) -> String {
    let Ok(b) = std::fs::read(path) else { return "GPL".into() };
    let rd = |o: usize, n: usize| -> Option<u64> {
        let s = b.get(o..o + n)?;
        let mut v = 0u64;
        for (i, x) in s.iter().enumerate() {
            v |= u64::from(*x) << (8 * i);
        }
        Some(v)
    };
    let (Some(shoff), Some(shentsize), Some(shnum), Some(shstrndx)) = (rd(0x28, 8), rd(0x3a, 2), rd(0x3c, 2), rd(0x3e, 2)) else {
        return "GPL".into();
    };
    let sec = |i: u64| -> Option<(u64, u64, u64)> {
        let o = (shoff + i * shentsize) as usize;
        Some((rd(o, 4)?, rd(o + 0x18, 8)?, rd(o + 0x20, 8)?))
    };
    let Some((_, stroff, _)) = sec(shstrndx) else { return "GPL".into() };
    for i in 0..shnum {
        if let Some((nm, off, size)) = sec(i) {
            let name = b.get(stroff as usize + nm as usize..).and_then(|s| CStr::from_bytes_until_nul(s).ok());
            if name.is_some_and(|n| n.to_bytes() == b".license" || n.to_bytes() == b"license") {
                if let Some(s) = b.get(off as usize..(off + size) as usize) {
                    if let Ok(c) = CStr::from_bytes_until_nul(s) {
                        return c.to_string_lossy().into_owned();
                    }
                }
            }
        }
    }
    "GPL".into()
}

/// Open the object and relocate the selected program. Maps the program does
/// not need but the kernel refuses to create (`map 'x': failed to create`) are
/// left uncreated and the open is retried, like `veristat` does by loading one
/// program only.
pub fn open(cfg: &Config) -> Result<Obj, String> {
    let mut skip: Vec<String> = Vec::new();
    for _ in 0..16 {
        if let Ok(mut l) = LIBBPF_LOG.lock() {
            l.clear();
        }
        match open_skipping(cfg, &skip) {
            Ok(o) => return Ok(o),
            Err(e) => {
                let failed: Vec<String> = LIBBPF_LOG
                    .lock()
                    .map(|l| {
                        l.iter()
                            .filter_map(|m| {
                                let rest = m.split("map '").nth(1)?;
                                let (name, tail) = rest.split_once('\'')?;
                                tail.contains("failed to create").then(|| name.to_string())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let new: Vec<String> = failed.into_iter().filter(|n| !skip.contains(n)).collect();
                if new.is_empty() {
                    return Err(e);
                }
                skip.extend(new);
            }
        }
    }
    Err("too many map-creation retries".into())
}

fn open_skipping(cfg: &Config, skip: &[String]) -> Result<Obj, String> {
    let path = CString::new(cfg.obj.clone()).map_err(|e| e.to_string())?;
    // SAFETY: libbpf C API; pointers are checked before use and the object is
    // owned by the returned `Obj`.
    unsafe {
        bpf::libbpf_set_print(Some(capture));
        let obj = bpf::bpf_object__open_file(path.as_ptr(), std::ptr::null());
        if obj.is_null() {
            return Err(format!("libbpf cannot open '{}'", cfg.obj));
        }
        let mut m = bpf::bpf_object__next_map(obj, std::ptr::null());
        while !m.is_null() {
            let n = CStr::from_ptr(bpf::bpf_map__name(m)).to_string_lossy().into_owned();
            if skip.contains(&n) {
                bpf::bpf_map__set_autocreate(m, false);
            }
            // As veristat does: no pinning, and a map whose size the real loader sets at run time gets one entry.
            bpf::bpf_map__set_pin_path(m, std::ptr::null());
            let ty = bpf::bpf_map__type(m);
            if !matches!(
                ty,
                bpf::BPF_MAP_TYPE_SK_STORAGE
                    | bpf::BPF_MAP_TYPE_TASK_STORAGE
                    | bpf::BPF_MAP_TYPE_INODE_STORAGE
                    | bpf::BPF_MAP_TYPE_CGROUP_STORAGE
                    | bpf::BPF_MAP_TYPE_CGRP_STORAGE
                    | bpf::BPF_MAP_TYPE_STRUCT_OPS
            ) && bpf::bpf_map__max_entries(m) == 0
            {
                bpf::bpf_map__set_max_entries(m, 1);
            }
            m = bpf::bpf_object__next_map(obj, m);
        }
        let mut target: *mut bpf::bpf_program = std::ptr::null_mut();
        let mut p = bpf::bpf_object__next_program(obj, std::ptr::null_mut());
        while !p.is_null() {
            let n = CStr::from_ptr(bpf::bpf_program__name(p)).to_string_lossy().into_owned();
            let want = match &cfg.prog {
                Some(w) => *w == n,
                None => target.is_null(),
            };
            if want && target.is_null() {
                target = p;
            }
            p = bpf::bpf_object__next_program(obj, p);
        }
        if target.is_null() {
            bpf::bpf_object__close(obj);
            return Err("no such program in the object".into());
        }
        let mut p = bpf::bpf_object__next_program(obj, std::ptr::null_mut());
        while !p.is_null() {
            bpf::bpf_program__set_autoload(p, p == target);
            p = bpf::bpf_object__next_program(obj, p);
        }
        if let Some(t) = &cfg.prog_type {
            let c = CString::new(t.clone()).map_err(|e| e.to_string())?;
            let mut pt: bpf::bpf_prog_type = 0;
            let mut at: bpf::bpf_attach_type = 0;
            if bpf::libbpf_prog_type_by_name(c.as_ptr(), &mut pt, &mut at) != 0 {
                bpf::bpf_object__close(obj);
                return Err(format!("unknown program type '{t}'"));
            }
            bpf::bpf_program__set_type(target, pt);
            bpf::bpf_program__set_expected_attach_type(target, at);
        }
        let rc = bpf::bpf_object__prepare(obj);
        if rc != 0 {
            bpf::bpf_object__close(obj);
            return Err(format!("bpf_object__prepare failed: {rc}"));
        }
        let cnt = bpf::bpf_program__insn_cnt(target);
        let raw = bpf::bpf_program__insns(target).cast::<u64>();
        let insns: Vec<BpfInsn> = (0..cnt as usize).map(|k| BpfInsn::from_u64(raw.add(k).read_unaligned())).collect();
        let mut facts = if KernelFacts::calls_vmlinux_kfunc(&insns) { KernelFacts::of_program(&insns, Btf::vmlinux().as_ref()) } else { KernelFacts::default() };
        let mut m = bpf::bpf_object__next_map(obj, std::ptr::null());
        while !m.is_null() {
            // only maps whose lookup returns a pointer to the value (not sockmaps, map-in-map, ...)
            let value_lookup = matches!(
                bpf::bpf_map__type(m),
                bpf::BPF_MAP_TYPE_HASH
                    | bpf::BPF_MAP_TYPE_ARRAY
                    | bpf::BPF_MAP_TYPE_PERCPU_HASH
                    | bpf::BPF_MAP_TYPE_PERCPU_ARRAY
                    | bpf::BPF_MAP_TYPE_LRU_HASH
                    | bpf::BPF_MAP_TYPE_LRU_PERCPU_HASH
                    | bpf::BPF_MAP_TYPE_LPM_TRIE
            );
            if let (true, Ok(fd)) = (value_lookup, u32::try_from(bpf::bpf_map__fd(m))) {
                facts.add_map(fd, bpf::bpf_map__value_size(m));
            }
            m = bpf::bpf_object__next_map(obj, m);
        }
        let sec = CStr::from_ptr(bpf::bpf_program__section_name(target)).to_string_lossy().into_owned();
        let first = sec.split('/').next().unwrap_or("");
        // What libbpf's prepare-load hook would add to the load attributes.
        let mut flags = bpf::bpf_program__flags(target);
        if first.ends_with(".s") || first == "syscall" {
            flags |= 1 << 4; // BPF_F_SLEEPABLE
        }
        if first == "xdp.frags" {
            flags |= 1 << 5; // BPF_F_XDP_HAS_FRAGS
        }
        let attach = bpf::bpf_program__expected_attach_type(target);
        facts.prog = Some((bpf::bpf_program__type(target) as u32, attach as u32));
        let prog_name = CStr::from_ptr(bpf::bpf_program__name(target)).to_string_lossy().into_owned();
        // Function names as libbpf knows them (ELF symbols), placed with the program's func_info.
        let funcs = {
            let n = bpf::bpf_program__func_info_cnt(target) as usize;
            let p = bpf::bpf_program__func_info(target);
            let mut v: Vec<(u32, String)> = vec![(0, prog_name.clone())];
            if !p.is_null() && n > 1 {
                let syms = std::fs::read(&cfg.obj).ok().and_then(|b| crate::hints::elf_func_symbols(&b).ok()).unwrap_or_default();
                for k in 0..n {
                    let fi = *p.add(k);
                    if fi.insn_off == 0 {
                        continue;
                    }
                    if let Some(nm) = syms.get(&fi.type_id) {
                        v.push((fi.insn_off, nm.clone()));
                    }
                }
            }
            v
        };
        let mut attach_btf_id = 0u32;
        let tracing = matches!(
            first.trim_end_matches(".s"),
            "fentry" | "fexit" | "fmod_ret" | "fsession" | "tp_btf" | "lsm" | "iter"
        );
        if tracing {
            if let Some((_, name)) = sec.split_once('/') {
                if let Ok(c) = CString::new(name) {
                    let id = bpf::libbpf_find_vmlinux_btf_id(c.as_ptr(), attach);
                    if id > 0 {
                        attach_btf_id = id as u32;
                    }
                }
            }
        }
        Ok(Obj {
            obj,
            ptype: bpf::bpf_program__type(target),
            attach,
            flags,
            sec,
            attach_btf_id,
            btf_fd: bpf::bpf_object__btf_fd(obj),
            func_type_id: {
                let btf = bpf::bpf_object__btf(obj);
                if btf.is_null() {
                    0
                } else {
                    let id = bpf::btf__find_by_name_kind(btf, bpf::bpf_program__name(target), 12 /* BTF_KIND_FUNC */);
                    if id > 0 { id as u32 } else { 0 }
                }
            },
            use_btf: false,
            func_types: {
                let n = bpf::bpf_program__func_info_cnt(target) as usize;
                let p = bpf::bpf_program__func_info(target);
                if p.is_null() || n < 2 {
                    Vec::new()
                } else {
                    (0..n).map(|k| (*p.add(k)).type_id).collect()
                }
            },
            name: CString::new(CStr::from_ptr(bpf::bpf_program__name(target)).to_bytes()).map_err(|e| e.to_string())?,
            license: CString::new(elf_license(&cfg.obj)).map_err(|e| e.to_string())?,
            insns,
            facts,
            funcs,
        })
    }
}

impl Obj {
    /// Load once. A verification that fills the 64 MB log buffer is reported by the kernel as `-ENOSPC` even
    /// when the program verified, so such a load is repeated without a log (level 0, statistics only). The log of the
    /// first attempt is kept for the message; the errno of the second attempt is the real one. (Merge: the retry is in
    /// `load`, the entry point of the repair loop; `load_sized` is the raw call used by the tuner, which handles
    /// ENOSPC itself by growing its buffer.)
    pub fn load(&self, insns: &[BpfInsn], level: u32) -> LoadResult {
        let r = self.load_sized(insns, level, 64 << 20);
        if r.fd.is_none() && r.errno == 28 && level > 0 {
            let r0 = self.load_sized(insns, 0, 64 << 20);
            return LoadResult { fd: r0.fd, errno: r0.errno, log: r.log, wall_us: r.wall_us + r0.wall_us };
        }
        r
    }

    /// Load with a log buffer of `log_bytes`; `level` 0 gives statistics only.
    pub fn load_sized(&self, insns: &[BpfInsn], level: u32, log_bytes: usize) -> LoadResult {
        let raw: Vec<u64> = insns.iter().map(|i| i.to_u64()).collect();
        let mut buf = vec![0u8; log_bytes];
        let mut finfo = vec![bpf::bpf_func_info { insn_off: 0, type_id: self.func_type_id }];
        let mut with_btf = self.use_btf && self.btf_fd >= 0 && self.func_type_id > 0;
        // Several subprograms: full func_info, offsets taken from this program's own bytecode, types of the
        // functions it still has.
        if self.func_types.len() > 1 && self.btf_fd >= 0 {
            let starts = subprog_starts(insns);
            let types = func_types_of(&self.func_types, &self.insns, insns);
            if starts.len() == types.len() {
                finfo = starts.iter().zip(types.iter()).map(|(&o, &t)| bpf::bpf_func_info { insn_off: o, type_id: t }).collect();
                with_btf = true;
            }
        }
        let mut opts = bpf::bpf_prog_load_opts {
            sz: std::mem::size_of::<bpf::bpf_prog_load_opts>() as _,
            expected_attach_type: self.attach,
            prog_flags: self.flags,
            attach_btf_id: self.attach_btf_id,
            prog_btf_fd: if with_btf { self.btf_fd as u32 } else { 0 },
            func_info: if with_btf { finfo.as_ptr().cast() } else { std::ptr::null() },
            func_info_cnt: if with_btf { finfo.len() as u32 } else { 0 },
            func_info_rec_size: if with_btf { std::mem::size_of::<bpf::bpf_func_info>() as u32 } else { 0 },
            log_level: level | 4,
            log_size: buf.len() as u32,
            log_buf: buf.as_mut_ptr().cast(),
            ..Default::default()
        };
        let t0 = Instant::now();
        // SAFETY: `raw` holds `insns.len()` 8-byte instructions in the kernel
        // layout; the log buffer outlives the call.
        let fd = unsafe { bpf::bpf_prog_load(self.ptype, self.name.as_ptr(), self.license.as_ptr(), raw.as_ptr().cast(), raw.len() as _, &mut opts) };
        let wall_us = t0.elapsed().as_micros() as u64;
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let log = String::from_utf8_lossy(buf.get(..end).unwrap_or(&[])).into_owned();
        crate::timing::note_load(level, if fd >= 0 { 0 } else { -fd }, wall_us, &log);
        if fd >= 0 {
            // SAFETY: a fresh descriptor returned by the kernel.
            LoadResult { fd: Some(unsafe { OwnedFd::from_raw_fd(fd) }), errno: 0, log, wall_us }
        } else {
            LoadResult { fd: None, errno: -fd, log, wall_us }
        }
    }

    /// Load `insns` with verifier hint records (`struct bpf_hint_info`, 40 bytes each, see
    /// [`crate::hints::Record::kernel_bytes`]). libbpf-sys has no hint fields, so this is a raw `BPF_PROG_LOAD` with
    /// the attributes [`Obj::load_sized`] passes (same `func_info` rule) and `hint_info` at offset 192 (the ePass
    /// kernel's layout, 208 bytes). With no records the hint fields are zero, which an unmodified kernel accepts.
    pub fn load_hinted(&self, insns: &[BpfInsn], level: u32, log_bytes: usize, hints: &[[u8; 40]]) -> LoadResult {
        let raw: Vec<u64> = insns.iter().map(|i| i.to_u64()).collect();
        let mut buf = vec![0u8; log_bytes];
        let mut finfo: Vec<[u32; 2]> = vec![[0, self.func_type_id]];
        let mut with_btf = self.use_btf && self.btf_fd >= 0 && self.func_type_id > 0;
        if self.func_types.len() > 1 && self.btf_fd >= 0 {
            let starts = subprog_starts(insns);
            let types = func_types_of(&self.func_types, &self.insns, insns);
            if starts.len() == types.len() {
                finfo = starts.iter().zip(types.iter()).map(|(&o, &t)| [o, t]).collect();
                with_btf = true;
            }
        }
        let recs: Vec<u8> = hints.iter().flatten().copied().collect();
        let mut a = [0u8; ATTR_SIZE];
        let p32 = |a: &mut [u8; ATTR_SIZE], o: usize, v: u32| a[o..o + 4].copy_from_slice(&v.to_ne_bytes());
        let p64 = |a: &mut [u8; ATTR_SIZE], o: usize, v: u64| a[o..o + 8].copy_from_slice(&v.to_ne_bytes());
        p32(&mut a, 0, self.ptype);
        p32(&mut a, 4, raw.len() as u32);
        p64(&mut a, 8, raw.as_ptr() as u64);
        p64(&mut a, 16, self.license.as_ptr() as u64);
        p32(&mut a, 24, level | 4);
        p32(&mut a, 28, buf.len() as u32);
        p64(&mut a, 32, buf.as_mut_ptr() as u64);
        p32(&mut a, 44, self.flags);
        let nm = self.name.as_bytes();
        let n = nm.len().min(15);
        a[48..48 + n].copy_from_slice(&nm[..n]);
        p32(&mut a, 68, self.attach);
        if with_btf {
            p32(&mut a, 72, self.btf_fd as u32);
            p32(&mut a, 76, 8);
            p64(&mut a, 80, finfo.as_ptr() as u64);
            p32(&mut a, 88, finfo.len() as u32);
        }
        p32(&mut a, 108, self.attach_btf_id);
        if !hints.is_empty() {
            p64(&mut a, 192, recs.as_ptr() as u64);
            p32(&mut a, 200, hints.len() as u32);
            p32(&mut a, 204, 40);
        }
        let t0 = Instant::now();
        let mut fd = -1i64;
        let mut errno = 0i32;
        for _ in 0..5 {
            // SAFETY: `a` is a BPF_PROG_LOAD attribute block of ATTR_SIZE bytes whose pointers (instructions,
            // license, log buffer, func_info, records) stay valid for the call.
            fd = unsafe { sys_bpf(BPF_PROG_LOAD, a.as_mut_ptr(), ATTR_SIZE as u32) };
            errno = if fd < 0 { std::io::Error::last_os_error().raw_os_error().unwrap_or(0) } else { 0 };
            if !(fd < 0 && errno == 11) {
                break; // EAGAIN is retried, as libbpf does
            }
        }
        let wall_us = t0.elapsed().as_micros() as u64;
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let log = String::from_utf8_lossy(buf.get(..end).unwrap_or(&[])).into_owned();
        crate::timing::note_load(level, errno, wall_us, &log);
        if fd >= 0 {
            // SAFETY: a fresh descriptor returned by the kernel.
            LoadResult { fd: Some(unsafe { OwnedFd::from_raw_fd(fd as i32) }), errno: 0, log, wall_us }
        } else {
            LoadResult { fd: None, errno, log, wall_us }
        }
    }
}

/// `BPF_PROG_LOAD` attribute size with the hint fields of the ePass kernel (`hint_info_rec_size` ends at 208).
const ATTR_SIZE: usize = 208;
const BPF_PROG_LOAD: i64 = 5;

#[cfg(target_arch = "x86_64")]
const SYS_BPF: i64 = 321;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64"))]
const SYS_BPF: i64 = 280;
#[cfg(target_arch = "s390x")]
const SYS_BPF: i64 = 351;
#[cfg(target_arch = "powerpc64")]
const SYS_BPF: i64 = 361;

extern "C" {
    fn syscall(num: std::os::raw::c_long, ...) -> std::os::raw::c_long;
}

/// `bpf(cmd, attr, size)`.
///
/// # Safety
/// `attr` points to `size` bytes of attributes valid for `cmd`.
unsafe fn sys_bpf(cmd: i64, attr: *mut u8, size: u32) -> i64 {
    // SAFETY: the caller's contract.
    unsafe { syscall(SYS_BPF as std::os::raw::c_long, cmd as std::os::raw::c_long, attr, size as std::os::raw::c_long) as i64 }
}

/// Does the running kernel take verifier hint records (`CONFIG_BPF_HINTS` of the ePass kernel)? Loads
/// `r0 = 0; exit` as a socket filter with one record (ignored by the verifier: r0 is not initialised at its
/// instruction) and looks for the verifier's `hints:` statistics line. `Err` says why not.
pub fn hint_channel() -> Result<(), String> {
    let insns: [u64; 2] = [BpfInsn::new(0xb7, 0, 0, 0, 0).to_u64(), BpfInsn::new(0x95, 0, 0, 0, 0).to_u64()];
    let lic = b"GPL\0";
    let mut log = vec![0u8; 4096];
    let rec = crate::hints::Record {
        prog: "p".into(),
        func: "p".into(),
        off: 0,
        kind: crate::hints::GENERALIZE,
        loc_kind: crate::hints::LOC_REG,
        loc: 0,
        insn_code: 0xb7,
        insn_regs: 0,
        umin: 0,
        umax: u64::MAX,
        smin: i64::MIN,
        smax: i64::MAX,
    }
    .kernel_bytes(0);
    let mut a = [0u8; ATTR_SIZE];
    a[0..4].copy_from_slice(&1u32.to_ne_bytes()); // BPF_PROG_TYPE_SOCKET_FILTER
    a[4..8].copy_from_slice(&2u32.to_ne_bytes());
    a[8..16].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
    a[16..24].copy_from_slice(&(lic.as_ptr() as u64).to_ne_bytes());
    a[24..28].copy_from_slice(&4u32.to_ne_bytes());
    a[28..32].copy_from_slice(&(log.len() as u32).to_ne_bytes());
    a[32..40].copy_from_slice(&(log.as_mut_ptr() as u64).to_ne_bytes());
    a[192..200].copy_from_slice(&(rec.as_ptr() as u64).to_ne_bytes());
    a[200..204].copy_from_slice(&1u32.to_ne_bytes());
    a[204..208].copy_from_slice(&40u32.to_ne_bytes());
    // SAFETY: a valid attribute block; every pointer outlives the call.
    let fd = unsafe { sys_bpf(BPF_PROG_LOAD, a.as_mut_ptr(), ATTR_SIZE as u32) };
    let errno = if fd < 0 { std::io::Error::last_os_error().raw_os_error().unwrap_or(0) } else { 0 };
    if fd >= 0 {
        // SAFETY: a fresh descriptor, closed here.
        drop(unsafe { OwnedFd::from_raw_fd(fd as i32) });
    }
    let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
    let text = String::from_utf8_lossy(&log[..end]);
    match (fd >= 0, errno) {
        (true, _) if text.contains("hints: 1 records") => Ok(()),
        (true, _) => Err("the kernel loaded a program with a hint record but does not report hints (no hint channel)".into()),
        (false, 7) => Err("the kernel does not take verifier hint records (BPF_PROG_LOAD answers E2BIG: no CONFIG_BPF_HINTS)".into()),
        (false, 1) => Err("verifier hint records need CAP_BPF (BPF_PROG_LOAD answers EPERM)".into()),
        (false, e) => Err(format!("probe load with a hint record failed: errno {e}: {}", text.trim())),
    }
}

pub struct Compiled {
    pub insns: Vec<BpfInsn>,
    /// Output slot -> original slot.
    pub origins: Vec<u32>,
    pub offsets: Vec<u32>,
    /// Per function of the original ([`subprog_starts`] order), whether the output still has it
    /// ([`kept_functions`]).
    pub kept: Vec<bool>,
    pub log: String,
    pub us: u64,
}

/// Which functions of `orig` ([`subprog_starts`] order) a program compiled from it still has, read from the
/// compile's offset map: ePass does not emit a function whose every call and function reference it removed (a
/// folded branch, code after a libbpf poison call), and maps each of its slots to the output length.
pub fn kept_functions(orig: &[BpfInsn], offsets: &[u32]) -> Vec<bool> {
    let end = offsets.last().copied().unwrap_or(0);
    subprog_starts(orig).iter().map(|&s| offsets.get(s as usize).is_some_and(|&o| o < end)).collect()
}

fn insns_hash(p: &[BpfInsn]) -> u64 {
    p.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, i| (h ^ i.to_u64()).wrapping_mul(0x0100_0000_01b3))
}

/// Outputs of [`compile`] in this process that leave functions out: (hash of the input, output, [`kept_functions`]).
/// Loading such an output needs the `func_info` types of the functions it still has ([`func_types_of`]); the
/// loaders take programs as bare instructions, so the compile records them here.
static LEFT_OUT: std::sync::Mutex<Vec<LeftOut>> = std::sync::Mutex::new(Vec::new());

/// (hash of the input, output, [`kept_functions`])
type LeftOut = (u64, Vec<BpfInsn>, Vec<bool>);

/// The `func_info` types of the functions of `out`, a program compiled from `orig` whose functions have the types
/// `types` (one per function of `orig`): the types of the functions a [`compile`] of `orig` that produced `out`
/// kept, or `types` unchanged when no compile in this process left a function of `orig` out of `out`.
pub fn func_types_of(types: &[u32], orig: &[BpfInsn], out: &[BpfInsn]) -> Vec<u32> {
    let key = insns_hash(orig);
    if let Ok(l) = LEFT_OUT.lock() {
        if let Some((_, _, kept)) = l.iter().find(|(k, o, kept)| *k == key && o.as_slice() == out && kept.len() == types.len()) {
            return types.iter().zip(kept).filter(|(_, &k)| k).map(|(&t, _)| t).collect();
        }
    }
    types.to_vec()
}

/// Run ePass on the original relocated bytecode with `popt`, telling it `facts` about its calls (the drivers pass
/// [`Obj::facts`]).
pub fn compile(insns: &[BpfInsn], facts: &dyn Facts, gopt: &str, popt: &str) -> Result<Compiled, String> {
    let t0 = Instant::now();
    let r = compile_inner(insns, facts, gopt, popt);
    crate::timing::note_compile(t0.elapsed().as_micros() as u64);
    r
}

fn compile_inner(insns: &[BpfInsn], facts: &dyn Facts, gopt: &str, popt: &str) -> Result<Compiled, String> {
    let t0 = Instant::now();
    let host = StdHost::new();
    let heap = Heap::new(&host, Limits::USERSPACE.max_bytes);
    let g = Gopt::parse(gopt).map_err(|e| format!("gopt: {e}"))?;
    let ctx = Ctx::new(&heap, Limits::USERSPACE, g.level).map_err(|e| e.to_string())?;
    let policy = Policy::permissive(&heap);
    let req = Request { input: Input::Bytecode(insns), gopt: g, popt, requested: true, func_starts: &[] };
    let r = driver::run(&ctx, facts, &policy, &req);
    let log = {
        let l = ctx.log.borrow();
        let (a, b) = l.parts();
        let mut v = a.to_vec();
        v.extend_from_slice(b);
        String::from_utf8_lossy(&v).into_owned()
    };
    match r {
        Ok(Outcome::Compiled(out)) => {
            let kept = kept_functions(insns, out.offsets.as_slice());
            if kept.contains(&false) {
                if let Ok(mut l) = LEFT_OUT.lock() {
                    let e = (insns_hash(insns), out.insns.as_slice().to_vec(), kept.clone());
                    if !l.contains(&e) {
                        l.push(e);
                    }
                }
            }
            Ok(Compiled {
                insns: out.insns.as_slice().to_vec(),
                origins: out.origins.as_slice().to_vec(),
                offsets: out.offsets.as_slice().to_vec(),
                kept,
                log,
                us: t0.elapsed().as_micros() as u64,
            })
        }
        Ok(Outcome::LoadOriginal(e)) => Err(format!("ePass failed open: {}", e.map_or("policy".to_string(), |e| e.to_string()))),
        Err(e) => Err(format!("ePass: {e}: {log}")),
    }
}

/// Whether a [`compile`] error says that a `clamp`/`remat` directive names no instruction of the function
/// its index belongs to (`epass_core::passes::util::resolve_directive`).
pub fn is_unresolved_directive(err: &str) -> bool {
    err.lines().next().is_some_and(|l| l.contains(epass_core::passes::util::UNRESOLVED))
}

/// Chain two origin tables: `outer[j]` maps a slot of a program compiled from
/// the output of an earlier compile (whose table is `inner`) back to the very
/// first program. `u32::MAX` means unknown.
pub fn compose_origins(outer: &[u32], inner: &[u32]) -> Vec<u32> {
    outer.iter().map(|&o| inner.get(o as usize).copied().unwrap_or(u32::MAX)).collect()
}

fn needs_state(p: &Parsed) -> bool {
    !matches!(p.class, ErrClass::TooLarge { .. } | ErrClass::InfiniteLoop { .. } | ErrClass::BackEdge { .. } | ErrClass::TooComplex | ErrClass::Other)
}

/// initialise maps, then `BPF_PROG_TEST_RUN` on every requested input (and hash the outputs).
fn post_load(o: &Obj, fd: &OwnedFd, cfg: &Config, runs: &mut Vec<(String, i64)>, run_out: &mut Vec<(u32, u64, u64)>) {
    use std::os::fd::AsRawFd;
    let fnv = |b: &[u8]| -> u64 { b.iter().fold(0xcbf29ce484222325u64, |h, &x| (h ^ u64::from(x)).wrapping_mul(0x100000001b3)) };
    for (mname, key, val) in &cfg.map_init {
        // SAFETY: libbpf C API on the open object; key/val buffers outlive the call.
        unsafe {
            let mut m = bpf::bpf_object__next_map(o.obj, std::ptr::null());
            while !m.is_null() {
                let n = CStr::from_ptr(bpf::bpf_map__name(m)).to_string_lossy().into_owned();
                if n == *mname || n.ends_with(mname.as_str()) {
                    let rc = bpf::bpf_map_update_elem(bpf::bpf_map__fd(m), key.as_ptr().cast(), val.as_ptr().cast(), 0);
                    if rc != 0 && cfg.verbose {
                        eprintln!("  map-init {n}: update failed rc={rc}");
                    }
                }
                m = bpf::bpf_object__next_map(o.obj, m);
            }
        }
    }
    for (ri, inp) in cfg.run_inputs.iter().enumerate() {
        let ctxin: Vec<u8> = cfg.run_ctx.get(ri).cloned().unwrap_or_default();
        let mut ctxout = vec![0u8; ctxin.len()];
        let mut out = vec![0u8; inp.len().max(256) + 256];
        let mut t = bpf::bpf_test_run_opts {
            sz: std::mem::size_of::<bpf::bpf_test_run_opts>() as _,
            ctx_in: if ctxin.is_empty() { std::ptr::null() } else { ctxin.as_ptr().cast() },
            ctx_size_in: ctxin.len() as u32,
            ctx_out: if ctxin.is_empty() { std::ptr::null_mut() } else { ctxout.as_mut_ptr().cast() },
            ctx_size_out: ctxin.len() as u32,
            data_in: if inp.is_empty() { std::ptr::null() } else { inp.as_ptr().cast() },
            data_size_in: inp.len() as u32,
            data_out: out.as_mut_ptr().cast(),
            data_size_out: out.len() as u32,
            repeat: 1,
            ..Default::default()
        };
        // SAFETY: valid fd, buffers outlive the call.
        let rc = unsafe { bpf::bpf_prog_test_run_opts(fd.as_raw_fd(), &mut t) };
        let hex: String = inp.iter().map(|b| format!("{b:02x}")).collect();
        runs.push((hex, if rc == 0 { i64::from(t.retval) } else { i64::from(rc) }));
        let n = (t.data_size_out as usize).min(out.len());
        run_out.push((t.data_size_out, fnv(&out[..n]), fnv(&ctxout)));
    }
}

/// Run the whole loop.
pub fn repair(cfg: &Config) -> Result<Report, String> {
    let o = open(cfg)?;
    let ranges: Option<Ranges> = match &cfg.ranges {
        Some(p) => Some(Ranges::load(p)?),
        None => None,
    };
    let t_loop = Instant::now();
    let mut rep = Report { orig_insns: o.insns.len(), ptype: o.ptype as u32, ..Default::default() };
    let mut dirs = Directives::default();
    let mut ps = PlanState::default();
    let mut origins: Option<Vec<u32>> = None;
    let mut cur: Vec<BpfInsn> = o.insns.clone();
    let mut prev_tried: Vec<Vec<BpfInsn>> = vec![o.insns.clone()];
    // ePass without directives re-encodes the program; a candidate that equals
    // it changed nothing and is not worth a verifier run.
    let mut base_cand: Option<(Vec<BpfInsn>, Vec<u32>)> = None;
    match compile(&o.insns, &o.facts, &cfg.gopt, &cfg.base_popt) {
        Ok(c) => {
            rep.baseline_insns = Some(c.insns.len());
            prev_tried.push(c.insns.clone());
            if c.insns != o.insns {
                base_cand = Some((c.insns, c.origins));
            }
        }
        Err(e) => rep.baseline_error = Some(e),
    }
    let calls = CallGraph::of(&o.insns);
    let mut orig_plan: Option<(vlog::Parsed, Option<u32>)> = None;
    let mut baseline_round = false;
    let mut action = "original program".to_string();
    let mut narrowing = false;
    let mut compile_us = 0u64;
    let mut n = 0u32;
    loop {
        // ---- load `cur`
        let lr = o.load(&cur, 1);
        let mut parsed = vlog::parse(&lr.log);
        let mut verifier_us = parsed.stats.verification_time_us;
        let mut total_ver = verifier_us.unwrap_or(0);
        let ok = lr.fd.is_some();
        let mut shown_log = lr.log.clone();
        if !ok && needs_state(&parsed) && !parsed.full_state {
            // Level 1 does not print untouched registers: re-verify at level 2
            // for the exact state before the failing instruction.
            let l2 = o.load(&cur, 2);
            let p2 = vlog::parse(&l2.log);
            total_ver += p2.stats.verification_time_us.unwrap_or(0);
            if p2.fail_insn == parsed.fail_insn {
                parsed = p2;
                shown_log = l2.log;
            }
        }
        let origin = parsed.fail_insn.map(|j| origins.as_ref().map_or(j, |t| t.get(j as usize).copied().unwrap_or(u32::MAX))).filter(|&x| x != u32::MAX);
        let msg = parsed.msgs.last().cloned().unwrap_or_default();
        rep.total_verifier_us += total_ver;
        rep.total_compile_us += compile_us;
        rep.rounds.push(Round {
            n,
            action: action.clone(),
            narrowing,
            insns: cur.len(),
            loaded: ok,
            errno: lr.errno,
            class: if ok { None } else { Some(parsed.class.clone()) },
            fail_insn: if ok { None } else { parsed.fail_insn },
            origin_insn: if ok { None } else { origin },
            fail_text: if ok { None } else { parsed.fail_text.clone() },
            msg: if ok { String::new() } else { msg },
            verifier_us,
            processed: parsed.stats.processed,
            compile_us,
            load_wall_us: lr.wall_us,
            popt: dirs.popt(),
        });
        let _ = verifier_us.take();
        if !ok {
            rep.last_log = shown_log;
        }
        if ok {
            if let Some(fd) = lr.fd.as_ref() {
                post_load(&o, fd, cfg, &mut rep.runs, &mut rep.run_out);
            }
            rep.loaded = true;
            rep.final_insns = cur.clone();
            rep.narrowed = rep.rounds.iter().any(|r| r.narrowing);
            rep.popt = dirs.popt();
            break;
        }
        if n >= cfg.max_rounds {
            rep.gave_up = Some(format!("round budget ({}) exhausted", cfg.max_rounds));
            break;
        }
        if n == 0 {
            if let Some((b, bo)) = base_cand.take() {
                orig_plan = Some((parsed.clone(), origin));
                cur = b;
                origins = Some(bo);
                action = "default pipeline".to_string();
                narrowing = false;
                baseline_round = true;
                n += 1;
                continue;
            }
        }
        let (parsed, origin) = if baseline_round {
            baseline_round = false;
            orig_plan.take().unwrap_or((parsed, origin))
        } else {
            (parsed, origin)
        };
        // ---- plan, compile, loop (skip candidates identical to one already tried)
        let mut produced = false;
        for _ in 0..8 {
            let dirs_before = dirs.clone();
            let pcx = PlanCtx { orig: &o.insns, ranges: ranges.as_ref(), calls: &calls };
            match plan_ctx(&parsed, origin, o.insns.len(), &mut ps, &mut dirs, &pcx) {
                Plan::GiveUp(why) => {
                    rep.gave_up = Some(why);
                    break;
                }
                Plan::Apply { what, narrowing: nw, .. } => {
                    let popt = [cfg.base_popt.as_str(), dirs.popt().as_str()].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(",");
                    match compile(&o.insns, &o.facts, &cfg.gopt, &popt) {
                        Err(e) if is_unresolved_directive(&e) => {
                            // The passes report a directive whose index names no instruction of the
                            // function that index belongs to as an error (before, they ignored it, or applied it to
                            // whatever instruction another function had at that local number). Forget it and keep
                            // the ladder step, as for a directive that produced code identical to an earlier attempt.
                            dirs = dirs_before;
                            if cfg.verbose {
                                eprintln!("  [{what}] names no instruction of its function ({}); escalating", e.lines().next().unwrap_or(""));
                            }
                            continue;
                        }
                        Err(e) => {
                            rep.gave_up = Some(format!("{what}: {e}"));
                            break;
                        }
                        Ok(c) => {
                            compile_us = c.us;
                            if prev_tried.contains(&c.insns) {
                                // The directive changed nothing: forget it, keep the ladder step.
                                dirs = dirs_before;
                                if cfg.verbose {
                                    eprintln!("  [{what}] produced code identical to an earlier attempt; escalating");
                                }
                                continue;
                            }
                            prev_tried.push(c.insns.clone());
                            cur = c.insns;
                            origins = Some(c.origins);
                            action = what;
                            narrowing = nw;
                            produced = true;
                            break;
                        }
                    }
                }
            }
        }
        if !produced {
            if rep.gave_up.is_none() {
                rep.gave_up = Some("no further candidate".into());
            }
            break;
        }
        n += 1;
    }
    rep.total_us = t_loop.elapsed().as_micros() as u64;
    if let (Some(path), true) = (&cfg.out, rep.loaded) {
        let bytes: Vec<u8> = rep.final_insns.iter().flat_map(|i| i.to_u64().to_le_bytes()).collect();
        std::fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(rep)
}

// ---------------------------------------------------------------------------------------------------------------
// Single-shot mode (`--apply`, `--raw`): compile the original relocated bytecode with a given popt (and
// optionally poisoned traps), load it once and report; used by the certificate and by the cross-kernel tests.

/// FNV-1a over the instruction stream. `fp_exact` ignores what depends on the loader's process or on the kernel's BTF ids
/// (map fd of a pseudo `ld_imm64`, kfunc ids); `fp_struct` keeps only opcode and registers (equal when two kernels differ
/// in CO-RE field offsets only).
pub fn fingerprints(insns: &[BpfInsn]) -> (u64, u64) {
    let (mut a, mut b) = (0xcbf29ce484222325u64, 0xcbf29ce484222325u64);
    let mix = |h: &mut u64, v: u64| {
        for k in 0..8 {
            *h = (*h ^ ((v >> (8 * k)) & 0xff)).wrapping_mul(0x100000001b3);
        }
    };
    for i in insns {
        let zero_imm = (i.code == 0x18 && i.src != 0) || (i.code == 0x85 && i.src == 2);
        mix(&mut a, u64::from(i.code) | u64::from(i.dst) << 8 | u64::from(i.src) << 16 | (i.off as u16 as u64) << 24 | if zero_imm { 0 } else { (i.imm as u32 as u64) << 40 });
        mix(&mut b, u64::from(i.code) | u64::from(i.dst) << 8 | u64::from(i.src) << 16);
    }
    (a, b)
}

/// Lower the bound of every `ptr:`/`size:` item of a `clamp(...)` directive by `k` (control: a guard that can fire).
pub fn tighten_popt(popt: &str, k: u64) -> String {
    let Some(a) = popt.find("clamp(") else { return popt.to_string() };
    let body_start = a + "clamp(".len();
    let Some(rel) = popt[body_start..].find(')') else { return popt.to_string() };
    let body = &popt[body_start..body_start + rel];
    let items: Vec<String> = body
        .split(';')
        .map(|it| {
            let mut f: Vec<String> = it.split(':').map(str::to_string).collect();
            if f.len() >= 4 && (f[0] == "ptr" || f[0] == "size") {
                if let Ok(m) = f[3].parse::<u64>() {
                    f[3] = m.saturating_sub(k).to_string();
                }
            }
            f.join(":")
        })
        .collect();
    format!("{}clamp({}){}", &popt[..a], items.join(";"), &popt[body_start + rel + 1..])
}

#[derive(Clone, Debug, Default)]
pub struct ApplyReport {
    pub ptype: u32,
    pub loaded: bool,
    pub errno: i32,
    pub msg: String,
    pub fail_insn: Option<u32>,
    pub origin_insn: Option<u32>,
    pub fail_text: Option<String>,
    pub orig_insns: usize,
    pub out_insns: usize,
    pub fp_exact: u64,
    pub fp_struct: u64,
    pub popt: String,
    pub processed: Option<u64>,
    /// Time of the ePass compile of the single-shot mode, microseconds (0 for `raw`).
    pub compile_us: u64,
    /// Wall clock of compile and load together (the object is already open).
    pub total_us: u64,
    pub log: String,
    pub out: Vec<BpfInsn>,
    pub runs: Vec<(String, i64)>,
    pub run_out: Vec<(u32, u64, u64)>,
    pub identical_to_original: bool,
}

/// Compile the original with `cfg.apply` (or load it unchanged when `raw`), load once at `cfg.level`.
pub fn apply(cfg: &Config, raw: bool) -> Result<ApplyReport, String> {
    let o = open(cfg)?;
    let t_apply = Instant::now();
    let mut rep = ApplyReport { orig_insns: o.insns.len(), ptype: o.ptype as u32, ..Default::default() };
    let (fa, fb) = fingerprints(&o.insns);
    rep.fp_exact = fa;
    rep.fp_struct = fb;
    let mut origins: Option<Vec<u32>> = None;
    let cur = if raw {
        o.insns.clone()
    } else {
        let mut popt = cfg.apply.clone().unwrap_or_default();
        if cfg.tighten > 0 {
            popt = tighten_popt(&popt, cfg.tighten);
        }
        let full = [cfg.base_popt.as_str(), popt.as_str()].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(",");
        rep.popt = full.clone();
        let c = compile(&o.insns, &o.facts, &cfg.gopt, &full)?;
        rep.compile_us = c.us;
        origins = Some(c.origins);
        c.insns
    };
    rep.identical_to_original = cur == o.insns;
    rep.out_insns = cur.len();
    let lr = o.load(&cur, cfg.level);
    rep.total_us = t_apply.elapsed().as_micros() as u64;
    let parsed = vlog::parse(&lr.log);
    rep.errno = lr.errno;
    rep.processed = parsed.stats.processed;
    rep.loaded = lr.fd.is_some();
    if !rep.loaded {
        rep.fail_insn = parsed.fail_insn;
        rep.origin_insn = parsed.fail_insn.map(|j| origins.as_ref().map_or(j, |t| t.get(j as usize).copied().unwrap_or(u32::MAX))).filter(|&x| x != u32::MAX);
        rep.fail_text = parsed.fail_text.clone();
        rep.msg = parsed.msgs.last().cloned().unwrap_or_default();
    }
    rep.log = lr.log.clone();
    if let Some(fd) = lr.fd.as_ref() {
        post_load(&o, fd, cfg, &mut rep.runs, &mut rep.run_out);
    }
    rep.out = cur;
    // `-o` of the single-shot mode also writes a program the kernel rejects (poisoned variants, inspection).
    if let Some(path) = &cfg.out {
        let bytes: Vec<u8> = rep.out.iter().flat_map(|i| i.to_u64().to_le_bytes()).collect();
        std::fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(rep)
}
