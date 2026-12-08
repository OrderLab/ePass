//! The C ABI end to end, through the exported `extern "C"` functions with
//! C-style hosts: return codes and dispositions, logs, offsets, IR input,
//! interruption, allocation failure and leak freedom.

use std::cell::Cell;
use std::ffi::{c_char, c_int, c_void};

use epass::*;
use epass_core::bpf::BpfInsn;
use epass_core::facts::DefaultFacts;
use epass_core::mem::FVec;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{compare, prog, run, Input};
use epass_std::StdHost;

/// A malloc host that counts, can fail the n-th allocation, and can ask
/// for interruption.
#[derive(Default)]
struct Counting {
    allocs: Cell<usize>,
    live: Cell<isize>,
    fail_at: Cell<Option<usize>>,
    interrupt: Cell<bool>,
    lines: std::cell::RefCell<Vec<String>>,
}

unsafe extern "C" fn c_alloc(ctx: *mut c_void, size: usize, align: usize) -> *mut c_void {
    let h = unsafe { &*(ctx as *const Counting) };
    let n = h.allocs.get();
    h.allocs.set(n + 1);
    if h.fail_at.get() == Some(n) {
        return std::ptr::null_mut();
    }
    h.live.set(h.live.get() + 1);
    unsafe { std::alloc::alloc(std::alloc::Layout::from_size_align(size, align).unwrap()).cast() }
}

unsafe extern "C" fn c_free(ctx: *mut c_void, p: *mut c_void, size: usize, align: usize) {
    let h = unsafe { &*(ctx as *const Counting) };
    h.live.set(h.live.get() - 1);
    unsafe { std::alloc::dealloc(p.cast(), std::alloc::Layout::from_size_align(size, align).unwrap()) };
}

unsafe extern "C" fn c_log(ctx: *mut c_void, _level: c_int, msg: *const c_char, len: usize) {
    let h = unsafe { &*(ctx as *const Counting) };
    let s = unsafe { std::slice::from_raw_parts(msg.cast::<u8>(), len) };
    h.lines.borrow_mut().push(String::from_utf8_lossy(s).into_owned());
}

unsafe extern "C" fn c_yield(ctx: *mut c_void) -> c_int {
    let h = unsafe { &*(ctx as *const Counting) };
    h.interrupt.get() as c_int
}

fn host_of(c: &Counting) -> epass_host {
    epass_host {
        ctx: c as *const Counting as *mut c_void,
        alloc: Some(c_alloc),
        free: Some(c_free),
        log: Some(c_log),
        now_ns: None,
        should_yield: Some(c_yield),
    }
}

fn insns_of(p: &[u64]) -> Vec<epass_insn> {
    p.iter().map(|&r| epass_insn::from(BpfInsn::from_u64(r))).collect()
}

fn to_u64(p: &[epass_insn]) -> Vec<u64> {
    p.iter().map(|&i| BpfInsn::from(i).to_u64()).collect()
}

struct Call<'a> {
    prog: &'a [u64],
    ir: &'a [u8],
    gopt: &'a str,
    popt: &'a str,
    policy: Option<&'a str>,
    facts: Option<&'a epass_facts>,
    requested: bool,
    /// The kernel's preset (`EPASS_PRESET_KERNEL`) instead of user space's.
    kernel: bool,
}

impl Default for Call<'_> {
    fn default() -> Self {
        Call { prog: &[], ir: &[], gopt: "", popt: "", policy: None, facts: None, requested: true, kernel: false }
    }
}

struct Res {
    rc: c_int,
    error: c_int,
    insns: Vec<u64>,
    offsets: Option<Vec<u32>>,
    log: String,
}

fn compile(c: &Counting, call: &Call<'_>) -> Res {
    let host = host_of(c);
    let insns = insns_of(call.prog);
    let input = epass_input {
        insns: if insns.is_empty() { std::ptr::null() } else { insns.as_ptr() },
        insn_cnt: insns.len() as u32,
        ir_len: call.ir.len() as u32,
        ir: call.ir.as_ptr().cast(),
        gopt: call.gopt.as_ptr().cast(),
        popt: call.popt.as_ptr().cast(),
        gopt_len: call.gopt.len() as u32,
        popt_len: call.popt.len() as u32,
        flags: if call.requested { EPASS_IN_REQUESTED } else { 0 },
        reserved: 0,
        func_starts: std::ptr::null(),
        func_cnt: 0,
        reserved2: 0,
    };
    let pol = call.policy.map(|s| epass_policy {
        str: s.as_ptr().cast(),
        len: s.len() as u32,
        preset: if call.kernel { EPASS_PRESET_KERNEL } else { EPASS_PRESET_USER },
        max_insns: 0,
        log_bytes: 0,
        max_bytes: 0,
        time_ns: 0,
    });
    let mut out = std::mem::MaybeUninit::<epass_output>::uninit();
    let rc = unsafe {
        epass_compile(
            &host,
            call.facts.map_or(std::ptr::null(), |f| f as *const _),
            pol.as_ref().map_or(std::ptr::null(), |p| p as *const _),
            &input,
            out.as_mut_ptr(),
        )
    };
    let mut out = unsafe { out.assume_init() };
    let slice = |p: *const epass_insn, n: u32| if p.is_null() { &[][..] } else { unsafe { std::slice::from_raw_parts(p, n as usize) } };
    let res = Res {
        rc,
        error: out.error,
        insns: to_u64(slice(out.insns, out.insn_cnt)),
        offsets: (!out.offsets.is_null()).then(|| unsafe { std::slice::from_raw_parts(out.offsets, out.offsets_cnt as usize) }.to_vec()),
        log: if out.log.is_null() {
            String::new()
        } else {
            let b = unsafe { std::slice::from_raw_parts(out.log.cast::<u8>(), out.log_len as usize + 1) };
            assert_eq!(b.last(), Some(&0), "log must be NUL-terminated");
            String::from_utf8_lossy(&b[..b.len() - 1]).into_owned()
        },
    };
    unsafe { epass_output_free(&mut out) };
    // Freeing twice is harmless.
    unsafe { epass_output_free(&mut out) };
    assert_eq!(c.live.get(), 0, "leaked host allocations");
    res
}

fn sample() -> Vec<u64> {
    prog![
        ldx(Size::DW, R2, R1, 0),
        mov64_imm(R3, 5),
        alu64_imm(Alu::Mul, R3, 3),
        alu64_reg(Alu::Add, R2, R3),
        jmp_imm(Jmp::Jgt, R2, 100, 2),
        mov64_reg(R0, R2),
        exit(),
        mov64_imm(R0, 1),
        exit()
    ]
}

fn ctx_input(v: u64) -> Input {
    Input { ctx: v.to_le_bytes().to_vec(), ..Input::default() }
}

#[test]
fn compiles_and_matches_the_interpreter() {
    let c = Counting::default();
    let p = sample();
    let r = compile(&c, &Call { prog: &p, gopt: "verbose=2", ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    assert!(r.log.contains("instructions"), "log: {}", r.log);
    for v in [0u64, 7, 99, 1000] {
        compare(&run(&p, &ctx_input(v)), &run(&r.insns, &ctx_input(v))).unwrap();
    }
    let offs = r.offsets.unwrap();
    assert_eq!(offs.len(), p.len() + 1);
    assert_eq!(offs[0], 0);
    assert_eq!(*offs.last().unwrap() as usize, r.insns.len());
    assert!(offs.iter().all(|&o| o as usize <= r.insns.len()));
    // const_prop folded r3 = 15: fewer instructions.
    assert!(r.insns.len() < p.len());
}

#[test]
fn policy_dispositions() {
    let c = Counting::default();
    let p = sample();
    // ePass off: load the original, no error.
    let r = compile(&c, &Call { prog: &p, policy: Some("mode=off"), ..Call::default() });
    assert_eq!((r.rc, r.error), (1, 0));
    assert!(r.insns.is_empty());
    // opt-in without a request: skipped.
    let r = compile(&c, &Call { prog: &p, policy: Some("mode=optin"), requested: false, ..Call::default() });
    assert_eq!((r.rc, r.error), (1, 0));
    // always: runs without a request.
    let r = compile(&c, &Call { prog: &p, policy: Some("mode=always"), requested: false, ..Call::default() });
    assert_eq!(r.rc, 0);
    // A loader asking for a denied pass, or touching a forced one: EPERM.
    let r = compile(&c, &Call { prog: &p, policy: Some("-const_prop"), popt: "const_prop", ..Call::default() });
    assert_eq!(r.rc, -1, "log: {}", r.log);
    let r = compile(&c, &Call { prog: &p, policy: Some("+dump_ir"), popt: "!dump_ir", ..Call::default() });
    assert_eq!(r.rc, -1);
    // Loader popt forbidden.
    let r = compile(&c, &Call { prog: &p, policy: Some("user_popt=0"), popt: "dump_ir", ..Call::default() });
    assert_eq!(r.rc, -1);
    // Malformed policy or options: EINVAL, explained in the log.
    let r = compile(&c, &Call { prog: &p, policy: Some("mode=sometimes"), ..Call::default() });
    assert_eq!(r.rc, -22);
    let r = compile(&c, &Call { prog: &p, gopt: "frobnicate", ..Call::default() });
    assert_eq!(r.rc, -22);
    assert!(r.log.contains("gopt"), "log: {}", r.log);
    let r = compile(&c, &Call { prog: &p, popt: "nosuchpass", ..Call::default() });
    assert_eq!(r.rc, -22);
}

/// A loader-only pass (`arena_lower`: the loader replaces the arena map)
/// runs for a user-space host and is refused by the kernel's preset, which
/// also refuses a policy that forces it.
#[test]
fn the_kernel_refuses_a_loader_only_pass() {
    let c = Counting::default();
    let p = sample();
    let popt = "arena_lower(fd=3,size=4096)";
    let r = compile(&c, &Call { prog: &p, policy: Some("mode=optin"), popt, ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    let r = compile(&c, &Call { prog: &p, policy: Some("mode=optin"), popt, kernel: true, ..Call::default() });
    assert_eq!(r.rc, -1, "log: {}", r.log);
    assert!(r.log.contains("loader-only"), "log: {}", r.log);
    let r = compile(&c, &Call { prog: &p, policy: Some("mode=optin"), popt: "!arena_lower", kernel: true, ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    let r = compile(&c, &Call { prog: &p, policy: Some("+arena_lower"), kernel: true, ..Call::default() });
    assert_eq!(r.rc, -22, "log: {}", r.log);
    let check = |s: &str| unsafe { epass_policy_check(epass_default_host(), s.as_ptr().cast(), s.len() as u32) };
    assert_eq!(check("+arena_lower"), -22);
    assert_eq!(check("-arena_lower"), 1 | EPASS_POLICY_IR | EPASS_POLICY_USER_POPT);
}

#[test]
fn failures_open_or_closed() {
    let c = Counting::default();
    // An instruction ePass does not support (an ePass-internal call outside
    // IR): optional passes fail open.
    let p = prog![epass_core::bpf::BpfInsn::new(0x85, 0, 6, 0, 1).to_u64(), exit()];
    let r = compile(&c, &Call { prog: &p, ..Call::default() });
    assert_eq!((r.rc, r.error), (1, -95), "log: {}", r.log);
    assert!(r.log.contains("unsupported"), "log: {}", r.log);
    // A forced pass fails closed.
    let r = compile(&c, &Call { prog: &p, policy: Some("+dump_ir"), ..Call::default() });
    assert_eq!(r.rc, -95);
    // Without unknown-call permission, an unknown helper is unsupported.
    let facts = epass_facts { ctx: std::ptr::null_mut(), prog_type: 0, isa: 4, flags: 0, helper: None, kfunc: None, kfunc_role: None, expected_attach_type: 0, reserved: 0, map: None };
    let p = prog![mov64_imm(R1, 1), call(250), exit()];
    let r = compile(&c, &Call { prog: &p, facts: Some(&facts), ..Call::default() });
    assert_eq!((r.rc, r.error), (1, -95));
    let r = compile(&c, &Call { prog: &p, ..Call::default() });
    assert_eq!(r.rc, 0, "NULL facts accept unknown calls: {}", r.log);
}

unsafe extern "C" fn only_lookup(_ctx: *mut c_void, id: i32, sig: *mut epass_sig) -> c_int {
    if id != 1 {
        return -1;
    }
    unsafe { *sig = epass_sig { nargs: 2, optional_from: 2, ret: 1, reserved: 0 } };
    0
}

#[test]
fn helper_facts_come_from_the_host() {
    let c = Counting::default();
    let facts = epass_facts { ctx: std::ptr::null_mut(), prog_type: 0, isa: 4, flags: 0, helper: Some(only_lookup), kfunc: None, kfunc_role: None, expected_attach_type: 0, reserved: 0, map: None };
    let ok = prog![ld_map_fd(R1, 1), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -8), st(Size::DW, R10, -8, 0), call(1), mov64_imm(R0, 0), exit()];
    let r = compile(&c, &Call { prog: &ok, facts: Some(&facts), ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    // Helper 2 is in the built-in table, but this host does not know it.
    let bad = prog![mov64_imm(R1, 0), mov64_imm(R2, 0), call(2), exit()];
    let r = compile(&c, &Call { prog: &bad, facts: Some(&facts), ..Call::default() });
    assert_eq!((r.rc, r.error), (1, -95));
}

unsafe extern "C" fn map0_is_64(_ctx: *mut c_void, imm: u32, vs: *mut u32) -> c_int {
    if imm != 0 {
        return -1;
    }
    unsafe { *vs = 64 };
    0
}

#[test]
fn map_value_sizes_come_from_the_host() {
    let c = Counting::default();
    // p = lookup(map 0, &key); if p: return p[ctx.u32[0]]
    let p = prog![
        mov64_reg(R6, R1),
        st(Size::W, R10, -4, 0),
        mov64_reg(R2, R10),
        alu64_imm(Alu::Add, R2, -4),
        ld_map_fd(R1, 0),
        call(1),
        jmp_imm(Jmp::Jeq, R0, 0, 3),
        ldx(Size::W, R3, R6, 0),
        alu64_reg(Alu::Add, R0, R3),
        ldx(Size::B, R0, R0, 0),
        exit()
    ];
    let mut facts = epass_facts { ctx: std::ptr::null_mut(), prog_type: 0, isa: 4, flags: EPASS_FACTS_UNKNOWN_CALLS, helper: None, kfunc: None, kfunc_role: None, expected_attach_type: 0, reserved: 0, map: Some(map0_is_64) };
    let r = compile(&c, &Call { prog: &p, gopt: "verbose=2", popt: "pointer_check(map)", facts: Some(&facts), ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    assert!(r.log.contains("1 bounds checks inserted"), "log: {}", r.log);
    facts.map = None;
    let r = compile(&c, &Call { prog: &p, gopt: "verbose=2", popt: "pointer_check(map)", facts: Some(&facts), ..Call::default() });
    assert!(r.log.contains("1 map accesses of unknown value size"), "log: {}", r.log);
}

/// A kernel host: the verifier's prototype of bpf_trace_printk checks only
/// its first two arguments (the format arguments are `ARG_DONTCARE`).
unsafe extern "C" fn printk_checks_two(_ctx: *mut c_void, id: i32, sig: *mut epass_sig) -> c_int {
    if id != 6 {
        return -1;
    }
    unsafe { *sig = epass_sig { nargs: 2, optional_from: 2, ret: 0, reserved: 0 } };
    0
}

#[test]
fn a_helper_keeps_the_arguments_its_prototype_does_not_check() {
    let c = Counting::default();
    let facts = epass_facts { ctx: std::ptr::null_mut(), prog_type: 0, isa: 4, flags: 0, helper: Some(printk_checks_two), kfunc: None, kfunc_role: None, expected_attach_type: 0, reserved: 0, map: None };
    // bpf_trace_printk("%d", 3, 42): the helper reads r3, the verifier does not check it.
    let p = prog![
        st(Size::W, R10, -8, 0x6425),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -8),
        mov64_imm(R2, 3),
        mov64_imm(R3, 42),
        call(6),
        mov64_imm(R0, 0),
        exit()
    ];
    let r = compile(&c, &Call { prog: &p, facts: Some(&facts), ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    let call = r.insns.iter().position(|&i| i == call(6)).expect("the call");
    assert!(r.insns[..call].contains(&mov64_imm(R3, 42)), "r3 = 42 is gone: {:x?}", r.insns);
}

#[test]
fn ir_blob_input() {
    let c = Counting::default();
    let p = sample();
    let blob = {
        let host = StdHost::new();
        let heap = Heap::new(&host, 1 << 26);
        let ctx = Ctx::new(&heap, Limits::USERSPACE, Level::Warn).unwrap();
        let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
        let f = epass_core::lift::lift(&insns, &DefaultFacts::default(), &ctx).unwrap();
        let mut out = FVec::new(&heap);
        epass_core::bin::encode(&f, &mut out).unwrap();
        out.as_slice().to_vec()
    };
    let r = compile(&c, &Call { ir: &blob, ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    assert!(r.offsets.is_none());
    for v in [0u64, 99, 1000] {
        compare(&run(&p, &ctx_input(v)), &run(&r.insns, &ctx_input(v))).unwrap();
    }
    // Policy forbids IR, or ePass is off: IR cannot fall back.
    assert_eq!(compile(&c, &Call { ir: &blob, policy: Some("ir=0"), ..Call::default() }).rc, -1);
    assert_eq!(compile(&c, &Call { ir: &blob, policy: Some("mode=off"), ..Call::default() }).rc, -1);
    // Corrupt IR fails closed.
    let mut bad = blob.clone();
    bad[40] ^= 0xff;
    let r = compile(&c, &Call { ir: &bad, ..Call::default() });
    assert!(r.rc < 0, "corrupt IR must be rejected, got {}", r.rc);
    // Both inputs at once.
    assert_eq!(compile(&c, &Call { prog: &p, ir: &blob, ..Call::default() }).rc, -22);
}

#[test]
fn interrupt_rejects() {
    let c = Counting::default();
    c.interrupt.set(true);
    // Long enough to reach a yield point.
    let mut p = Vec::new();
    for k in 0..3000 {
        p.extend(prog![alu64_imm(Alu::Add, R0, k)]);
    }
    p.extend(prog![exit()]);
    p.insert(0, prog![mov64_imm(R0, 0)][0]);
    let r = compile(&c, &Call { prog: &p, ..Call::default() });
    assert_eq!(r.rc, -4, "log: {}", r.log);
}

#[test]
fn every_allocation_failure_is_clean() {
    let p = sample();
    let total = {
        let c = Counting::default();
        assert_eq!(compile(&c, &Call { prog: &p, gopt: "verbose=3", ..Call::default() }).rc, 0);
        c.allocs.get()
    };
    assert!(total > 10);
    let mut tally = [0usize; 3];
    for k in 0..total {
        let c = Counting::default();
        c.fail_at.set(Some(k));
        let r = compile(&c, &Call { prog: &p, gopt: "verbose=3", ..Call::default() });
        // Fails cleanly (ENOMEM, or open with ENOMEM), or succeeded because
        // the failed allocation was only the log copy.
        assert!(r.rc == -12 || (r.rc == 1 && r.error == -12) || r.rc == 0, "alloc {k}: rc {} error {}", r.rc, r.error);
        tally[match r.rc { -12 => 0, 1 => 1, _ => 2 }] += 1;
        if r.rc == 0 {
            // Only the final log copy may fail without affecting the result.
            assert_eq!(k, total - 1, "alloc {k} failed but compilation succeeded");
            assert!(r.log.is_empty());
        }
    }
    // Early failures reject (heap/log setup), later ones fail open.
    assert!(tally[0] >= 1 && tally[1] > total / 2, "tally {tally:?} of {total}");
}

#[test]
fn null_arguments() {
    let c = Counting::default();
    let host = host_of(&c);
    let mut out = std::mem::MaybeUninit::<epass_output>::uninit();
    assert_eq!(unsafe { epass_compile(&host, std::ptr::null(), std::ptr::null(), std::ptr::null(), out.as_mut_ptr()) }, -22);
    unsafe { epass_output_free(out.as_mut_ptr()) };
    assert_eq!(unsafe { epass_compile(std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null_mut()) }, -22);
    unsafe { epass_output_free(std::ptr::null_mut()) };
    // An empty program.
    assert_eq!(compile(&c, &Call::default()).rc, -22);
}

#[test]
fn default_host_works() {
    let p = sample();
    let insns = insns_of(&p);
    let input = epass_input {
        insns: insns.as_ptr(),
        insn_cnt: insns.len() as u32,
        ir_len: 0,
        ir: std::ptr::null(),
        gopt: std::ptr::null(),
        popt: std::ptr::null(),
        gopt_len: 0,
        popt_len: 0,
        flags: EPASS_IN_REQUESTED,
        reserved: 0,
        func_starts: std::ptr::null(),
        func_cnt: 0,
        reserved2: 0,
    };
    let mut out = std::mem::MaybeUninit::<epass_output>::uninit();
    let rc = unsafe { epass_compile(epass_default_host(), std::ptr::null(), std::ptr::null(), &input, out.as_mut_ptr()) };
    assert_eq!(rc, 0);
    unsafe { epass_output_free(out.as_mut_ptr()) };
}

#[test]
fn policy_check_summarizes() {
    let check = |s: &str| unsafe { epass_policy_check(epass_default_host(), s.as_ptr().cast(), s.len() as u32) };
    assert_eq!(check(""), 1 | EPASS_POLICY_IR | EPASS_POLICY_USER_POPT);
    assert_eq!(check("mode=off"), EPASS_POLICY_IR | EPASS_POLICY_USER_POPT);
    assert_eq!(check("mode=always,ir=0,user_popt=0"), 2);
    assert_eq!(check("+dump_ir,ir=0") & (EPASS_POLICY_FORCED | EPASS_POLICY_IR), EPASS_POLICY_FORCED);
    assert_eq!(check("mode=sometimes"), -22);
    assert_eq!(check("+nosuchpass"), -22);
    assert_eq!(unsafe { epass_policy_check(std::ptr::null(), std::ptr::null(), 0) }, -22);
}

// ---------------------------------------------------------------- void kfuncs

unsafe extern "C" fn void_kfunc(_ctx: *mut c_void, btf_id: i32, _fd_idx: i16, sig: *mut epass_sig) -> c_int {
    // kfunc 100 returns void, every other kfunc is unknown to this host
    if btf_id != 100 {
        return 1;
    }
    unsafe { *sig = epass_sig { nargs: 5, optional_from: 0, ret: 4, reserved: 0 } };
    0
}

#[test]
fn a_kfunc_the_host_declares_void_leaves_r0_undefined() {
    // the other path keeps its return value in a callee-saved register, the
    // void path (kfunc 100) reaches the same exit:
    //   r7 = ktime; if (ctx[0] == 0) { kfunc_100(ctx) } else { r0 = ktime + 1 }  exit
    let p = prog![
        mov64_reg(R6, R1),
        ldx(Size::DW, R8, R6, 0),
        call(5),
        mov64_reg(R7, R0),
        jmp_imm(Jmp::Jne, R8, 0, 3),
        mov64_reg(R1, R6),
        BpfInsn::new(0x85, 0, 2, 0, 100).to_u64(),
        ja(3),
        call(5),
        mov64_reg(R0, R7),
        alu64_imm(Alu::Add, R0, 1),
        exit()
    ];
    let facts = epass_facts {
        ctx: std::ptr::null_mut(),
        prog_type: 0,
        isa: 0,
        flags: EPASS_FACTS_UNKNOWN_CALLS,
        helper: None,
        kfunc: Some(void_kfunc),
        kfunc_role: None,
        expected_attach_type: 0,
        reserved: 0,
        map: None,
    };
    // the instruction after the kfunc call must not be a copy of r0
    let reads_r0_after_call = |insns: &[u64]| {
        let v: Vec<BpfInsn> = insns.iter().map(|&x| BpfInsn::from_u64(x)).collect();
        let k = v.iter().position(|i| i.code == 0x85 && i.src == 2).expect("kfunc call kept");
        let next = v[k + 1];
        next.code & 7 == 7 && next.code & 8 != 0 && next.src == 0
    };
    let c = Counting::default();
    let r = compile(&c, &Call { prog: &p, facts: Some(&facts), ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    assert!(!reads_r0_after_call(&r.insns), "r0 copied after the void kfunc: {:x?}", r.insns);
    // control: a host that does not know the kfunc (the userspace default)
    // treats its result as a value, and the pipeline copies it
    let r2 = compile(&c, &Call { prog: &p, ..Call::default() });
    assert_eq!(r2.rc, 0, "log: {}", r2.log);
    assert!(reads_r0_after_call(&r2.insns), "control no longer shows the copy: {:x?}", r2.insns);
}

// ---------------------------------------------------------- kfunc roles

const ITER_NEW: i32 = 200;
const ITER_NEXT: i32 = 201;
const ITER_DESTROY: i32 = 202;

unsafe extern "C" fn iter_kfunc(_ctx: *mut c_void, btf_id: i32, _fd_idx: i16, sig: *mut epass_sig) -> c_int {
    let (nargs, ret) = match btf_id {
        ITER_NEW => (3, 0u8),
        ITER_NEXT => (1, 3u8),
        ITER_DESTROY => (1, 4u8), // scalar, pointer, void
        _ => return 1,
    };
    unsafe { *sig = epass_sig { nargs, optional_from: nargs, ret, reserved: 0 } };
    0
}

unsafe extern "C" fn iter_role(_ctx: *mut c_void, btf_id: i32, fd_idx: i16, r: *mut epass_kfunc_role) -> c_int {
    let role = match btf_id {
        ITER_NEW => EPASS_KFUNC_ITER_NEW,
        ITER_NEXT => EPASS_KFUNC_ITER_NEXT,
        ITER_DESTROY => EPASS_KFUNC_ITER_DESTROY,
        _ => return 1,
    };
    unsafe { *r = epass_kfunc_role { role, reserved: 0, partner_fd_idx: fd_idx, partner_btf_id: ITER_DESTROY } };
    0
}

#[test]
fn a_host_that_names_the_iterator_kfuncs_gets_the_iterator_destroyed_on_a_throw_path() {
    // it = new(fp-8, 0, ctx[0]); while (next(it)) { j = 0; while (j < ctx[1]) j++; } destroy(it); exit
    let kc = |id: i32| BpfInsn::new(0x85, 0, 2, 0, id).to_u64();
    let p = prog![
        ldx(Size::W, R6, R1, 0),
        ldx(Size::W, R7, R1, 4),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -8),
        mov64_imm(R2, 0),
        mov64_reg(R3, R6),
        kc(ITER_NEW),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -8),
        kc(ITER_NEXT),
        jmp_imm(Jmp::Jeq, R0, 0, 4),
        mov64_imm(R9, 0),
        jmp_reg(Jmp::Jge, R9, R7, 2),
        alu64_imm(Alu::Add, R9, 1),
        ja(-3),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -8),
        kc(ITER_DESTROY),
        mov64_imm(R0, 0),
        exit()
    ];
    // (the jump at 10 goes to the destroy at 15; the inner loop's exit at 12 to 15 too)
    let destroys = |insns: &[u64]| insns.iter().filter(|&&x| BpfInsn::from_u64(x) == BpfInsn::new(0x85, 0, 2, 0, ITER_DESTROY)).count();
    let mut facts = epass_facts {
        ctx: std::ptr::null_mut(),
        prog_type: 0,
        isa: 0,
        flags: EPASS_FACTS_UNKNOWN_CALLS,
        helper: None,
        kfunc: Some(iter_kfunc),
        kfunc_role: Some(iter_role),
        expected_attach_type: 0,
        reserved: 0,
        map: None,
    };
    let c = Counting::default();
    let r = compile(&c, &Call { prog: &p, popt: "loop_counter(8)", facts: Some(&facts), ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    assert_eq!(destroys(&r.insns), 2, "the throw path destroys the iterator: {:x?}", r.insns);
    // A host without the callback (the kernel glue before it had one): the
    // old output, and the log says why the iterator is not released.
    facts.kfunc_role = None;
    let r = compile(&c, &Call { prog: &p, popt: "loop_counter(8)", facts: Some(&facts), ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    assert_eq!(destroys(&r.insns), 1, "{:x?}", r.insns);
    assert!(r.log.contains("does not say what the kfunc called at insn 6 opens"), "log: {}", r.log);
}

/// The loader's remapping of `func_info` / `line_info` record offsets
/// through `offsets` (`epass_remap_recs` in the libbpf hook): a record whose
/// new offset is not below `insn_cnt` is dropped, the rest are sorted stably
/// by the new offset and the first record of each offset is kept.
fn remap_record_offsets(recs: &[u32], offsets: &[u32], insn_cnt: usize) -> Vec<(u32, usize)> {
    let mut keys: Vec<(u32, usize)> =
        recs.iter().enumerate().filter_map(|(i, &off)| offsets.get(off as usize).filter(|&&o| (o as usize) < insn_cnt).map(|&o| (o, i))).collect();
    keys.sort_unstable();
    keys.dedup_by_key(|k| k.0);
    keys
}

#[test]
fn a_function_without_references_is_left_out_with_its_records() {
    // main: r6 = ctx; r1 = 0; if r1 == 0 goto +1; call g; r1 = *(u64 *)(r6 + 0); call f; exit
    // f (slot 7): r0 = r1 * 3; exit         g (slot 10): r0 = r1 + 9; exit
    // The call of g folds away; g is not emitted, its slots map to the end,
    // and the loader's remapping keeps exactly one func_info record per
    // function left (the verifier compares the counts and the offsets).
    let p = prog![
        mov64_reg(R6, R1),
        mov64_imm(R1, 0),
        jmp_imm(Jmp::Jeq, R1, 0, 1),
        call_local(6),
        ldx(Size::DW, R1, R6, 0),
        call_local(1),
        exit(),
        mov64_reg(R0, R1),
        alu64_imm(Alu::Mul, R0, 3),
        exit(),
        mov64_reg(R0, R1),
        alu64_imm(Alu::Add, R0, 9),
        exit()
    ];
    let c = Counting::default();
    let r = compile(&c, &Call { prog: &p, ..Call::default() });
    assert_eq!(r.rc, 0, "log: {}", r.log);
    let offs = r.offsets.unwrap();
    let n = r.insns.len();
    assert!(offs[10..13].iter().all(|&o| o as usize == n), "g's slots map to the end: {offs:?}");
    let ld_func = |i: &BpfInsn| i.code == 0x18 && i.src == 4;
    let out: Vec<BpfInsn> = r.insns.iter().map(|&x| BpfInsn::from_u64(x)).collect();
    assert!(!out.iter().any(ld_func), "no function reference may be added: {:x?}", r.insns);
    // func_info: one record per original function (main, f, g); line_info:
    // one record per slot.
    let finfo = remap_record_offsets(&[0, 7, 10], &offs, n);
    let calls: Vec<usize> = out.iter().enumerate().filter(|(_, i)| i.code == 0x85 && i.src == 1).map(|(k, i)| (k as i64 + i.imm as i64 + 1) as usize).collect();
    assert_eq!(calls.len(), 1, "{:x?}", r.insns);
    assert_eq!(finfo, vec![(0, 0), (calls[0] as u32, 1)], "func_info records left: main and f, at their new starts");
    let linfo = remap_record_offsets(&(0..13).collect::<Vec<u32>>(), &offs, n);
    assert!(linfo.iter().all(|&(_, i)| i < 10), "no line_info record of g is left: {linfo:?}");
    assert!(linfo.iter().any(|&(o, _)| o as usize == calls[0]), "f keeps a line_info record at its start");
    for v in [0u64, 7, 99] {
        compare(&run(&p, &ctx_input(v)), &run(&r.insns, &ctx_input(v))).unwrap();
    }
}

/// `ret_range` forced by the administrator takes the program type and, when the host flags it, the expected
/// attach type from `epass_facts` (cgroup_skb: [0, 3] on egress and when the attach type is unknown, [0, 1]
/// otherwise).
#[test]
fn ret_range_takes_the_program_type_and_attach_type_from_the_host() {
    let c = Counting::default();
    let p = prog![ldx(Size::DW, R0, R1, 0), exit()];
    let run_with = |facts: &epass_facts, x: u64| {
        let r = compile(&c, &Call { prog: &p, facts: Some(facts), policy: Some("+ret_range"), requested: false, ..Call::default() });
        assert_eq!(r.rc, 0, "log: {}", r.log);
        run(&r.insns, &ctx_input(x)).r0()
    };
    let mut facts = epass_facts {
        ctx: std::ptr::null_mut(),
        prog_type: 8,
        isa: 4,
        flags: EPASS_FACTS_UNKNOWN_CALLS,
        helper: None,
        kfunc: None,
        kfunc_role: None,
        expected_attach_type: 0,
        reserved: 0,
        map: None,
    };
    // attach type not given: the union [0, 3]
    assert_eq!(run_with(&facts, 3), Some(3));
    assert_eq!(run_with(&facts, 4), Some(0));
    // BPF_CGROUP_INET_INGRESS (0), flagged: [0, 1]
    facts.flags |= EPASS_FACTS_ATTACH_TYPE;
    assert_eq!(run_with(&facts, 1), Some(1));
    assert_eq!(run_with(&facts, 2), Some(0));
    // no program type: nothing to check
    facts.prog_type = 0;
    assert_eq!(run_with(&facts, 9), Some(9));
}
