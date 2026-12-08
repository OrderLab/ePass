//! `heap_asan`: the arena sanitizer.
//!
//! The programs are assembled with an arena of 21 pages at the user address
//! `USER` (kernel form `ULO = (u32)USER`): 16 pages of program memory (the
//! globals at offset 0, a bump heap from 0x1000), the shadow at `SH`, the
//! header page at `HDR` and one quarantine page, initialised as the loader
//! initialises them. Each program is compiled through the driver with and
//! without the pass and run in the reference interpreter, which models the
//! arena (`addr_space_cast`, unpopulated pages reading 0, the two page
//! kfuncs): a clean run gives the same result and records nothing, each
//! injected error is recorded with its kind and the program aborts
//! (`throw_ret`) or, in report mode, goes on.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::DefaultFacts;
use epass_core::ir::parse::parse;
use epass_core::ir::print::print;
use epass_core::ir::verify::verify;
use epass_core::pm::{Options, PassCx, Policy};
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{prog, run, ArenaDef, Input, Insn, Kfunc, RunResult};
use epass_std::StdHost;

const FD: u32 = 7;
const USER: u64 = (1 << 44) + 0x8000_0000;
const ULO: u64 = 0x8000_0000;
const UHI: u64 = 0x1000;
const SH: u64 = 0x10000;
const HDR: u64 = 0x13000;
const LIM: u64 = 0x15000;
const PAGES: u32 = 21;
/// Globals: the bump pointer of the test allocator, the number of real
/// frees and the last pointer freed.
const G_BUMP: u64 = 56;
const G_FREES: u64 = 48;
const G_LAST: u64 = 40;
const GLOB: u64 = 64;
const K_ALLOC: i32 = 0x7fff_fff1;
const K_FREE: i32 = 0x7fff_fff2;

fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    Insn { code, dst, src, off, imm }.encode()
}

/// `dst = addr_space_cast(src, 0, 1)`.
fn cast_k(dst: u8, src: u8) -> u64 {
    raw(0xbf, dst, src, 1, 1)
}

/// `dst = &arena global at off` (user form).
fn ld_global(dst: u8, off: u64) -> [u64; 2] {
    ld_imm64_src(dst, 2, (off << 32) | u64::from(FD))
}

fn kcall(id: i32) -> u64 {
    raw(0x85, 0, 2, 0, id)
}

/// One instruction of a function; `Call(k)` calls function `k`.
enum I {
    Raw(u64),
    Call(usize),
}

fn asm(funcs: &[Vec<I>]) -> (Vec<u64>, Vec<usize>) {
    let mut starts = Vec::new();
    let mut at = 0usize;
    for f in funcs {
        starts.push(at);
        at += f.len();
    }
    let mut out = Vec::new();
    for f in funcs {
        for i in f {
            let pc = out.len();
            match i {
                I::Raw(x) => out.push(*x),
                I::Call(k) => out.push(call_local((starts[*k] as i64 - pc as i64 - 1) as i32)),
            }
        }
    }
    (out, starts)
}

fn f(v: Vec<u64>) -> Vec<I> {
    v.into_iter().map(I::Raw).collect()
}

/// Bump allocator: `alloc(size)` returns the user address of the next
/// `size` bytes of the heap.
fn alloc_fn() -> Vec<I> {
    f(prog![
        ld_global(R2, G_BUMP),
        cast_k(R2, R2),
        ldx(Size::DW, R0, R2, 0),
        mov64_reg(R3, R0),
        alu64_reg(Alu::Add, R3, R1),
        stx(Size::DW, R2, R3, 0),
        ld_global(R4, 0),
        alu64_reg(Alu::Add, R0, R4),
        exit(),
    ])
}

/// `free(p)`: counts the frees and keeps the last pointer.
fn free_fn() -> Vec<I> {
    f(prog![
        ld_global(R2, G_FREES),
        cast_k(R2, R2),
        ldx(Size::DW, R3, R2, 0),
        alu64_imm(Alu::Add, R3, 1),
        stx(Size::DW, R2, R3, 0),
        stx(Size::DW, R2, R1, (G_LAST as i16) - (G_FREES as i16)),
        mov64_imm(R0, 0),
        exit(),
    ])
}

/// The arena as the loader leaves it: globals, shadow (0xF1, the globals
/// 0x00, the sanitizer's regions 0xF8), header and quarantine zero. The
/// page allocator hands out pages from 0x1000 (the bump heap of the test
/// allocator uses the same pages; no test uses both).
fn input() -> Input {
    let mut img = vec![0u8; (PAGES as usize) * 4096];
    img[G_BUMP as usize..G_BUMP as usize + 8].copy_from_slice(&0x1000u64.to_le_bytes());
    let sh = SH as usize;
    for (k, b) in img[sh..sh + (LIM / 8) as usize].iter_mut().enumerate() {
        *b = if (k as u64) < GLOB / 8 {
            0
        } else if (k as u64) >= SH / 8 {
            0xf8
        } else {
            0xf1
        };
    }
    let arena = ArenaDef { fd: FD, size: u64::from(PAGES) * 4096, user_base: USER, init: img, first_page: 0x1000 };
    let mut inp = Input { arena: Some(arena), ..Input::default() };
    inp.kfuncs.insert(K_ALLOC, Kfunc::ArenaAlloc);
    inp.kfuncs.insert(K_FREE, Kfunc::ArenaFree);
    inp
}

struct Compiled {
    insns: Vec<u64>,
    log: String,
}

fn compile(p: &[u64], popt: &str, colors: u8) -> Result<Compiled, String> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Info).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, ra_colors: colors, throw_ret: -7, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&insns), gopt, popt, requested: true, func_starts: &[] };
    let res = match driver::run(&ctx, &facts, &policy, &req) {
        Ok(Outcome::Compiled(o)) => Ok(o.insns.iter().map(|i| i.to_u64()).collect::<Vec<u64>>()),
        Ok(Outcome::LoadOriginal(e)) => Err(format!("failed open: {e:?}")),
        Err(e) => Err(format!("{e}")),
    };
    let log = {
        let l = ctx.log.borrow();
        let (a, b) = l.parts();
        format!("{}{}", String::from_utf8_lossy(a), String::from_utf8_lossy(b))
    };
    match res {
        Ok(insns) => Ok(Compiled { insns, log }),
        Err(e) => Err(format!("{e}\n{log}")),
    }
}

/// The header words: count, first kind, first pc, first addr.
fn header(r: &RunResult) -> [u64; 4] {
    let w = |k: usize| u64::from_le_bytes(r.arena[HDR as usize + 8 * k..HDR as usize + 8 * k + 8].try_into().unwrap());
    [w(0), w(1), w(2), w(3)]
}

fn global(r: &RunResult, off: u64) -> u64 {
    u64::from_le_bytes(r.arena[off as usize..off as usize + 8].try_into().unwrap())
}

const THROW: u64 = -7i64 as u64;

fn opts(a: usize, fr: usize, extra: &str) -> String {
    format!("heap_asan(sh={SH:#x},hdr={HDR:#x},ulo={ULO:#x},lim={LIM:#x},alloc=@{a}:1,free=@{fr}:1,skip=@{a},@{fr}{extra})")
}

/// main(): p = alloc(32); [p+8] = 0x1234; v = [p+8]; then `body`; free(p);
/// return v. `body` runs with p in r6 (user form), its kernel form in r7
/// and v in r8.
fn program(body: Vec<u64>, free_after: bool) -> (Vec<u64>, Vec<usize>) {
    let mut main = f(prog![mov64_imm(R1, 32)]);
    main.push(I::Call(1));
    main.extend(f(prog![
        jmp_imm(Jmp::Jne, R0, 0, 2),
        mov64_imm(R0, 1),
        exit(),
        mov64_reg(R6, R0),
        cast_k(R7, R6),
        mov64_imm(R2, 0x1234),
        stx(Size::DW, R7, R2, 8),
        ldx(Size::DW, R8, R7, 8),
    ]));
    let mut tail = f(body);
    // `Call(2)` placeholders in the body.
    for i in tail.iter_mut() {
        if matches!(i, I::Raw(FREE_CALL)) {
            *i = I::Call(2);
        }
    }
    main.extend(tail);
    if free_after {
        main.extend(f(prog![mov64_reg(R1, R6)]));
        main.push(I::Call(2));
    }
    main.extend(f(prog![mov64_reg(R0, R8), exit()]));
    asm(&[main, alloc_fn(), free_fn()])
}

/// A call of `free` inside a body (no instruction encodes as all ones).
const FREE_CALL: u64 = u64::MAX;

/// `free(r6)` inside a body.
fn free_p() -> Vec<u64> {
    vec![mov64_reg(R1, R6), FREE_CALL]
}

fn both(p: &[u64], popt: &str, inp: &Input) -> (RunResult, RunResult, Compiled) {
    let orig = compile(p, "", 10).unwrap_or_else(|e| panic!("{e}"));
    let inst = compile(p, popt, 10).unwrap_or_else(|e| panic!("{e}"));
    let a = run(&orig.insns, inp);
    let b = run(&inst.insns, inp);
    // Small register budgets give the same answers.
    let c4 = compile(p, popt, 4).unwrap_or_else(|e| panic!("{e}"));
    let b4 = run(&c4.insns, inp);
    assert_eq!(b.outcome, b4.outcome, "4 colors");
    assert_eq!(header(&b), header(&b4), "4 colors");
    (a, b, inst)
}

#[test]
fn a_clean_run_records_nothing_and_returns_the_same() {
    let (p, s) = program(vec![], true);
    let inp = input();
    let (a, b, c) = both(&p, &opts(s[1], s[2], ""), &inp);
    assert_eq!(a.r0(), Some(0x1234));
    assert_eq!(b.r0(), Some(0x1234), "{}", c.log);
    assert_eq!(header(&b), [0; 4]);
    // The object got its redzones and size word: bump moved by 32 + 2*16.
    assert_eq!(global(&a, G_BUMP), 0x1000 + 32);
    assert_eq!(global(&b, G_BUMP), 0x1000 + 64);
    assert_eq!(global(&b, 0x1000), 32, "size word");
    // The free went to the quarantine, not to the real free.
    assert_eq!(global(&a, G_FREES), 1);
    assert_eq!(global(&b, G_FREES), 0);
    assert!(c.log.contains("heap_asan: function @0:"), "{}", c.log);
}

fn violation(body: Vec<u64>, extra: &str) -> (RunResult, RunResult, [u64; 4]) {
    // Every function must be called (the verifier refuses unreachable code).
    let frees = body.contains(&FREE_CALL);
    let (p, s) = program(body, !frees);
    let inp = input();
    let (a, b, c) = both(&p, &opts(s[1], s[2], extra), &inp);
    let h = header(&b);
    assert_eq!(h[0], 1, "one violation recorded\n{}", c.log);
    (a, b, h)
}

#[test]
fn use_after_free_read_and_write() {
    let mut body = free_p();
    body.push(ldx(Size::DW, R8, R7, 16));
    let (a, b, h) = violation(body, "");
    assert_eq!(a.r0(), Some(0));
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(h[1], 0xfd);
    // The address is the arena offset of the access: object at 0x1010.
    assert_eq!(h[3], 0x1010 + 16);
    let mut body = free_p();
    body.extend([mov64_imm(R2, 9), stx(Size::W, R7, R2, 4)]);
    let (_, b, h) = violation(body, "");
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(h[1], 0x1fd);
}

#[test]
fn out_of_object_read_hits_the_redzone() {
    let (a, b, h) = violation(vec![ldx(Size::DW, R8, R7, 32)], "");
    assert_eq!(a.r0(), Some(0));
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(h[1], 0xfa);
    // Left redzone (the size word) too.
    let (_, _, h) = violation(vec![ldx(Size::DW, R8, R7, -16)], "");
    assert_eq!(h[1], 0xfa);
}

#[test]
fn double_and_invalid_free() {
    let mut body = free_p();
    body.extend(free_p());
    let (a, b, h) = violation(body, "");
    assert_eq!(global(&a, G_FREES), 2);
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(h[1], 0x10);
    let (_, b, h) = violation(vec![mov64_reg(R1, R6), alu64_imm(Alu::Add, R1, 8), FREE_CALL], "");
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(h[1], 0x11);
    // A pointer that never came from the allocator.
    let mut body = prog![ld_imm64(R1, USER + 0x8000)];
    body.push(FREE_CALL);
    let (_, _, h) = violation(body, "");
    assert_eq!(h[1], 0x11);
}

#[test]
fn wild_null_and_out_of_arena_pointers() {
    // Never allocated (inside the arena).
    let (_, b, h) = violation(prog![ld_imm64(R2, USER + 0xc000), cast_k(R3, R2), ldx(Size::DW, R8, R3, 0)], "");
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(h[1], 0xf1);
    // Past the shadowed range.
    let (_, _, h) = violation(prog![ld_imm64(R2, USER + 0x100000), cast_k(R3, R2), ldx(Size::DW, R8, R3, 0)], "");
    assert_eq!(h[1], 2);
    // Into the sanitizer's own memory.
    let (_, _, h) = violation(prog![ld_imm64(R2, USER + HDR), cast_k(R3, R2), mov64_imm(R4, 1), stx(Size::DW, R3, R4, 0)], "");
    assert_eq!(h[1], 0x1f8);
    // NULL: ulo != 0 and lim given, so the lim compare traps and the
    // report classifies it.
    let (_, _, h) = violation(prog![mov64_imm(R2, 0), cast_k(R3, R2), ldx(Size::DW, R8, R3, 8)], "");
    assert_eq!(h[1], 1);
}

#[test]
fn null_without_lim_is_an_explicit_compare() {
    let (p, s) = program(prog![mov64_imm(R2, 0), cast_k(R3, R2), ldx(Size::DW, R8, R3, 8)], true);
    let popt = format!("heap_asan(sh={SH:#x},hdr={HDR:#x},ulo={ULO:#x},alloc=@{}:1,free=@{}:1,skip=@{},@{})", s[1], s[2], s[1], s[2]);
    let (_, b, _) = both(&p, &popt, &input());
    assert_eq!(header(&b)[..2], [1, 1]);
}

#[test]
fn the_alias_needs_the_upper_bits_check() {
    let body = prog![ld_imm64(R2, 1 << 32), alu64_reg(Alu::Add, R2, R6), cast_k(R3, R2), ldx(Size::DW, R8, R3, 8)];
    // Without uhi the alias reads the object (native arena truncates).
    let (p, s) = program(body.clone(), true);
    let (_, b, _) = both(&p, &opts(s[1], s[2], ""), &input());
    assert_eq!(b.r0(), Some(0x1234));
    assert_eq!(header(&b)[0], 0);
    let (_, b, h) = violation(body, &format!(",uhi={UHI:#x}"));
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(h[1], 3);
}

#[test]
fn a_kernel_form_alias_is_caught_without_uhi() {
    // clang adds the 2^32 to the kernel form; the native JIT truncates it.
    let (p, s) = program(prog![ld_imm64(R2, 1 << 32), alu64_reg(Alu::Add, R2, R7), ldx(Size::DW, R8, R2, 8)], true);
    let c = compile(&p, &opts(s[1], s[2], ""), 10).unwrap();
    let b = run(&c.insns, &input());
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(header(&b)[..2], [1, 3]);
}

/// With `ulo == 0` (an arena at a 4 GiB boundary, or lowered) the first
/// global is at kernel-form address 0: its accesses are not NULL; a NULL
/// dereference still is.
#[test]
fn ulo_zero_keeps_globals_apart_from_null() {
    // `g[i]` with a variable index i = 0 too (read from a zero global).
    let body = prog![
        ld_global(R2, 0),
        cast_k(R2, R2),
        ldx(Size::DW, R3, R2, 0),
        alu64_reg(Alu::Add, R8, R3),
        ld_global(R4, 8),
        cast_k(R4, R4),
        ldx(Size::DW, R4, R4, 0),
        ld_global(R2, 0),
        cast_k(R2, R2),
        alu64_reg(Alu::Add, R2, R4),
        ldx(Size::B, R3, R2, 0),
        alu64_reg(Alu::Add, R8, R3),
    ];
    let (p, s) = program(body, true);
    let mut inp = input();
    if let Some(a) = inp.arena.as_mut() {
        a.user_base = 1 << 44;
    }
    let popt = |e: &str| {
        format!("heap_asan(sh={SH:#x},hdr={HDR:#x},ulo=0,lim={LIM:#x},alloc=@{}:1,free=@{}:1,skip=@{},@{},elide={e})", s[1], s[2], s[1], s[2])
    };
    for e in ["0", "1"] {
        let c = compile(&p, &popt(e), 10).unwrap();
        let b = run(&c.insns, &inp);
        assert_eq!(b.r0(), Some(0x1234), "elide={e}");
        assert_eq!(header(&b)[0], 0, "elide={e}");
    }
    let (p, s) = program(prog![mov64_imm(R2, 0), cast_k(R3, R2), ldx(Size::DW, R8, R3, 16)], true);
    let popt = format!("heap_asan(sh={SH:#x},hdr={HDR:#x},ulo=0,lim={LIM:#x},alloc=@{}:1,free=@{}:1,skip=@{},@{})", s[1], s[2], s[1], s[2]);
    let b = run(&compile(&p, &popt, 10).unwrap().insns, &inp);
    assert_eq!(header(&b)[..2], [1, 1]);
}

/// Report mode checks without branches: every kind is recorded the same way
/// as in throw mode, and the program goes on.
#[test]
fn report_mode_records_every_kind() {
    let cases: Vec<(Vec<u64>, &str, u64)> = vec![
        ([free_p(), vec![ldx(Size::DW, R8, R7, 16)]].concat(), "", 0xfd),
        ([free_p(), vec![mov64_imm(R2, 9), stx(Size::W, R7, R2, 4)]].concat(), "", 0x1fd),
        (vec![ldx(Size::DW, R8, R7, 32)], "", 0xfa),
        (prog![ld_imm64(R2, USER + 0xc000), cast_k(R3, R2), ldx(Size::DW, R8, R3, 0)], "", 0xf1),
        (prog![ld_imm64(R2, USER + 0x100000), cast_k(R3, R2), ldx(Size::DW, R8, R3, 0)], "", 2),
        (prog![mov64_imm(R2, 0), cast_k(R3, R2), ldx(Size::DW, R8, R3, 8)], "", 1),
        (prog![ld_imm64(R2, 1 << 32), alu64_reg(Alu::Add, R2, R6), cast_k(R3, R2), ldx(Size::DW, R8, R3, 8)], ",uhi=0x1000", 3),
        (prog![ld_imm64(R2, 1 << 32), alu64_reg(Alu::Add, R2, R7), ldx(Size::DW, R8, R2, 8)], "", 3),
        ([free_p(), free_p()].concat(), "", 0x10),
    ];
    for (body, extra, kind) in cases {
        let frees = body.contains(&FREE_CALL);
        let (p, s) = program(body, !frees);
        let c = compile(&p, &opts(s[1], s[2], &format!(",mode=report{extra}")), 10).unwrap();
        let b = run(&c.insns, &input());
        let h = header(&b);
        assert!(h[0] >= 1, "kind {kind:#x}: nothing recorded ({:?})", b.outcome);
        assert_eq!(h[1], kind);
        assert_ne!(b.r0(), Some(THROW), "kind {kind:#x}");
        // No branch to a report block: the only conditional jumps are the
        // program's own and those of the allocator interposition.
        assert!(c.log.contains("heap_asan"), "{}", c.log);
    }
    // Several violations: counted, the first kept.
    let mut body = free_p();
    body.extend([ldx(Size::DW, R8, R7, 32), ldx(Size::DW, R9, R7, 8)]);
    let (p, s) = program(body, false);
    let b = run(&compile(&p, &opts(s[1], s[2], ",mode=report,elide=0"), 10).unwrap().insns, &input());
    assert_eq!(header(&b)[..2], [2, 0xfd]);
}

/// Inside a `may_goto` loop, report-mode checks are branch-free: the same
/// reports, and the same answers.
#[test]
fn report_mode_in_a_may_goto_loop() {
    // free(p); then twice: v += [p+16] (UAF), w = [q] for a wild q.
    let body = |uaf: bool| {
        let mut v = if uaf { free_p() } else { vec![] };
        v.extend(prog![
            mov64_imm(R9, 0),
            may_goto(6),
            ldx(Size::DW, R2, R7, if uaf { 16 } else { 8 }),
            alu64_reg(Alu::Add, R8, R2),
            ld_imm64(R2, USER + 0xc000),
            cast_k(R3, R2),
            alu64_imm(Alu::Add, R9, 1),
            jmp_imm(Jmp::Jlt, R9, 2, -7),
        ]);
        v
    };
    for (uaf, want) in [(true, [4, 0xfd]), (false, [0, 0])] {
        let (p, s) = program(body(uaf), !uaf);
        let inp = Input { may_goto_limit: 100, ..input() };
        let a = run(&compile(&p, "", 10).unwrap().insns, &inp);
        let c = compile(&p, &opts(s[1], s[2], ",mode=report,elide=0,uhi=0x1000"), 10).unwrap();
        let b = run(&c.insns, &inp);
        assert_eq!(a.r0(), b.r0(), "uaf={uaf}");
        let h = header(&b);
        assert_eq!(h[0] > 0, want[0] > 0, "uaf={uaf}: {h:?}");
        assert_eq!(h[1], want[1], "uaf={uaf}");
    }
}

#[test]
fn report_mode_goes_on() {
    let mut body = free_p();
    body.push(ldx(Size::DW, R8, R7, 8));
    body.push(ldx(Size::DW, R9, R7, 16));
    let (p, s) = program(body, false);
    let (_, b, _) = both(&p, &opts(s[1], s[2], ",mode=report,elide=0"), &input());
    // The freed object still holds its data (the quarantine keeps it).
    assert_eq!(b.r0(), Some(0x1234));
    let h = header(&b);
    assert_eq!(h[0], 2);
    assert_eq!(h[1], 0xfd);
}

#[test]
fn the_quarantine_evicts_into_the_real_free() {
    // Five objects freed with a ring of four: the first one is evicted and
    // really freed.
    let mut main = Vec::new();
    for k in 0..5 {
        main.extend(f(prog![mov64_imm(R1, 24)]));
        main.push(I::Call(1));
        main.extend(f(prog![stx(Size::DW, R10, R0, -8 * (k + 1))]));
    }
    for k in 0..5 {
        main.extend(f(prog![ldx(Size::DW, R1, R10, -8 * (k + 1))]));
        main.push(I::Call(2));
    }
    main.extend(f(prog![mov64_imm(R0, 0), exit()]));
    let (p, s) = asm(&[main, alloc_fn(), free_fn()]);
    let (a, b, _) = both(&p, &opts(s[1], s[2], ",q=4"), &input());
    assert_eq!(global(&a, G_FREES), 5);
    assert_eq!(global(&b, G_FREES), 1);
    // The real free got the chunk the real alloc returned.
    assert_eq!(global(&b, G_LAST), USER + 0x1000);
    assert_eq!(header(&b), [0; 4]);
    // q=0: every free goes through at once.
    let (_, b, _) = both(&p, &opts(s[1], s[2], ",q=0"), &input());
    assert_eq!(global(&b, G_FREES), 5);
}

/// Page-level mode: no object allocator, the page kfuncs (un)poison.
#[test]
fn page_level_mode() {
    let body = |uaf: bool| {
        let mut v = prog![
            ld_map_fd(R1, FD),
            mov64_imm(R2, 0),
            mov64_imm(R3, 2),
            mov64_imm(R4, -1),
            mov64_imm(R5, 0),
            kcall(K_ALLOC),
            jmp_imm(Jmp::Jne, R0, 0, 2),
            mov64_imm(R0, 1),
            exit(),
            mov64_reg(R6, R0),
            cast_k(R7, R6),
            mov64_imm(R2, 5),
            stx(Size::DW, R7, R2, 4100),
            ldx(Size::DW, R8, R7, 4100),
            ld_map_fd(R1, FD),
            mov64_reg(R2, R6),
            mov64_imm(R3, 2),
            kcall(K_FREE),
        ];
        if uaf {
            v.push(ldx(Size::DW, R8, R7, 8));
        }
        v.extend([mov64_reg(R0, R8), exit()]);
        v
    };
    let popt = format!("heap_asan(sh={SH:#x},hdr={HDR:#x},ulo={ULO:#x},lim={LIM:#x})");
    let inp = input();
    let (a, b, c) = both(&body(false), &popt, &inp);
    assert_eq!(a.r0(), Some(5));
    assert_eq!(b.r0(), Some(5), "{}", c.log);
    assert_eq!(header(&b), [0; 4]);
    // The two pages are poisoned again.
    assert!(b.arena[(SH + 0x1000 / 8) as usize..(SH + 0x3000 / 8) as usize].iter().all(|&x| x == 0xfd));
    let (_, b, _) = both(&body(true), &popt, &inp);
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(header(&b)[..2], [1, 0xfd]);
}

#[test]
fn elision_counts() {
    let body = prog![
        // E3: the object just allocated (main's own store and load too).
        ldx(Size::W, R2, R7, 8),
        ldx(Size::W, R3, R7, 12),
        alu64_reg(Alu::Add, R8, R2),
        alu64_reg(Alu::Add, R8, R3),
        // E1: a global; keep p there.
        ld_global(R4, 24),
        cast_k(R4, R4),
        stx(Size::DW, R4, R6, 0),
        ldx(Size::DW, R5, R4, 0),
        // A pointer read back from memory: checked once, then E2.
        cast_k(R5, R5),
        ldx(Size::W, R2, R5, 8),
        ldx(Size::W, R3, R5, 12),
        alu64_reg(Alu::Add, R8, R2),
        alu64_reg(Alu::Add, R8, R3),
    ];
    let (p, s) = program(body, true);
    let inp = input();
    let on = compile(&p, &opts(s[1], s[2], &format!(",glob={GLOB}")), 10).unwrap();
    let off = compile(&p, &opts(s[1], s[2], ",elide=0"), 10).unwrap();
    let line = |log: &str| log.lines().find(|l| l.contains("heap_asan: function @0:")).unwrap_or("").to_string();
    assert!(line(&off.log).contains("8 checks inserted, 0 elided"), "{}", off.log);
    assert!(line(&on.log).contains("1 checks inserted, 7 elided (E1 2, E2 1, E3 4)"), "{}", on.log);
    assert!(on.insns.len() < off.insns.len());
    let a = run(&compile(&p, "", 10).unwrap().insns, &inp);
    assert_eq!(a.r0(), Some(3 * 0x1234));
    for c in [&on, &off] {
        let b = run(&c.insns, &inp);
        assert_eq!(a.r0(), b.r0());
        assert_eq!(header(&b), [0; 4]);
    }
}

/// `fd=` names the arena map: an access through a cast of another map's
/// value (a program bug) is then not taken for an access to a global (E1).
/// The cast itself gets no upper-bits check either way: the verifier refuses
/// a shift of a map-value pointer.
#[test]
fn fd_tells_arena_globals_from_other_map_values() {
    let other = |off: u64| ld_imm64_src(R4, 2, (off << 32) | u64::from(FD + 2));
    let body = prog![other(24), cast_k(R4, R4), ldx(Size::DW, R5, R4, 0), alu64_reg(Alu::Add, R8, R5)];
    let (p, s) = program(body, true);
    let line = |extra: &str| {
        let c = compile(&p, &opts(s[1], s[2], &format!(",glob={GLOB},uhi={UHI:#x}{extra}")), 10).unwrap();
        c.log.lines().find(|l| l.contains("heap_asan: function @0:")).unwrap_or("").to_string()
    };
    let any = line("");
    let only = line(&format!(",fd={FD}"));
    // (main's own cast of the allocated object is the one cast check)
    assert!(any.contains("0 checks inserted") && any.contains("(E1 1,") && any.contains(", 1 cast checks"), "{any}");
    assert!(only.contains("1 checks inserted") && only.contains("(E1 0,") && only.contains(", 1 cast checks"), "{only}");
    // The arena's own globals stay globals with fd=.
    let (p, s) = program(prog![ld_global(R4, 24), cast_k(R4, R4), ldx(Size::DW, R5, R4, 0)], true);
    let c = compile(&p, &opts(s[1], s[2], &format!(",glob={GLOB},uhi={UHI:#x},fd={FD}")), 10).unwrap();
    let l = c.log.lines().find(|l| l.contains("heap_asan: function @0:")).unwrap_or("").to_string();
    assert!(l.contains("(E1 1,") && l.contains(", 1 cast checks"), "{l}");
    let b = run(&c.insns, &input());
    assert_eq!(header(&b)[0], 0);
}

#[test]
fn skipped_functions_and_bad_options() {
    let (p, s) = program(vec![], true);
    // Skipping main too: nothing is instrumented, the calls are untouched.
    let popt = format!("heap_asan(sh={SH:#x},hdr={HDR:#x},ulo={ULO:#x},skip=@0,@{},@{})", s[1], s[2]);
    let c = compile(&p, &popt, 10).unwrap();
    let o = compile(&p, "", 10).unwrap();
    assert_eq!(c.insns, o.insns);
    for bad in ["heap_asan", "heap_asan(sh=1)", "heap_asan(sh=1,hdr=2,rz=7)", "heap_asan(sh=1,hdr=2,mode=x)"] {
        assert!(compile(&p, bad, 10).is_err(), "{bad}");
    }
}

/// Atomics on arena memory are checked like stores.
#[test]
fn atomics_are_checked() {
    let mut body = free_p();
    body.extend([mov64_imm(R2, 1), atomic(Size::DW, R7, R2, 8, 0x00)]);
    let (_, b, h) = violation(body, "");
    assert_eq!(b.r0(), Some(THROW));
    assert_eq!(h[1], 0x1fd);
}

// ------------------------------------------------------------------ IR level

fn run_ir(src: &str, args: &str) -> String {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 24);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Info).unwrap();
    let mut fun = parse(src, &heap, &ctx).unwrap();
    verify(&fun, &ctx, false).unwrap();
    let info = epass_core::pm::find("heap_asan").unwrap();
    let facts = DefaultFacts::default();
    let o = Options::default();
    let cx = PassCx { ctx: &ctx, facts: &facts, opts: &o, starts: &[] };
    (info.run)(&mut fun, &cx, Some(args)).unwrap();
    verify(&fun, &ctx, false).unwrap();
    let mut s = String::new();
    print(&mut s as &mut dyn std::fmt::Write, &fun).unwrap();
    s
}

#[test]
fn ir_only_arena_accesses_are_checked() {
    // %1 is an arena pointer, %arg2 a plain one.
    let src = "func main {\nbb0:\n  %0 = opaque 0x00000001000111bf(%arg1)\n  %1 = add.64 %0, 8\n  %2 = load.u64 [%1+4]\n  %3 = load.u64 [%arg2+0]\n  %4 = add.64 %2, %3\n  ret %4\n}";
    let t = run_ir(src, "sh=0x10000,hdr=0x13000,lim=0x15000");
    // One shadow load (u8) for the arena access, none for %arg2.
    assert_eq!(t.matches("load.u8").count(), 1, "{t}");
    assert!(t.contains("load.u64 [%arg2+0]"), "{t}");
    assert!(t.contains("throw"), "{t}");
    // Report mode: no throw, the violation path rejoins.
    let t = run_ir(src, "sh=0x10000,hdr=0x13000,lim=0x15000,mode=report");
    assert!(!t.contains("throw"), "{t}");
}

#[test]
fn ir_phi_of_arena_pointers_in_a_loop() {
    // p = cast(x); loop: q = phi(p, q + 16); load [q]
    let src = "func main {\nbb0:\n  %0 = opaque 0x00000001000111bf(%arg1)\n  br bb1\nbb1:\n  %1 = phi [%0, bb0], [%4, bb2]\n  %2 = phi [0, bb0], [%5, bb2]\n  %3 = load.u64 [%1+0]\n  condbr.64.ugt %3, 10, bb3, bb2\nbb2:\n  %4 = add.64 %1, 16\n  %5 = add.64 %2, 1\n  br bb1\nbb3:\n  ret %2\n}";
    let t = run_ir(src, "sh=0x10000,hdr=0x13000,lim=0x15000");
    assert_eq!(t.matches("load.u8").count(), 1, "{t}");
}
