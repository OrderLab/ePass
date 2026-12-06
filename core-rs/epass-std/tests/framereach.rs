//! What a callee or a callback can reach in its caller's frame.
//!
//! ePass puts its own slots (spills, scratch) below the lowest frame byte the
//! program can touch. A frame pointer handed to a function of the program
//! (a bpf-to-bpf call, or the context argument of a callback) lets that
//! function touch the caller's frame too, below or above the pointer. Each
//! function gets a summary of how far below each pointer argument it, and
//! everything it hands the pointer to, can reach (`analysis::facts::
//! param_reach`); the caller's frame extent includes it. Anything that makes
//! an address the summary cannot bound (moving the pointer by an unknown
//! amount, storing it anywhere but its own exact frame slots, returning it,
//! reading a spilled frame pointer back through it) exposes the whole frame,
//! and a function that then needs a slot falls back.
//!
//! Every test here is written so that a wrong summary is visible: the callee
//! really writes or reads the bytes the summary must cover, and the caller
//! keeps enough values alive that, at four registers, ePass needs spill
//! slots right next to them.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::{Pipeline, Policy};
use epass_core::{Ctx, ErrorKind, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{compare, run, Input, Outcome};
use epass_std::StdHost;

enum I {
    Raw(u64),
    Call(usize),
    LdFunc(u8, usize),
    J(u64, &'static str),
    Label(&'static str),
}

impl From<u64> for I {
    fn from(x: u64) -> I {
        I::Raw(x)
    }
}

macro_rules! func {
    ($($e:expr),* $(,)?) => { vec![$(I::from($e)),*] };
}

fn size(i: &I) -> usize {
    match i {
        I::LdFunc(..) => 2,
        I::Label(_) => 0,
        _ => 1,
    }
}

fn assemble(funcs: &[Vec<I>]) -> Vec<u64> {
    let mut starts = Vec::new();
    let mut at = 0usize;
    for f in funcs {
        starts.push(at);
        at += f.iter().map(size).sum::<usize>();
    }
    let mut out = Vec::new();
    for (k, f) in funcs.iter().enumerate() {
        let mut labels = std::collections::HashMap::new();
        let mut pc = starts[k];
        for i in f {
            if let I::Label(l) = i {
                labels.insert(*l, pc);
            }
            pc += size(i);
        }
        for i in f {
            let pc = out.len();
            match i {
                I::Raw(x) => out.push(*x),
                I::Call(t) => out.push(call_local((starts[*t] as i64 - pc as i64 - 1) as i32)),
                I::LdFunc(d, t) => out.extend(ld_func(*d, (starts[*t] as i64 - pc as i64 - 1) as i32)),
                I::J(x, l) => {
                    let mut j = BpfInsn::from_u64(*x);
                    j.off = (labels[l] as i64 - pc as i64 - 1) as i16;
                    out.push(j.to_u64());
                }
                I::Label(_) => {}
            }
        }
    }
    out
}

fn compile(p: &[u64], colors: u8, popt: &str) -> Result<Vec<u64>, epass_core::Error> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let pipeline = Pipeline::build(&policy, popt, &heap).unwrap();
    let ins: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let gopt = Gopt { ra_colors: colors, check: true, verify_each: true, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&ins), gopt, popt, requested: true, func_starts: &[] };
    let o = driver::compile(&ctx, &facts, &policy, &pipeline, &req)?;
    Ok(o.insns.iter().map(|i| i.to_u64()).collect())
}

fn disasm(p: &[u64]) -> String {
    let mut s = String::new();
    for (i, &r) in p.iter().enumerate() {
        let x = BpfInsn::from_u64(r);
        s.push_str(&format!("  {i:4}: code={:#04x} dst=r{} src=r{} off={} imm={}\n", x.code, x.dst, x.src, x.off, x.imm));
    }
    s
}

fn inputs() -> Vec<Input> {
    [[0u64, 0, 0, 0, 0, 0], [1, 2, 3, 4, 5, 6], [7, 100, 33, 9, 1 << 40, 5], [u64::MAX, 3, 2, 1, 0, 9], [5, 6, 7, 8, 9, 10]]
        .iter()
        .map(|w| {
            let mut ctx: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
            ctx.resize(256, 0);
            Input { ctx, ..Input::default() }
        })
        .collect()
}

/// Compile under every pass configuration and register budget; every
/// output must behave like the original (r0, ctx, helper events, and every
/// stack byte the original wrote in the main frame). Returns, per register
/// budget 10/6/4 under the default pipeline, whether it compiled.
fn check(name: &str, p: &[u64]) -> [bool; 3] {
    assert!(epass_interp::uninit_reads(p).is_empty(), "{name}: the test program reads an uninitialized register");
    let mut compiled = [false; 3];
    for popt in ["", "!phi", "!const_prop,!phi,!zext_elim,!dce"] {
        for (n, colors) in [10u8, 6, 4].into_iter().enumerate() {
            let out = match compile(p, colors, popt) {
                Ok(o) => o,
                Err(e) if e.kind == ErrorKind::NoStack => continue,
                Err(e) => panic!("{name} (popt={popt:?}, colors={colors}): {e}\n{}", disasm(p)),
            };
            if popt.is_empty() {
                compiled[n] = true;
            }
            let bad = epass_interp::uninit_reads(&out);
            assert!(bad.is_empty(), "{name} (popt={popt:?}, colors={colors}): uninitialized reads {bad:?}\n{}", disasm(&out));
            for input in inputs() {
                let (a, b) = (run(p, &input), run(&out, &input));
                assert!(matches!(a.outcome, Outcome::Exit(_)), "{name}: the original must run to its end: {:?}", a.outcome);
                if let Err(m) = compare(&a, &b) {
                    panic!("{name} (popt={popt:?}, colors={colors}): {m}\noriginal:\n{}rewritten:\n{}", disasm(p), disasm(&out));
                }
            }
        }
    }
    compiled
}

/// A caller that keeps five context words alive across `call` (so that four
/// registers force spill slots), hands `r10 + at` to the callee in r1 (after
/// `prep`), and adds up what it reads back at `back` afterwards.
fn caller(at: i16, prep: Vec<I>, call: Vec<I>, back: &[i16]) -> Vec<I> {
    let mut f = func![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        ldx(Size::DW, R8, R6, 8),
        ldx(Size::DW, R9, R6, 16),
        st(Size::DW, R10, at, 11),
    ];
    for &b in back {
        f.push(I::Raw(st(Size::DW, R10, b, 3)));
    }
    f.extend(prep);
    f.push(I::Raw(mov64_reg(R1, R10)));
    f.push(I::Raw(alu64_imm(Alu::Add, R1, at as i32)));
    f.extend(call);
    for &b in back {
        f.push(I::Raw(ldx(Size::DW, R2, R10, b)));
        f.push(I::Raw(alu64_reg(Alu::Add, R0, R2)));
    }
    f.extend(func![
        alu64_reg(Alu::Add, R0, R7),
        alu64_reg(Alu::Add, R0, R8),
        alu64_reg(Alu::Add, R0, R9),
        ldx(Size::DW, R2, R6, 32),
        alu64_reg(Alu::Mul, R0, R2),
        exit(),
    ]);
    f
}

// --------------------------------------------------------------- local calls

#[test]
fn a_callee_writes_and_reads_below_its_pointer() {
    // callee(p): p[-1] = p[0] * 3; p[-2] += 5; return p[-1]
    let callee = func![
        ldx(Size::DW, R2, R1, 0),
        alu64_imm(Alu::Mul, R2, 3),
        stx(Size::DW, R1, R2, -8),
        ldx(Size::DW, R3, R1, -16),
        alu64_imm(Alu::Add, R3, 5),
        stx(Size::DW, R1, R3, -16),
        ldx(Size::DW, R0, R1, -8),
        exit(),
    ];
    let p = assemble(&[caller(-8, vec![], func![I::Call(1)], &[-16, -24]), callee]);
    let c = check("below", &p);
    assert_eq!(c, [true; 3], "the extent is known: every budget compiles");
}

#[test]
fn a_callee_writes_above_its_pointer() {
    // callee(p): p[1] = 77, p[2] = p[0] + 1 (the caller's own words above p)
    let callee = func![st(Size::DW, R1, 8, 77), ldx(Size::DW, R2, R1, 0), alu64_imm(Alu::Add, R2, 1), stx(Size::DW, R1, R2, 16), mov64_imm(R0, 1), exit()];
    let p = assemble(&[caller(-40, vec![], func![I::Call(1)], &[-32, -24]), callee]);
    assert_eq!(check("above", &p), [true; 3]);
}

#[test]
fn reach_composes_through_a_chain_of_callees() {
    // g(p) calls h(p - 16); h(q) writes q[-1]: 24 bytes below p.
    let g = func![mov64_reg(R6, R1), alu64_imm(Alu::Add, R1, -16), I::Call(2), ldx(Size::DW, R2, R6, 0), alu64_reg(Alu::Add, R0, R2), exit()];
    let h = func![st(Size::DW, R1, -8, 123), mov64_imm(R0, 2), exit()];
    let p = assemble(&[caller(-8, vec![], func![I::Call(1)], &[-32]), g, h]);
    assert_eq!(check("chain", &p), [true; 3]);
}

#[test]
fn a_callee_that_spills_its_pointer_and_writes_below_it_later() {
    // g(p): spill p to its own frame, clobber r1 with a helper call, reload,
    // write p[-2].
    let g = func![
        stx(Size::DW, R10, R1, -8),
        call(5),
        ldx(Size::DW, R1, R10, -8),
        st(Size::DW, R1, -16, 9),
        mov64_imm(R0, 4),
        exit(),
    ];
    let p = assemble(&[caller(-8, vec![], func![I::Call(1)], &[-24]), g]);
    assert_eq!(check("spilled_pointer", &p), [true; 3]);
}

#[test]
fn a_pointer_at_a_variable_but_non_negative_offset() {
    // caller passes r10 - 40 + (ctx[5] & 7) (at or above r10 - 40); the callee
    // writes 8 bytes below its pointer: the caller's extent is r10 - 48.
    let callee = func![st(Size::DW, R1, -8, 5), mov64_imm(R0, 0), exit()];
    let prep = func![];
    let mut call = func![ldx(Size::DW, R4, R6, 40), alu64_imm(Alu::And, R4, 7), alu64_reg(Alu::Add, R1, R4), I::Call(1)];
    call.insert(0, I::Raw(st(Size::DW, R10, -40, 0)));
    let p = assemble(&[caller(-32, prep, call, &[]), callee]);
    check("variable_offset", &p);
}

#[test]
fn a_callee_that_moves_its_pointer_by_an_unknown_amount_falls_back() {
    // q = p - p[0]: no lower bound.
    let callee = func![ldx(Size::DW, R2, R1, 0), alu64_reg(Alu::Sub, R1, R2), st(Size::DW, R1, 0, 99), mov64_imm(R0, 0), exit()];
    let p = assemble(&[caller(-8, vec![], func![I::Call(1)], &[]), callee]);
    let c = check("unknown_move", &p);
    assert!(!c[2], "four registers need a slot and the frame is unknown");
}

#[test]
fn a_callee_that_returns_its_pointer_exposes_the_frame() {
    // g(p) returns p - 16; the caller writes through the result.
    let g = func![mov64_reg(R0, R1), alu64_imm(Alu::Add, R0, -16), exit()];
    let call = func![I::Call(1), st(Size::DW, R0, 0, 55), mov64_imm(R0, 0)];
    let p = assemble(&[caller(-8, vec![], call, &[-24]), g]);
    let c = check("returned_pointer", &p);
    assert!(!c[2], "the returned pointer is not tracked: the frame is unknown");
}

#[test]
fn a_callee_that_reads_a_spilled_frame_pointer_through_its_argument() {
    // The caller spills its own frame pointer r10 - 16 into r10 - 8 and hands
    // r10 - 8 to the callee, which loads it and writes r10 - 16 .. r10 - 32,
    // where the caller itself never looks.
    let prep = func![mov64_reg(R4, R10), alu64_imm(Alu::Add, R4, -16), stx(Size::DW, R10, R4, -8)];
    let callee = func![ldx(Size::DW, R2, R1, 0), st(Size::DW, R2, 0, 66), st(Size::DW, R2, -8, 67), st(Size::DW, R2, -16, 68), mov64_imm(R0, 0), exit()];
    let p = assemble(&[caller(-8, prep, func![I::Call(1)], &[]), callee]);
    let c = check("loads_spilled_fp", &p);
    // The callee's summary follows the loaded pointer one level (a deref at
    // offset 0 reaching 16 bytes below it): the caller's extent is r10 - 32.
    assert_eq!(c, [true; 3]);
}

#[test]
fn a_function_that_spills_its_argument_where_its_callee_can_read_it() {
    // main hands r10 - 8 to f; f spills that pointer into its own frame at
    // r10 - 8 and hands r10 - 8 (its own) to g; g loads the spilled pointer
    // and writes below it, into main's frame. f's summary must be unknown.
    let f = func![stx(Size::DW, R10, R1, -8), mov64_reg(R1, R10), alu64_imm(Alu::Add, R1, -8), I::Call(2), mov64_imm(R0, 0), exit()];
    let g = func![ldx(Size::DW, R2, R1, 0), st(Size::DW, R2, -16, 44), mov64_imm(R0, 0), exit()];
    let p = assemble(&[caller(-8, vec![], func![I::Call(1)], &[]), f, g]);
    let c = check("spilled_argument_leaks", &p);
    assert!(!c[2], "main's frame is unknown");
}

#[test]
fn a_callee_that_stores_its_pointer_to_memory_exposes_the_frame() {
    // g(p) stores p into the context (an escape).
    let g = func![stx(Size::DW, R1, R1, 0), mov64_reg(R2, R1), st(Size::DW, R2, -8, 1), mov64_imm(R0, 0), exit()];
    let p = assemble(&[caller(-8, vec![], func![I::Call(1)], &[-16]), g]);
    let c = check("stored_pointer", &p);
    assert!(!c[2]);
}

#[test]
fn a_diamond_of_pointers() {
    // p = ctx[5] & 1 ? r10 - 8 : r10 - 24; the callee writes p[-1].
    let callee = func![st(Size::DW, R1, -8, 5), mov64_imm(R0, 0), exit()];
    let call = func![
        st(Size::DW, R10, -24, 0),
        ldx(Size::DW, R4, R6, 40),
        I::J(jmp_imm(Jmp::Jset, R4, 1, 0), "skip"),
        alu64_imm(Alu::Add, R1, -16),
        I::Label("skip"),
        I::Call(1),
    ];
    let p = assemble(&[caller(-8, vec![], call, &[-16, -32]), callee]);
    assert_eq!(check("diamond", &p), [true; 3]);
}

// ----------------------------------------------------------------- callbacks

#[test]
fn a_bpf_loop_callback_overwrites_a_slot_the_caller_reads_back() {
    // bpf_loop(3, cb, r10 - 8, 0); cb(i, ctx): ctx[-1] += i; ctx[-2] = ctx[0]
    let cb = func![
        ldx(Size::DW, R3, R2, -8),
        alu64_reg(Alu::Add, R3, R1),
        stx(Size::DW, R2, R3, -8),
        ldx(Size::DW, R4, R2, 0),
        stx(Size::DW, R2, R4, -16),
        mov64_imm(R0, 0),
        exit(),
    ];
    let call = func![mov64_reg(R3, R1), mov64_imm(R1, 3), I::LdFunc(R2, 1), mov64_imm(R4, 0), call(181)];
    let p = assemble(&[caller(-8, vec![], call, &[-16, -24]), cb]);
    assert_eq!(check("bpf_loop_below", &p), [true; 3]);
}

#[test]
fn a_bpf_loop_callback_writes_below_where_the_caller_never_looks() {
    // cb(i, ctx): ctx[-2] = ctx[-3] + i; ctx[-3] = 7 * i. The caller never
    // touches r10-24 or r10-32 itself: only the callback's summary keeps the
    // caller's spill slots (four registers) out of them.
    let cb = func![
        ldx(Size::DW, R3, R2, -24),
        alu64_reg(Alu::Add, R3, R1),
        stx(Size::DW, R2, R3, -16),
        mov64_reg(R4, R1),
        alu64_imm(Alu::Mul, R4, 7),
        stx(Size::DW, R2, R4, -24),
        mov64_imm(R0, 0),
        exit(),
    ];
    let call = func![mov64_reg(R3, R1), mov64_imm(R1, 3), I::LdFunc(R2, 1), mov64_imm(R4, 0), call(181)];
    let p = assemble(&[caller(-8, vec![], call, &[]), cb]);
    assert_eq!(check("bpf_loop_below_unseen", &p), [true; 3]);
}

#[test]
fn a_callback_that_calls_a_function_that_writes_below() {
    // bpf_loop(2, cb, r10 - 8, 0); cb(i, ctx) calls h(ctx - 8); h(q): q[-1] = i
    let cb = func![mov64_reg(R3, R1), mov64_reg(R1, R2), alu64_imm(Alu::Add, R1, -8), mov64_reg(R2, R3), I::Call(2), mov64_imm(R0, 0), exit()];
    let h = func![stx(Size::DW, R1, R2, -8), mov64_imm(R0, 0), exit()];
    let call = func![mov64_reg(R3, R1), mov64_imm(R1, 2), I::LdFunc(R2, 1), mov64_imm(R4, 0), call(181)];
    let p = assemble(&[caller(-8, vec![], call, &[-24]), cb, h]);
    assert_eq!(check("callback_chain", &p), [true; 3]);
}

#[test]
fn a_callback_with_an_unbounded_context_exposes_the_frame() {
    // cb(i, ctx): ctx - (i * 8) ... -i*8 is not a constant: unknown.
    let cb = func![
        mov64_reg(R3, R1),
        alu64_imm(Alu::Lsh, R3, 3),
        alu64_reg(Alu::Sub, R2, R3),
        st(Size::DW, R2, 0, 1),
        mov64_imm(R0, 0),
        exit(),
    ];
    let call = func![mov64_reg(R3, R1), mov64_imm(R1, 2), I::LdFunc(R2, 1), mov64_imm(R4, 0), call(181)];
    let p = assemble(&[caller(-8, vec![], call, &[-16]), cb]);
    let c = check("callback_unbounded", &p);
    assert!(!c[2]);
}

// ----------------------------------------------------------- random programs

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A caller with register pressure hands `r10 + at` to a chain of up to
/// three functions (each called directly or as a `bpf_loop` callback); each
/// reads and writes random words in `[p - 32, p + 8]` (the caller never
/// touches that window itself, so only the summaries keep ePass's slots out
/// of it), may spill its pointer across a helper call, and hands it on
/// shifted down by 0..24 bytes. What a function reads goes into r0 (or, for
/// a callback, into the word at p + 8), so a clobbered byte shows.
fn random_program(seed: u64) -> Vec<u64> {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let depth = 1 + rng.below(3) as usize;
    let at = -8 * (8 + rng.below(30) as i16); // r10 - 64 .. r10 - 296
    let cb: Vec<bool> = (0..depth).map(|_| rng.below(3) == 0).collect();
    let mut funcs: Vec<Vec<I>> = Vec::new();
    for k in 0..depth {
        let mut f: Vec<I> = Vec::new();
        f.push(I::Raw(mov64_reg(R6, if cb[k] { R2 } else { R1 })));
        f.push(I::Raw(mov64_imm(R8, 0)));
        if rng.below(2) == 0 {
            f.push(I::Raw(stx(Size::DW, R10, R6, -8)));
            f.push(I::Raw(call(5)));
            f.push(I::Raw(ldx(Size::DW, R6, R10, -8)));
        }
        for _ in 0..1 + rng.below(4) {
            let w = -32 + 8 * rng.below(6) as i16;
            if rng.below(2) == 0 {
                f.push(I::Raw(st(Size::DW, R6, w, (rng.below(1000) + 1) as i32)));
            } else {
                f.push(I::Raw(ldx(Size::DW, R7, R6, w)));
                f.push(I::Raw(alu64_reg(Alu::Add, R8, R7)));
                f.push(I::Raw(alu64_imm(Alu::Mul, R8, 3)));
            }
        }
        // Control flow for the optional passes: a diamond that merges a
        // scalar (a `forget` candidate, a branch `flip` can invert) and
        // writes through the pointer on one side, and a counted loop.
        if rng.below(2) == 0 {
            let w = -32 + 8 * rng.below(6) as i16;
            f.extend(func![
                I::J(jmp_imm(Jmp::Jset, R8, 1, 0), "odd"),
                mov64_imm(R9, 5),
                I::J(ja(0), "join"),
                I::Label("odd"),
                mov64_imm(R9, 7),
                st(Size::DW, R6, w, 9),
                I::Label("join"),
                alu64_reg(Alu::Add, R8, R9),
            ]);
        }
        if rng.below(3) == 0 {
            let w = -32 + 8 * rng.below(6) as i16;
            f.extend(func![
                mov64_imm(R9, 1 + rng.below(3) as i32),
                I::Label("loop"),
                ldx(Size::DW, R7, R6, w),
                alu64_reg(Alu::Add, R8, R7),
                alu64_imm(Alu::Sub, R9, 1),
                I::J(jmp_imm(Jmp::Jne, R9, 0, 0), "loop"),
            ]);
        }
        if k + 1 < depth {
            let shift = -8 * rng.below(4) as i32;
            f.push(I::Raw(mov64_reg(R1, R6)));
            f.push(I::Raw(alu64_imm(Alu::Add, R1, shift)));
            if cb[k + 1] {
                f.push(I::Raw(mov64_reg(R3, R1)));
                f.push(I::Raw(mov64_imm(R1, 2)));
                f.push(I::LdFunc(R2, k + 2));
                f.push(I::Raw(mov64_imm(R4, 0)));
                f.push(I::Raw(call(181)));
            } else {
                f.push(I::Call(k + 2));
            }
            f.push(I::Raw(alu64_reg(Alu::Add, R8, R0)));
        }
        if cb[k] {
            f.push(I::Raw(stx(Size::DW, R6, R8, 8)));
            f.push(I::Raw(mov64_imm(R0, 0)));
        } else {
            f.push(I::Raw(mov64_reg(R0, R8)));
        }
        f.push(I::Raw(exit()));
        funcs.push(f);
    }
    let mut main = func![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        ldx(Size::DW, R8, R6, 8),
        ldx(Size::DW, R9, R6, 16),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, at as i32),
    ];
    if cb[0] {
        main.extend(func![mov64_reg(R3, R1), mov64_imm(R1, 2), I::LdFunc(R2, 1), mov64_imm(R4, 0), call(181)]);
    } else {
        main.push(I::Call(1));
    }
    main.extend(func![
        alu64_reg(Alu::Add, R0, R7),
        alu64_reg(Alu::Mul, R0, R8),
        alu64_reg(Alu::Add, R0, R9),
        ldx(Size::DW, R2, R6, 24),
        alu64_reg(Alu::Xor, R0, R2),
        exit(),
    ]);
    let mut all = vec![std::mem::take(&mut main)];
    all.extend(funcs);
    assemble(&all)
}

/// Pipelines the random test runs: the default one (with the passes that are
/// on by default, `stack_promote` among them) and the optional passes that add
/// frame slots or code (`forget`'s stack round trip and xor idioms, `flip`,
/// `loop_counter`'s counter slot and trap).
const RANDOM_POPTS: &[&str] = &["", "forget(all:s:e)", "forget(all:x:m),flip(all)", "loop_counter(1000)", "loop_counter(1000),forget(all:s:e)"];

#[test]
fn random_callee_chains_around_a_frame_pointer() {
    let seeds: u64 = std::env::var("REACH_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(if cfg!(debug_assertions) { 100 } else { 1_500 });
    let (mut compiled, mut fallback, mut changed) = (0u32, 0u32, 0u32);
    for seed in 1..=seeds {
        let p = random_program(seed);
        let default: Vec<Option<Vec<u64>>> = [10u8, 6, 4].iter().map(|&c| compile(&p, c, "").ok()).collect();
        assert!(epass_interp::uninit_reads(&p).is_empty(), "seed {seed}\n{}", disasm(&p));
        for (popt, colors) in RANDOM_POPTS.iter().flat_map(|&o| [10u8, 6, 4].map(|c| (o, c))) {
            let out = match compile(&p, colors, popt) {
                Ok(o) => o,
                Err(e) => {
                    assert_eq!(e.kind, ErrorKind::NoStack, "seed {seed} colors {colors} popt {popt:?}: {e}");
                    fallback += 1;
                    continue;
                }
            };
            compiled += 1;
            let k = [10u8, 6, 4].iter().position(|&c| c == colors).unwrap_or(0);
            if !popt.is_empty() && default[k].as_ref() != Some(&out) {
                changed += 1;
            }
            for input in inputs().iter().take(3) {
                let (a, b) = (run(&p, input), run(&out, input));
                assert!(matches!(a.outcome, Outcome::Exit(_)), "seed {seed}: {:?}\n{}", a.outcome, disasm(&p));
                if let Err(m) = compare(&a, &b) {
                    panic!("seed {seed} colors {colors} popt {popt:?}: {m}\noriginal:\n{}rewritten:\n{}", disasm(&p), disasm(&out));
                }
            }
        }
    }
    eprintln!("random frame reach: {seeds} programs, {compiled} compiled ({changed} differ from the default pipeline), {fallback} fell back");
    assert!(compiled > fallback, "{compiled} compiled vs {fallback} fallbacks");
}

// ------------------------------------- a frame pointer the callee loads back

/// The caller keeps `struct { u64 a; u64 *buf; }` at r10-8 .. r10-16 with
/// `buf = r10 - 40` (a second object the caller never touches itself), and
/// hands `&s` (r10 - 16) to `kind` (a direct call or a `bpf_loop` callback).
/// The callee loads `s.buf` and writes `buf[0]`, `buf[-1]` (r10 - 40, r10 - 48)
/// and reads `buf[1]`. Its summary has a deref at offset 8 reaching 8 bytes
/// below the loaded pointer; the caller's extent becomes r10 - 48.
fn loads_a_frame_pointer(via_loop: bool, third_level: bool) -> Vec<u64> {
    let prep = func![
        st(Size::DW, R10, -16, 5),
        mov64_reg(R4, R10),
        alu64_imm(Alu::Add, R4, -40),
        stx(Size::DW, R10, R4, -8),
    ];
    // q = s->buf
    let mut body = if via_loop { func![mov64_reg(R6, R2)] } else { func![mov64_reg(R6, R1)] };
    body.extend(func![ldx(Size::DW, R3, R6, 8)]);
    if third_level {
        // q2 = *(q + 8): a pointer loaded through a loaded pointer
        body.push(I::Raw(ldx(Size::DW, R3, R3, 8)));
    }
    body.extend(func![
        ldx(Size::DW, R4, R3, 8),
        alu64_imm(Alu::Add, R4, 1),
        stx(Size::DW, R3, R4, 0),
        st(Size::DW, R3, -8, 77),
        mov64_imm(R0, 0),
        exit(),
    ]);
    let call = if via_loop {
        func![mov64_reg(R3, R1), mov64_imm(R1, 2), I::LdFunc(R2, 1), mov64_imm(R4, 0), call(181)]
    } else {
        func![I::Call(1)]
    };
    let mut prep = prep;
    if third_level {
        // buf[1] (r10 - 32) holds r10 - 64: the third-level target
        prep.extend(func![mov64_reg(R5, R10), alu64_imm(Alu::Add, R5, -64), stx(Size::DW, R10, R5, -32)]);
    }
    assemble(&[caller(-16, prep, call, &[]), body])
}

#[test]
fn a_callee_that_loads_a_frame_pointer_from_its_argument_and_writes_through_it() {
    for via_loop in [false, true] {
        let p = loads_a_frame_pointer(via_loop, false);
        assert_eq!(check(&format!("loaded_fp via_loop={via_loop}"), &p), [true; 3], "one level is followed: every budget compiles");
    }
}

#[test]
fn a_pointer_loaded_through_a_loaded_pointer_exposes_the_frame() {
    for via_loop in [false, true] {
        let p = loads_a_frame_pointer(via_loop, true);
        let c = check(&format!("third_level via_loop={via_loop}"), &p);
        assert!(!c[2], "a second-level load of a spilled frame pointer is not followed");
    }
}

/// The callee's pointer reaches an access through a phi with an unrelated
/// value (and, in the second function, through a frame slot that holds the
/// pointer on one path and a scalar on the other): if it is the pointer at
/// all, it is at its exact offset, and the write 8 bytes below it counts.
#[test]
fn a_pointer_merged_with_an_unrelated_value_keeps_its_offset() {
    // q = ctx[5] & 1 ? p : ctx; q[-1] = 9 (ctx: the program's context in r6)
    let g = func![
        mov64_reg(R3, R1),
        I::J(jmp_imm(Jmp::Jset, R2, 1, 0), "keep"),
        mov64_reg(R3, R4),
        I::Label("keep"),
        st(Size::DW, R3, -8, 9),
        mov64_imm(R0, 0),
        exit(),
    ];
    // spill: slot r10-8 holds p or 5, reloaded and written through when odd
    let h = func![
        stx(Size::DW, R10, R1, -8),
        I::J(jmp_imm(Jmp::Jset, R2, 1, 0), "same"),
        st(Size::DW, R10, -8, 5),
        I::Label("same"),
        call(5),
        ldx(Size::DW, R3, R10, -8),
        I::J(jmp_imm(Jmp::Jeq, R3, 5, 0), "out"),
        st(Size::DW, R3, -16, 4),
        I::Label("out"),
        mov64_imm(R0, 0),
        exit(),
    ];
    for (name, callee) in [("phi", g), ("slot", h)] {
        let call = func![ldx(Size::DW, R2, R6, 40), mov64_reg(R4, R6), alu64_imm(Alu::Add, R4, 64), I::Call(1)];
        let p = assemble(&[caller(-8, vec![], call, &[]), callee]);
        assert_eq!(check(name, &p), [true; 3], "{name}");
    }
}

/// As above, but the merged pointer is used to load a frame pointer the
/// caller keeps in its frame (`loads_a_frame_pointer`'s layout) and write
/// through that: the load is at an exact offset if it goes through the
/// pointer at all, so the deref is followed and every budget compiles.
#[test]
fn a_merged_pointer_still_follows_a_loaded_frame_pointer() {
    let prep = func![st(Size::DW, R10, -16, 5), mov64_reg(R4, R10), alu64_imm(Alu::Add, R4, -40), stx(Size::DW, R10, R4, -8)];
    let callee = func![
        mov64_reg(R6, R1),
        I::J(jmp_imm(Jmp::Jset, R2, 1, 0), "keep"),
        mov64_reg(R6, R5),
        I::Label("keep"),
        ldx(Size::DW, R3, R6, 8),
        I::J(jmp_imm(Jmp::Jeq, R3, 0, 0), "out"),
        st(Size::DW, R3, -8, 77),
        st(Size::DW, R3, 0, 78),
        I::Label("out"),
        mov64_imm(R0, 0),
        exit(),
    ];
    // r5: a zeroed area in the context (ctx + 128), so the other path loads 0
    let call = func![ldx(Size::DW, R2, R6, 40), alu64_imm(Alu::Or, R2, 1), mov64_reg(R5, R6), alu64_imm(Alu::Add, R5, 128), I::Call(1)];
    let p = assemble(&[caller(-16, prep, call, &[]), callee]);
    assert_eq!(check("merged_deref", &p), [true; 3]);
}

// ------------------------------------------------- loads at a non-exact address

/// `tbl[i]` with `tbl` two words of the function's own frame at r10 - 16 that
/// both hold `v`, and `i` a constant the program spilled to r10 - 24 and
/// reloads (masked with 8). The verifier tracks the spilled constant, so the
/// load is at a fixed offset and returns `v` with its pointer type; ePass only
/// knows that the address is at or above r10 - 16, so the load may read any
/// slot of the frame.
fn reload_through_a_spilled_index(v: u8, dst: u8, scratch: [u8; 2]) -> Vec<I> {
    let [ix, addr] = scratch;
    func![
        stx(Size::DW, R10, v, -16),
        stx(Size::DW, R10, v, -8),
        st(Size::DW, R10, -24, 8),
        ldx(Size::DW, ix, R10, -24),
        alu64_imm(Alu::And, ix, 8),
        mov64_reg(addr, R10),
        alu64_imm(Alu::Add, addr, -16),
        alu64_reg(Alu::Add, addr, ix),
        ldx(Size::DW, dst, addr, 0),
    ]
}

#[test]
fn a_callee_that_reloads_its_pointer_through_a_variable_index_and_writes_below_it() {
    // callee(p): tbl[0] = tbl[1] = p; q = tbl[i]; q[-1] = 99 (the caller's
    // r10 - 16, right below the pointer it passes).
    let mut callee = reload_through_a_spilled_index(R1, R4, [R2, R3]);
    callee.extend(func![st(Size::DW, R4, -8, 99), mov64_imm(R0, 0), exit()]);
    let p = assemble(&[caller(-8, vec![], func![I::Call(1)], &[]), callee]);
    assert_eq!(check("indexed_reload", &p), [true; 3], "the reach is bounded: every budget compiles");
}

#[test]
fn a_loaded_frame_pointer_reloaded_through_a_variable_index() {
    // The second level: the caller keeps r10 - 16 in r10 - 8 and passes
    // r10 - 8; the callee loads it (q), keeps it in its table, reloads it
    // through the spilled index and writes q[-1] (the caller's r10 - 24).
    let prep = func![mov64_reg(R4, R10), alu64_imm(Alu::Add, R4, -16), stx(Size::DW, R10, R4, -8)];
    let mut callee = func![ldx(Size::DW, R5, R1, 0)];
    callee.extend(reload_through_a_spilled_index(R5, R4, [R2, R3]));
    callee.extend(func![st(Size::DW, R4, -8, 77), mov64_imm(R0, 0), exit()]);
    let p = assemble(&[caller(-8, prep, func![I::Call(1)], &[]), callee]);
    assert_eq!(check("indexed_reload_level2", &p), [true; 3]);
}

// ------------------------------------------------------------- atomic fetches

/// The atomic read-modify-write forms that return the old value: fetch-add,
/// fetch-or, `xchg`, `cmpxchg` (into r0). `src` = 0, r0 = 0.
const FETCHES: [(i32, &str); 4] = [(0x01, "fetch_add"), (0x41, "fetch_or"), (0xe1, "xchg"), (0xf1, "cmpxchg")];

fn fetched(op: i32, src: u8) -> u8 {
    if op == 0xf1 { R0 } else { src }
}

#[test]
fn a_frame_pointer_fetched_back_by_an_atomic_from_its_spill_slot() {
    // One function: spill r10 - 16 into r10 - 8, fetch it back with an
    // atomic on that slot (the verifier restores the pointer as it would on a
    // load), write r10 - 16 and r10 - 24 through it, with five context words
    // alive across.
    for (op, name) in FETCHES {
        let r = fetched(op, R2);
        let f = func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R7, R6, 0),
            ldx(Size::DW, R8, R6, 8),
            ldx(Size::DW, R9, R6, 16),
            mov64_reg(R4, R10),
            alu64_imm(Alu::Add, R4, -16),
            stx(Size::DW, R10, R4, -8),
            mov64_imm(R2, 0),
            mov64_imm(R0, 0),
            atomic(Size::DW, R10, R2, -8, op),
            st(Size::DW, r, 0, 42),
            st(Size::DW, r, -8, 43),
            ldx(Size::DW, R0, R6, 24),
            alu64_reg(Alu::Add, R0, R7),
            alu64_reg(Alu::Add, R0, R8),
            alu64_reg(Alu::Add, R0, R9),
            ldx(Size::DW, R2, R6, 32),
            alu64_reg(Alu::Mul, R0, R2),
            exit(),
        ];
        let p = assemble(&[f]);
        assert_eq!(check(&format!("atomic_own {name}"), &p), [true; 3], "{name}");
    }
}

#[test]
fn a_callee_that_fetches_its_spilled_pointer_with_an_atomic_and_writes_below_it() {
    // callee(p): spill p, fetch it back with an atomic, write p[-1] (the
    // caller's r10 - 16).
    for (op, name) in FETCHES {
        let r = fetched(op, R2);
        let callee = func![
            stx(Size::DW, R10, R1, -8),
            mov64_imm(R2, 0),
            mov64_imm(R0, 0),
            atomic(Size::DW, R10, R2, -8, op),
            st(Size::DW, r, -8, 99),
            mov64_imm(R0, 0),
            exit(),
        ];
        let p = assemble(&[caller(-8, vec![], func![I::Call(1)], &[]), callee]);
        assert_eq!(check(&format!("atomic_reach {name}"), &p), [true; 3], "{name}");
    }
}

// --------------------------------------------- repair passes in a callee

/// `clamp` puts a guard into a callee in front of the pointer arithmetic of a
/// write through its pointer argument (`p + (idx & 0xff)`, the caller's frame
/// from r10 - 64 up): the
/// summary, taken from the function as lifted, still bounds what the output
/// reaches, and every input inside the bound behaves as before.
#[test]
fn a_clamp_guard_in_a_callee_keeps_the_callers_frame() {
    let callee = func![
        alu64_imm(Alu::And, R2, 0xff),
        mov64_reg(R3, R1),
        alu64_reg(Alu::Add, R3, R2),
        st(Size::B, R3, 0, 1),
        mov64_imm(R0, 0),
        exit(),
    ];
    // idx = ctx[5] & 0x38 (0..56), passed in r2
    let call = func![ldx(Size::DW, R2, R6, 40), alu64_imm(Alu::And, R2, 0x38), I::Call(1)];
    let p = assemble(&[caller(-64, vec![], call, &[-56, -48]), callee]);
    // The guard bounds the scalar operand of the pointer add (a subprogram's
    // parameters are not known to be pointers, so the `size` form).
    let at = p.iter().position(|&r| r == alu64_reg(Alu::Add, R3, R2)).unwrap();
    for (popt, colors) in [(format!("clamp(size:{at}:1:56)"), 10u8), (format!("clamp(size:{at}:1:56)"), 4), (format!("clamp(size:{at}:1:56),loop_counter(9)"), 4)] {
        let out = compile(&p, colors, &popt).unwrap_or_else(|e| panic!("{popt} at {colors}: {e}"));
        assert!(out.len() > compile(&p, colors, "").unwrap().len(), "{popt}: the guard is there\n{}", disasm(&out));
        for input in inputs() {
            let (a, b) = (run(&p, &input), run(&out, &input));
            if let Err(m) = compare(&a, &b) {
                panic!("{popt} at {colors}: {m}\noriginal:\n{}rewritten:\n{}", disasm(&p), disasm(&out));
            }
        }
    }
}
