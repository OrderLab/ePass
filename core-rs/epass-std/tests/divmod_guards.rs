//! `divmod_range` (off by default): a guard after an unsigned division or
//! remainder by a constant that arithmetic proves can never fire, so that a
//! verifier without range tracking for `BPF_DIV`/`BPF_MOD` (Linux 6.12 and
//! older) learns the bound on the edge that stays in the program.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::{DefaultFacts, Facts};
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Input};
use epass_std::{disasm, StdHost};

fn compile_with(p: &[u64], popt: &str, facts: &dyn Facts) -> Vec<u64> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 14, ..Limits::USERSPACE }, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&insns), gopt, popt, requested: true, func_starts: &[] };
    let out = driver::run(&ctx, facts, &policy, &req).unwrap_or_else(|e| panic!("compile: {e}"));
    let res = match out {
        Outcome::Compiled(o) => o.insns.iter().map(|i| i.to_u64()).collect(),
        Outcome::LoadOriginal(e) => panic!("ePass failed open: {e:?}"),
    };
    res
}

fn compile(p: &[u64]) -> Vec<u64> {
    compile_with(p, "", &DefaultFacts::default())
}

fn insns_of(p: &[u64]) -> Vec<BpfInsn> {
    p.iter().map(|&r| BpfInsn::from_u64(r)).collect()
}

fn text(p: &[u64]) -> String {
    disasm::program(&insns_of(p))
}

fn ctx_input(a: u64) -> Input {
    let mut i = Input::default();
    i.ctx[..8].copy_from_slice(&a.to_le_bytes());
    i
}

fn pass_on(p: &[u64]) -> Vec<u64> {
    compile_with(p, "divmod_range", &DefaultFacts::default())
}

/// `JGT r, imm` (64-bit unsigned compare against an immediate), the bound of each guard.
fn guard_bounds(out: &[u64]) -> Vec<i32> {
    // the guard is the compare that directly follows the division / modulo
    let v = insns_of(out);
    v.windows(2)
        .filter(|w| matches!(w[0].code & 7, 4 | 7) && matches!(w[0].code & 0xf0, 0x30 | 0x90) && w[1].code == 0x25)
        .map(|w| w[1].imm)
        .collect()
}

fn xs() -> [u64; 8] {
    [0, 1, 9, 19, 20, 12345, 0xffff_ffff, u64::MAX]
}

fn same_on_xs(p: &[u64], out: &[u64]) {
    for x in xs() {
        let (a, b) = (run(p, &ctx_input(x)), run(out, &ctx_input(x)));
        assert_eq!(a.r0(), b.r0(), "ctx={x:#x}\n{}", text(out));
        assert_eq!(a.events, b.events, "ctx={x:#x}\n{}", text(out));
    }
}

/// `r6 = ctx[0] % 20; if w6 > 9 goto out; r1 = fp - 80 + (r6 << 3); r0 = *(u64 *)r1`
/// (clang-17/18 and gcc compare the low half of the remainder only).
fn mod_then_32bit_compare() -> Vec<u64> {
    vec![
        mov64_reg(R9, R1),                    // 0
        st(Size::DW, R10, -80, 11),           // 1
        st(Size::DW, R10, -72, 12),           // 2
        ldx(Size::DW, R6, R9, 0),             // 3
        alu64_imm(Alu::Mod, R6, 20),          // 4
        jmp32_imm(Jmp::Jgt, R6, 9, 5),        // 5 -> 11
        alu64_imm(Alu::Lsh, R6, 3),           // 6
        mov64_reg(R1, R10),                   // 7
        alu64_imm(Alu::Add, R1, -80),         // 8
        alu64_reg(Alu::Add, R1, R6),          // 9
        ldx(Size::DW, R0, R1, 0),             // 10
        exit(),                               // 11 (r0 = 0..) placeholder replaced below
    ]
}

#[test]
fn a_modulo_gets_a_guard_that_cannot_fire() {
    let mut p = mod_then_32bit_compare();
    // fix the layout: the out-of-range path returns 99
    p[5] = jmp32_imm(Jmp::Jgt, R6, 9, 6); // -> 12
    p[11] = exit();
    p.push(mov64_imm(R0, 99)); // 12
    p.push(exit());
    // the exit at 11 follows the load: fine. (r0 = loaded value)
    let base = compile(&p);
    assert!(guard_bounds(&base).is_empty(), "off by default:\n{}", text(&base));
    let out = pass_on(&p);
    assert_eq!(guard_bounds(&out), vec![19], "{}", text(&out));
    same_on_xs(&p, &out);
    // cost: one compare, one `r = 0`, one jump back (one of them executed on the hot path)
    assert_eq!(out.len(), base.len() + 3, "{} vs {}", text(&out), text(&base));
    // the guarded value is what the later code uses (the compare reads the phi, not `% 20`)
    let t = text(&out);
    assert!(t.contains("= 0"), "{t}");
}

#[test]
fn a_32bit_division_by_a_constant_gets_its_bound() {
    // w6 = (u32)ctx[0]; w6 /= 200; r1 = fp-512+ (r6 << 3) ... use: return the quotient through a compare
    let p = vec![
        ldx(Size::DW, R6, R1, 0),
        alu32_imm(Alu::Div, R6, 200),
        jmp_imm(Jmp::Jgt, R6, 1000, 2),
        mov64_reg(R0, R6),
        exit(),
        mov64_imm(R0, 1001),
        exit(),
    ];
    let out = pass_on(&p);
    assert_eq!(guard_bounds(&out), vec![(0xffff_ffffu32 / 200) as i32], "{}", text(&out));
    same_on_xs(&p, &out);
}

#[test]
fn no_guard_where_no_bound_is_known_or_nothing_would_use_it() {
    // modulo by a register, by a constant above the immediate range, 64-bit unsigned division,
    // signed division, and a remainder that is only stored
    let cases: Vec<(&str, Vec<u64>)> = vec![
        ("mod by register", vec![ldx(Size::DW, R6, R1, 0), ldx(Size::DW, R7, R1, 8), mov64_imm(R0, 7), alu64_reg(Alu::Mod, R6, R7), jmp_imm(Jmp::Jlt, R6, 3, 1), mov64_imm(R0, 1), exit()]),
        ("mod by 0x80000001 (64-bit)", vec![ldx(Size::DW, R6, R1, 0), alu64_imm(Alu::Mod, R6, i32::MIN + 1), mov64_reg(R0, R6), exit()]),
        ("64-bit unsigned div", vec![ldx(Size::DW, R6, R1, 0), alu64_imm(Alu::Div, R6, 10), mov64_reg(R0, R6), exit()]),
        ("32-bit div by 1", vec![ldx(Size::DW, R6, R1, 0), alu32_imm(Alu::Div, R6, 1), mov64_reg(R0, R6), exit()]),
        ("signed 32-bit div", vec![ldx(Size::DW, R6, R1, 0), sdiv32_imm(R6, 10), mov64_reg(R0, R6), exit()]),
        ("remainder only stored", vec![ldx(Size::DW, R6, R1, 0), alu64_imm(Alu::Mod, R6, 10), stx(Size::DW, R10, R6, -8), mov64_imm(R0, 0), exit()]),
    ];
    for (name, p) in cases {
        let out = pass_on(&p);
        assert!(guard_bounds(&out).is_empty(), "{name}:\n{}", text(&out));
        same_on_xs(&p, &out);
    }
}

#[test]
fn a_guard_inside_a_loop_keeps_the_loop_semantics() {
    // sum = 0; for (i = 0; i < ctx[0] & 15; i++) sum += i % 7;  return sum
    let p = vec![
        ldx(Size::DW, R7, R1, 0),         // 0
        alu64_imm(Alu::And, R7, 15),      // 1
        mov64_imm(R8, 0),                 // 2: i
        mov64_imm(R0, 0),                 // 3: sum
        jmp_reg(Jmp::Jge, R8, R7, 5),     // 4 -> 10
        mov64_reg(R6, R8),                // 5
        alu64_imm(Alu::Mod, R6, 7),       // 6
        alu64_reg(Alu::Add, R0, R6),      // 7
        alu64_imm(Alu::Add, R8, 1),       // 8
        ja(-6),                           // 9 -> 4
        exit(),                           // 10
    ];
    let out = pass_on(&p);
    assert_eq!(guard_bounds(&out), vec![6], "{}", text(&out));
    for x in 0..40u64 {
        assert_eq!(run(&out, &ctx_input(x)).r0(), run(&p, &ctx_input(x)).r0(), "x={x}\n{}", text(&out));
    }
}

#[test]
fn a_dominating_check_on_the_dividend_tightens_the_bound() {
    // gcc cpufreq `do_sample`: `if (w4 > 5199) goto out; w4 /= 200; index with w4 << 2`.
    let p = vec![
        ldx(Size::W, R4, R1, 0),                // 0
        jmp32_imm(Jmp::Jgt, R4, 5199, 5),       // 1 -> 7
        alu32_imm(Alu::Div, R4, 200),           // 2
        jmp_imm(Jmp::Jlt, R4, 100, 1),          // 3
        mov64_imm(R4, 0),                       // 4
        mov64_reg(R0, R4),                      // 5
        exit(),                                 // 6
        mov64_imm(R0, 1000),                    // 7
        exit(),
    ];
    let out = pass_on(&p);
    assert_eq!(guard_bounds(&out), vec![5199 / 200], "{}", text(&out));
    for x in [0u64, 199, 200, 5199, 5200, 0xffff_ffff, u64::MAX] {
        assert_eq!(run(&out, &ctx_input(x)).r0(), run(&p, &ctx_input(x)).r0(), "x={x}\n{}", text(&out));
    }
    // `%`: the remainder is bounded by the dividend when that is smaller than C - 1
    let q = vec![
        ldx(Size::W, R4, R1, 0),
        jmp32_imm(Jmp::Jgt, R4, 5, 3), // -> 5
        alu32_imm(Alu::Mod, R4, 200),
        mov64_reg(R0, R4),
        exit(),
        mov64_imm(R0, 1000),
        exit(),
    ];
    let out = pass_on(&q);
    assert_eq!(guard_bounds(&out), vec![5], "{}", text(&out));
    // control: a check that does not dominate (taken edge of `<=` only) gives no tighter bound
    let r = vec![
        ldx(Size::W, R4, R1, 0),
        jmp32_imm(Jmp::Jle, R4, 5, 1), // fall through when w4 > 5: x is NOT bounded
        alu32_imm(Alu::Div, R4, 200),
        mov64_reg(R0, R4),
        exit(),
    ];
    let out = pass_on(&r);
    assert_eq!(guard_bounds(&out), vec![(0xffff_ffffu32 / 200) as i32], "{}", text(&out));
}

#[test]
fn the_bound_survives_a_mask_between_the_check_and_the_division() {
    // clang-18: `if (w > 5199) goto out; w &= 65535; q = w / 200`
    let p = vec![
        ldx(Size::W, R4, R1, 0),
        jmp32_imm(Jmp::Jgt, R4, 5199, 5), // -> 7
        alu32_imm(Alu::And, R4, 65535),
        alu32_imm(Alu::Div, R4, 200),
        jmp_imm(Jmp::Jlt, R4, 100, 1),
        mov64_imm(R4, 0),
        mov64_reg(R0, R4),
        exit(),
    ];
    // (the compare target 7 is the final `exit`: r0 = 4 there)
    let mut p = p;
    p[1] = jmp32_imm(Jmp::Jgt, R4, 5199, 6); // -> 8
    p.push(mov64_imm(R0, 1000));
    p.push(exit());
    let out = pass_on(&p);
    assert_eq!(guard_bounds(&out), vec![5199 / 200], "{}", text(&out));
    for x in [0u64, 199, 200, 5199, 5200, 70_000, 0xffff_ffff, u64::MAX] {
        assert_eq!(run(&out, &ctx_input(x)).r0(), run(&p, &ctx_input(x)).r0(), "x={x}\n{}", text(&out));
    }
    // the mask alone (no check) bounds the dividend by the mask
    let q = vec![ldx(Size::DW, R4, R1, 0), alu32_imm(Alu::And, R4, 0xfff), alu32_imm(Alu::Div, R4, 16), jmp_imm(Jmp::Jlt, R4, 3, 1), mov64_imm(R4, 3), mov64_reg(R0, R4), exit()];
    let out = pass_on(&q);
    assert_eq!(guard_bounds(&out), vec![0xfff / 16], "{}", text(&out));
}
