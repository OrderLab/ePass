//! Execution budget (`insn_budget`, `jmp_complexity`), `div_by_zero` and
//! `optimize_compaction`: every test lifts a hand-assembled program, runs the
//! pass through the driver and compares with the reference interpreter. A
//! run that satisfies the property behaves as before; a run that violates it
//! ends in the guard (`throw_ret`, here 77).

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{prog, run, Input, MapDef};
use epass_std::{disasm, StdHost};

const THROW: u64 = 77;
const MAP_FD: u32 = 7;

fn compile(p: &[u64], popt: &str) -> Vec<u64> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 14, ..Limits::USERSPACE }, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, throw_ret: THROW as i32, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&insns), gopt, popt, requested: true, func_starts: &[] };
    let out = driver::run(&ctx, &facts, &policy, &req).unwrap_or_else(|e| panic!("compile with '{popt}': {e}"));
    let res = match out {
        Outcome::Compiled(o) => o.insns.iter().map(|i| i.to_u64()).collect(),
        Outcome::LoadOriginal(e) => panic!("ePass failed open: {e:?}"),
    };
    res
}

fn text(p: &[u64]) -> String {
    let v: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    disasm::program(&v)
}

fn input(a: u64, b: u64) -> Input {
    let mut i = Input::default();
    i.ctx[..8].copy_from_slice(&a.to_le_bytes());
    i.ctx[8..16].copy_from_slice(&b.to_le_bytes());
    i.maps.insert(MAP_FD, MapDef { key_size: 4, value_size: 8 });
    i.max_steps = 10_000_000;
    i
}

fn r0(p: &[u64], a: u64, b: u64) -> Option<u64> {
    run(p, &input(a, b)).r0()
}

/// `r0 = 0; for (i = 0; i < ctx[0]; i++) r0 += 3; return r0`.
fn counted_loop() -> Vec<u64> {
    prog![
        ldx(Size::W, R2, R1, 0),
        mov64_imm(R0, 0),
        mov64_imm(R3, 0),
        jmp_reg(Jmp::Jge, R3, R2, 3),
        alu64_imm(Alu::Add, R0, 3),
        alu64_imm(Alu::Add, R3, 1),
        ja(-4),
        exit(),
    ]
}

/// main: `for (k = 0; k < ctx[0]; k++) r0 += f(ctx[8])` with
/// `f(m) = sum of 1 for i < m`.
fn loop_calling_a_loop() -> Vec<u64> {
    prog![
        ldx(Size::W, R6, R1, 0),  // 0  k bound
        ldx(Size::W, R7, R1, 8),  // 1  m
        mov64_imm(R8, 0),         // 2  acc
        mov64_imm(R9, 0),         // 3  k
        jmp_reg(Jmp::Jge, R9, R6, 4), // 4 -> 9
        mov64_reg(R1, R7),        // 5
        call_local(5),            // 6 -> 12
        alu64_reg(Alu::Add, R8, R0), // 7
        alu64_imm(Alu::Add, R9, 1),  // 8 (falls into the back jump)
        // 9: back edge or exit
        jmp_reg(Jmp::Jlt, R9, R6, -6), // 9 -> 4
        mov64_reg(R0, R8),        // 10
        exit(),                   // 11
        // f at 12
        mov64_imm(R0, 0),         // 12
        mov64_imm(R2, 0),         // 13
        jmp_reg(Jmp::Jge, R2, R1, 3), // 14 -> 18
        alu64_imm(Alu::Add, R0, 1),   // 15
        alu64_imm(Alu::Add, R2, 1),   // 16
        ja(-4),                   // 17 -> 14
        exit(),                   // 18
    ]
}

#[test]
fn frame_budget_stops_long_loops_and_keeps_short_ones() {
    let p = counted_loop();
    let out = compile(&p, "insn_budget(limit=100)");
    for n in [0u64, 1, 5, 10] {
        assert_eq!(r0(&p, n, 0), r0(&out, n, 0), "n={n} is within the budget\n{}", text(&out));
    }
    for n in [100u64, 1000, 100_000] {
        assert_eq!(r0(&out, n, 0), Some(THROW), "n={n} exceeds the budget\n{}", text(&out));
    }
    // Cooperative (default): the counter itself is compared with the limit.
    assert!(text(&out).contains("<= 0x64 goto"), "{}", text(&out));
    assert!(!text(&out).contains("^="), "{}", text(&out));
    // Independent: the compare is on a copy passed through the xor idiom of
    // `forget` (with a never-written slot); the behaviour is the same.
    let ind = compile(&p, "insn_budget(limit=100,indep=1)");
    assert!(text(&ind).contains("^="), "{}", text(&ind));
    for n in [0u64, 1, 5, 10] {
        assert_eq!(r0(&p, n, 0), r0(&ind, n, 0), "n={n}\n{}", text(&ind));
    }
    for n in [100u64, 1000] {
        assert_eq!(r0(&ind, n, 0), Some(THROW), "n={n}\n{}", text(&ind));
    }

}

#[test]
fn every_site_mode_keeps_short_runs_and_stops_long_ones() {
    let p = counted_loop();
    for at in ["loops", "joins", "blocks"] {
        let out = compile(&p, &format!("insn_budget(limit=200,at={at})"));
        for n in [0u64, 3, 10] {
            assert_eq!(r0(&p, n, 0), r0(&out, n, 0), "at={at} n={n}\n{}", text(&out));
        }
        assert_eq!(r0(&out, 10_000, 0), Some(THROW), "at={at}\n{}", text(&out));
    }
}

#[test]
fn an_acyclic_function_within_the_limit_gets_no_check() {
    let p = prog![
        ldx(Size::W, R2, R1, 0),
        mov64_imm(R0, 1),
        jmp_imm(Jmp::Jeq, R2, 0, 1),
        mov64_imm(R0, 2),
        exit(),
    ];
    assert_eq!(compile(&p, "insn_budget"), compile(&p, ""));
    assert_eq!(compile(&p, "jmp_complexity"), compile(&p, ""));
    // A limit below the longest path keeps a check, which fires at entry.
    let out = compile(&p, "insn_budget(limit=2)");
    assert_eq!(r0(&out, 0, 0), Some(THROW), "{}", text(&out));
}

#[test]
fn callees_count_per_activation_in_both_modes() {
    let p = loop_calling_a_loop();
    // 20 calls of a 20-iteration loop: each activation stays below 300
    // counted instructions; the callee's work is not added to the caller's.
    let frame = compile(&p, "insn_budget(limit=300)");
    let shared = compile(&p, &format!("insn_budget(limit=300,fd={MAP_FD})"));
    assert_eq!(r0(&p, 20, 20), Some(400));
    assert_eq!(r0(&frame, 20, 20), Some(400), "{}", text(&frame));
    assert_eq!(r0(&shared, 20, 20), Some(400), "{}", text(&shared));
    // A callee activation past the limit throws: its caller gets throw_ret
    // as the call's result and goes on.
    assert_eq!(r0(&frame, 2, 1000), Some(2 * THROW), "{}", text(&frame));
    // A long loop in the main function is stopped in both modes.
    assert_eq!(r0(&frame, 1000, 0), Some(THROW), "{}", text(&frame));
    assert_eq!(r0(&shared, 1000, 0), Some(THROW), "{}", text(&shared));
    for (k, m) in [(0u64, 0u64), (1, 3), (2, 5), (3, 2)] {
        assert_eq!(r0(&p, k, m), r0(&frame, k, m), "k={k} m={m}\n{}", text(&frame));
        assert_eq!(r0(&p, k, m), r0(&shared, k, m), "k={k} m={m}\n{}", text(&shared));
    }
    // The map is looked up in the main function only (a subprogram may run
    // under its caller's spin lock, where no helper may be called).
    let lookups = shared.iter().filter(|&&r| r & 0xff == 0x85 && (r >> 32) == 1).count();
    assert_eq!(lookups, 1, "{}", text(&shared));
}

#[test]
fn the_shared_count_is_handed_to_a_tail_call() {
    // `for (i = 0; i < ctx[0]; i++) ; bpf_tail_call(ctx, map 3, 0); return i`
    let mut p = prog![
        mov64_reg(R6, R1),
        ldx(Size::W, R2, R1, 0),
        mov64_imm(R7, 0),
        jmp_reg(Jmp::Jge, R7, R2, 2),
        alu64_imm(Alu::Add, R7, 1),
        ja(-3),
        mov64_reg(R1, R6),
    ];
    p.extend(ld_map_fd(R2, 3));
    p.extend(prog![mov64_imm(R3, 0), call(12), mov64_reg(R0, R7), exit()]);
    let out = compile(&p, &format!("insn_budget(fd={MAP_FD})"));
    let v: Vec<BpfInsn> = out.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let tc = v.iter().position(|i| i.code == 0x85 && i.imm == 12).expect("tail call");
    // The instruction before the argument setup stores the count through the map value pointer.
    let flush = v[..tc].iter().rposition(|i| i.code == 0x7b && i.off == 0);
    assert!(flush.is_some(), "{}", text(&out));
    for n in [0u64, 5, 100] {
        assert_eq!(r0(&p, n, 0), r0(&out, n, 0), "{}", text(&out));
    }
}

#[test]
fn the_shared_counter_is_reset_at_every_exit_of_the_main_function() {
    let p = prog![
        ldx(Size::W, R2, R1, 0),
        mov64_imm(R0, 0),
        jmp_imm(Jmp::Jeq, R2, 0, 1),
        exit(),
        mov64_imm(R3, 0),
        jmp_imm(Jmp::Jge, R3, 10, 2),
        alu64_imm(Alu::Add, R3, 1),
        ja(-3),
        mov64_reg(R0, R3),
        exit(),
    ];
    let out = compile(&p, &format!("insn_budget(fd={MAP_FD})"));
    let v: Vec<BpfInsn> = out.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let exits = v.iter().filter(|i| i.code == 0x95).count();
    // `*(u64 *)(r + 0) = 0`: one per exit (the original two and the trap).
    let resets = v.iter().filter(|i| i.code == 0x7a && i.off == 0 && i.imm == 0).count();
    assert!(exits >= 3 && resets >= 3, "exits {exits} resets {resets}\n{}", text(&out));
    for n in [0u64, 1] {
        assert_eq!(r0(&p, n, 0), r0(&out, n, 0), "{}", text(&out));
    }
}

#[test]
fn jmp_complexity_counts_executed_blocks() {
    let p = counted_loop();
    let out = compile(&p, "jmp_complexity(limit=100)");
    // Per iteration the loop runs two blocks (test and body).
    for n in [0u64, 1, 10, 40] {
        assert_eq!(r0(&p, n, 0), r0(&out, n, 0), "n={n}\n{}", text(&out));
    }
    for n in [60u64, 1000] {
        assert_eq!(r0(&out, n, 0), Some(THROW), "n={n}\n{}", text(&out));
    }
}

#[test]
fn budget_options_are_validated() {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 24);
    let policy = Policy::permissive(&heap);
    for bad in ["insn_budget(limit=0)", "insn_budget(limit=x)", "insn_budget(at=edges)", "insn_budget(fd=-1)", "insn_budget(limit=1,limit=2)", "insn_budget(100)", "insn_budget(indep=2)", "jmp_complexity(nope=1)", "div_by_zero(mod=2)", "optimize_compaction(1)"] {
        assert!(epass_core::pm::Pipeline::build(&policy, bad, &heap).is_err(), "{bad}");
    }
    for good in ["insn_budget", "insn_budget(limit=5,fd=3,at=joins)", "insn_budget(indep=1)", "insn_budget(fd=3,indep=0)", "jmp_complexity(limit=7)", "div_by_zero(mod=1)", "optimize_compaction"] {
        assert!(epass_core::pm::Pipeline::build(&policy, good, &heap).is_ok(), "{good}");
    }
}

/// `r0 = 100 + ctx[0] / ctx[8]` (64-bit, or 32-bit with `w`).
fn division(op: Alu, wide: bool) -> Vec<u64> {
    let d = if wide { alu64_reg(op, R2, R3) } else { alu32_reg(op, R2, R3) };
    prog![
        ldx(Size::DW, R2, R1, 0),
        ldx(Size::DW, R3, R1, 8),
        d,
        mov64_imm(R0, 100),
        alu64_reg(Alu::Add, R0, R2),
        exit(),
    ]
}

#[test]
fn div_by_zero_stops_a_zero_divisor_only() {
    for wide in [true, false] {
        let p = division(Alu::Div, wide);
        let out = compile(&p, "div_by_zero");
        for (a, b) in [(10u64, 3u64), (0, 1), (u64::MAX, 7), (12, 0x1_0000_0001)] {
            assert_eq!(r0(&p, a, b), r0(&out, a, b), "wide={wide} a={a} b={b}\n{}", text(&out));
        }
        assert_eq!(r0(&p, 10, 0), Some(100));
        assert_eq!(r0(&out, 10, 0), Some(THROW), "wide={wide}\n{}", text(&out));
        // 2^32 is zero in the low half: a 32-bit division by zero.
        let expect = if wide { r0(&p, 10, 1 << 32) } else { Some(THROW) };
        assert_eq!(r0(&out, 10, 1 << 32), expect, "wide={wide}\n{}", text(&out));
    }
    // Modulo only with mod=1.
    let p = division(Alu::Mod, true);
    assert_eq!(compile(&p, "div_by_zero"), compile(&p, ""));
    let out = compile(&p, "div_by_zero(mod=1)");
    assert_eq!(r0(&out, 10, 0), Some(THROW), "{}", text(&out));
    assert_eq!(r0(&out, 10, 4), r0(&p, 10, 4));
}

#[test]
fn div_by_zero_discharges_constant_and_guarded_divisors() {
    let k = prog![ldx(Size::DW, R0, R1, 0), alu64_imm(Alu::Div, R0, 7), exit()];
    assert_eq!(compile(&k, "div_by_zero"), compile(&k, ""));
    let guarded = prog![
        ldx(Size::DW, R2, R1, 0),
        ldx(Size::DW, R3, R1, 8),
        mov64_imm(R0, 0),
        jmp_imm(Jmp::Jeq, R3, 0, 2),
        alu64_reg(Alu::Div, R2, R3),
        mov64_reg(R0, R2),
        exit(),
    ];
    assert_eq!(compile(&guarded, "div_by_zero"), compile(&guarded, ""));
    // A 64-bit test does not cover a 32-bit division.
    let narrow = prog![
        ldx(Size::DW, R2, R1, 0),
        ldx(Size::DW, R3, R1, 8),
        mov64_imm(R0, 0),
        jmp_imm(Jmp::Jeq, R3, 0, 2),
        alu32_reg(Alu::Div, R2, R3),
        mov64_reg(R0, R2),
        exit(),
    ];
    let out = compile(&narrow, "div_by_zero");
    assert_ne!(out, compile(&narrow, ""));
    assert_eq!(r0(&out, 10, 1 << 32), Some(THROW), "{}", text(&out));
}

#[test]
fn optimize_compaction_turns_a_shift_pair_into_a_32_bit_move() {
    let p = prog![
        ldx(Size::DW, R0, R1, 0),
        alu64_imm(Alu::Lsh, R0, 32),
        alu64_imm(Alu::Rsh, R0, 32),
        exit(),
    ];
    let out = compile(&p, "optimize_compaction");
    assert!(out.len() < compile(&p, "").len(), "{}", text(&out));
    assert!(text(&out).contains("w0 = w0"), "{}", text(&out));
    for x in [0u64, 1, 0xffff_ffff, 0x1_0000_0000, 0xdead_beef_cafe_f00d, u64::MAX] {
        assert_eq!(r0(&p, x, 0), r0(&out, x, 0), "x={x:#x}\n{}", text(&out));
    }
    // An arithmetic shift, or a shift by another amount, is left alone.
    let q = prog![
        ldx(Size::DW, R0, R1, 0),
        alu64_imm(Alu::Lsh, R0, 32),
        alu64_imm(Alu::Arsh, R0, 32),
        exit(),
    ];
    assert_eq!(compile(&q, "optimize_compaction"), compile(&q, ""));
}

#[test]
fn a_loop_that_holds_a_reservation_is_charged_but_not_stopped() {
    // r7 = ringbuf_reserve(map 5, 8, 0); if !r7 return 0;
    // for (i = 0; i < ctx[0]; i++) ; ringbuf_discard(r7, 0); return i
    let mut p = prog![mov64_reg(R6, R1)];
    p.extend(ld_map_fd(R1, 5));
    p.extend(prog![
        mov64_imm(R2, 8),
        mov64_imm(R3, 0),
        call(131),
        jmp_imm(Jmp::Jeq, R0, 0, 11),
        mov64_reg(R7, R0),
        ldx(Size::W, R8, R6, 0),
        mov64_imm(R9, 0),
        jmp_reg(Jmp::Jge, R9, R8, 2),
        alu64_imm(Alu::Add, R9, 1),
        ja(-3),
        mov64_reg(R1, R7),
        mov64_imm(R2, 0),
        call(133),
        mov64_reg(R0, R9),
        exit(),
    ]);
    // The early exit above jumps here.
    p.extend(prog![mov64_imm(R0, 0), exit()]);
    let out = compile(&p, "insn_budget(limit=50)");
    // A throw inside the loop would exit holding the reservation: the
    // header is charged but not checked.
    assert!(!text(&out).contains("<= 0x32 goto"), "{}", text(&out));
    assert_ne!(out, compile(&p, ""), "the header is charged");
    for n in [0u64, 3, 1000] {
        assert_eq!(r0(&p, n, 0), r0(&out, n, 0), "n={n}\n{}", text(&out));
    }
}

#[test]
fn a_subprogram_that_may_return_a_pointer_does_not_throw() {
    // main: return *(u32 *)f(ctx, ctx[0]); f(p, n): loop n times, return p.
    let p = prog![
        ldx(Size::W, R2, R1, 0),
        call_local(2),
        ldx(Size::W, R0, R0, 0),
        exit(),
        mov64_imm(R3, 0),
        jmp_reg(Jmp::Jge, R3, R2, 2),
        alu64_imm(Alu::Add, R3, 1),
        ja(-3),
        mov64_reg(R0, R1),
        exit(),
    ];
    let out = compile(&p, "insn_budget(limit=20)");
    for n in [0u64, 2, 1000] {
        assert_eq!(r0(&p, n, 0), Some(n));
        assert_eq!(r0(&out, n, 0), Some(n), "n={n}\n{}", text(&out));
    }
}

#[test]
fn the_v1_optimize_ir_transformations_are_dce_and_stack_promote() {
    // v1 `optimize_ir`: (1) remove_no_user_insn, (2) remove_unused_alloc (a
    // stack slot that is stored and never loaded loses its stores).
    let p = prog![
        ldx(Size::DW, R2, R1, 0),
        alu64_imm(Alu::Mul, R2, 3),       // dead: no user
        stx(Size::DW, R10, R1, -8),       // dead store: the slot is never loaded
        st(Size::W, R10, -16, 7),         // dead store
        mov64_imm(R0, 5),
        exit(),
    ];
    // v2's dce keeps the unused load; `dead_loads` deletes it.
    let dflt = compile(&p, "");
    assert_eq!(dflt.len(), 3, "{}", text(&dflt));
    let full = compile(&p, "dead_loads");
    assert_eq!(full.len(), 2, "{}", text(&full)); // r0 = 5; exit
    for x in [0u64, 9] {
        assert_eq!(r0(&p, x, 0), r0(&full, x, 0));
    }
    // dce alone removes the dead arithmetic; the stores go with stack_promote.
    let no_sp = compile(&p, "!stack_promote");
    assert!(text(&no_sp).contains("r10 -8"), "{}", text(&no_sp));
    assert!(!text(&no_sp).contains("*= 3"), "{}", text(&no_sp));
    let no_dce = compile(&p, "!dce");
    assert!(!text(&no_dce).contains("r10 -8"), "{}", text(&no_dce));
}
