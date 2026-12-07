//! `refine_spills` (register allocator): a branch on the reload of a spilled value stores the refined
//! copy back into the slot, so a verifier that does not link a copy to its stack slot (Linux before 6.12)
//! still sees the range check when the value is reloaded later.
//!
//! These tests check the shape of the output and, with the reference interpreter, that it computes the same
//! results.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::{DefaultFacts, Isa};
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Input};
use epass_std::{disasm, StdHost};

fn compile(p: &[u64], colors: u8, refine: bool) -> Vec<u64> {
    compile_with(p, colors, refine, "")
}

fn compile_with(p: &[u64], colors: u8, refine: bool, popt: &str) -> Vec<u64> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(
        &heap,
        Limits {
            log_bytes: 1 << 14,
            ..Limits::USERSPACE
        },
        Level::Warn,
    )
    .unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt {
        check: true,
        verify_each: true,
        isa: Some(Isa::V3),
        ra_colors: colors,
        refine_spills: refine,
        ..Gopt::default()
    };
    let req = Request {
        input: DInput::Bytecode(&insns),
        gopt,
        popt,
        requested: true,
        func_starts: &[],
    };
    let res = match driver::run(&ctx, &facts, &policy, &req)
        .unwrap_or_else(|e| panic!("{colors} colors, popt {popt:?}: {e}"))
    {
        Outcome::Compiled(o) => o.insns.iter().map(|i| i.to_u64()).collect(),
        Outcome::LoadOriginal(e) => panic!("failed open: {e:?}"),
    };
    res
}

fn text(p: &[u64]) -> String {
    let v: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    disasm::program(&v)
}

/// `(compare register, store of it into a frame slot right after)` pairs: the instruction following a
/// conditional jump is `*(u64 *)(r10 - N) = rX` with rX the register the jump tested.
fn refine_stores(p: &[u64]) -> usize {
    let mut n = 0;
    for w in p.windows(2) {
        let (j, s) = (BpfInsn::from_u64(w[0]), BpfInsn::from_u64(w[1]));
        let is_cond = matches!(j.code & 7, 5 | 6)
            && (j.code & 0xf0) != 0x00
            && (j.code & 0xf0) != 0x80
            && (j.code & 0xf0) != 0x90;
        // BPF_STX | BPF_MEM | BPF_DW
        if is_cond && s.code == 0x7b && s.dst == 10 && s.src == j.dst {
            n += 1;
        }
    }
    n
}

/// `v = ctx.u64` (unbounded), four more values live across a helper call and the check, `if v > 100 return 0`,
/// then every value is used (the return value is their sum).
fn range_checked_value() -> Vec<u64> {
    vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        ldx(Size::DW, R8, R6, 8),
        ldx(Size::DW, R9, R6, 16),
        ldx(Size::DW, R2, R6, 24),
        ldx(Size::DW, R3, R6, 32),
        stx(Size::DW, R10, R2, -8),
        stx(Size::DW, R10, R3, -16),
        call(7),
        ldx(Size::DW, R2, R10, -8),
        ldx(Size::DW, R3, R10, -16),
        alu64_reg(Alu::Add, R8, R2),
        alu64_reg(Alu::Add, R9, R3),
        jmp_imm(Jmp::Jgt, R7, 100, 5),
        alu64_reg(Alu::Add, R7, R8),
        alu64_reg(Alu::Add, R7, R9),
        alu64_reg(Alu::Add, R7, R0),
        mov64_reg(R0, R7),
        exit(),
        mov64_imm(R0, 0),
        exit(),
    ]
}

fn ctx_with(a: u64, b: u64, c: u64) -> Input {
    let mut i = Input::default();
    for (k, v) in [a, b, c, 4, 5].iter().enumerate() {
        i.ctx[8 * k..8 * k + 8].copy_from_slice(&v.to_le_bytes());
    }
    i
}

#[test]
fn a_range_check_of_a_spilled_value_is_stored_back() {
    let p = range_checked_value();
    let mut seen = false;
    for colors in [4u8, 5, 6] {
        let on = compile(&p, colors, true);
        let off = compile(&p, colors, false);
        let (n_on, n_off) = (refine_stores(&on), refine_stores(&off));
        assert!(
            n_on >= n_off,
            "{colors} colors: {n_on} vs {n_off}\n{}",
            text(&on)
        );
        if n_on > n_off {
            seen = true;
            // exactly the store(s) are added
            assert_eq!(on.len() - off.len(), n_on - n_off, "{colors} colors");
        }
        for (a, b, c) in [
            (0u64, 1u64, 2u64),
            (100, 7, 9),
            (101, 7, 9),
            (u64::MAX, 1, 1),
            (50, u64::MAX, 3),
        ] {
            let i = ctx_with(a, b, c);
            assert_eq!(
                run(&p, &i).r0(),
                run(&on, &i).r0(),
                "{colors} colors refine, ctx=({a},{b},{c})\n{}",
                text(&on)
            );
            assert_eq!(
                run(&p, &i).r0(),
                run(&off, &i).r0(),
                "{colors} colors plain, ctx=({a},{b},{c})"
            );
        }
    }
    assert!(
        seen,
        "no register budget spilled the checked value; the test program needs more pressure"
    );
}

#[test]
fn without_register_pressure_nothing_changes() {
    // no call, few values: nothing is spilled, so there is no slot to refresh
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        ldx(Size::DW, R8, R6, 8),
        jmp_imm(Jmp::Jgt, R7, 100, 3),
        alu64_reg(Alu::Add, R7, R8),
        mov64_reg(R0, R7),
        exit(),
        mov64_imm(R0, 0),
        exit(),
    ];
    let on = compile(&p, 10, true);
    let off = compile(&p, 10, false);
    assert_eq!(on, off, "no spill, no write-back");
    assert_eq!(refine_stores(&on), 0);
}

#[test]
fn the_store_goes_only_where_the_slot_is_read_again() {
    // v is compared and then dead on both paths: a store back would be useless (and could clobber a shared slot)
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        ldx(Size::DW, R8, R6, 8),
        ldx(Size::DW, R9, R6, 16),
        ldx(Size::DW, R2, R6, 24),
        stx(Size::DW, R10, R2, -8),
        call(7),
        ldx(Size::DW, R2, R10, -8),
        alu64_reg(Alu::Add, R8, R2),
        alu64_reg(Alu::Add, R8, R9),
        alu64_reg(Alu::Add, R8, R0),
        jmp_imm(Jmp::Jgt, R7, 100, 2),
        mov64_reg(R0, R8),
        exit(),
        mov64_imm(R0, 1),
        exit(),
    ];
    for colors in [4u8, 5, 6] {
        let on = compile(&p, colors, true);
        let off = compile(&p, colors, false);
        assert_eq!(
            on,
            off,
            "{colors} colors: v is dead after the compare\n{}",
            text(&on)
        );
    }
}

#[test]
fn the_gopt_flag_turns_it_off() {
    let g = Gopt::parse("isa=v3,norefine").unwrap();
    assert!(!g.refine_spills);
    assert!(Gopt::parse("isa=v3").unwrap().refine_spills);
    assert!(Gopt::parse("norefine=1").is_err());
}

// ---- the store must go only where the slot still belongs to the value ---------------------------------------

/// The loop of the slot-sharing hazard. `v = ctx[0]` is defined in the loop header, live across a call and
/// compared (`if v > 100`); on the bounding edge, block S, `v` is dead (the only later reload is the one in front
/// of this compare, reached around the back edge through `v`'s definition). S is a join of the compare and of a
/// block X whose edge into S is a constant-false branch: `const_prop` removes the edge, so S keeps a phi with the
/// single input `w = ctx[1]` when the `phi` pass is off (`!phi`, the tuner's base pipeline). The phi is live across
/// a call in S. With 6 or 7 colors `v` and the phi are spilled; they do not interfere, so they share a slot; the
/// phi's edge copy runs at the start of S, before the block's instructions. Returns `sum (w + 1)` over the loop.
/// Variants: `v_used_in_s` adds `acc += v` in S (v live on entry to S); `w_before_call` loads `w` before the call
/// (w spilled too); `w_again_in_s` reads `ctx[1]` again in S, which `ctx_cse` merges into `w`'s load, so `w` is live
/// in S, interferes with the phi and gets its own slot: the phi's edge copy is then a slot-to-slot move.
fn loop_with_phi_successor(v_used_in_s: bool, w_before_call: bool, w_again_in_s: bool) -> Vec<u64> {
    let mut p = vec![mov64_reg(R6, R1), mov64_imm(R7, 0)];
    let h = p.len() as i64;
    p.push(ldx(Size::DW, R9, R6, 0)); // H: v
    if w_before_call {
        p.push(ldx(Size::DW, R8, R6, 8)); // w (live across the call: spilled too)
        p.push(call(7));
    } else {
        p.push(call(7));
        p.push(ldx(Size::DW, R8, R6, 8)); // w
    }
    let b = p.len();
    p.push(0); // if v > 100 goto X
    let s = p.len() as i64;
    p.push(call(7)); // S: phi(w) live across a call
    p.push(alu64_reg(Alu::Add, R7, R8)); // acc += phi
    if v_used_in_s {
        p.push(alu64_reg(Alu::Add, R7, R9)); // acc += v: v is live on entry to S
    }
    if w_again_in_s {
        p.push(ldx(Size::DW, R1, R6, 8));
        p.push(alu64_reg(Alu::Add, R7, R1));
    }
    let latch = p.len() as i64;
    p.push(alu64_imm(Alu::Add, R7, 1));
    let at = p.len() as i64;
    p.push(jmp_imm(Jmp::Jlt, R7, 3000, (h - at - 1) as i16));
    p.push(mov64_reg(R0, R7));
    p.push(exit());
    let x = p.len() as i64;
    p[b] = jmp_imm(Jmp::Jgt, R9, 100, (x - b as i64 - 1) as i16);
    p.push(mov64_imm(R8, 7)); // X
    p.push(mov64_imm(R4, 0));
    let at = p.len() as i64;
    p.push(jmp_imm(Jmp::Jne, R4, 0, (s - at - 1) as i16)); // never taken
    let at = p.len() as i64;
    p.push(ja((latch - at - 1) as i16));
    p
}

fn loop_inputs() -> Vec<Input> {
    [(50u64, 1000u64), (50, 7), (100, 2999), (0, 0), (101, 5), (u64::MAX, 1), (7, u64::MAX)]
        .iter()
        .map(|&(v, w)| {
            let mut i = Input::default();
            i.ctx[0..8].copy_from_slice(&v.to_le_bytes());
            i.ctx[8..16].copy_from_slice(&w.to_le_bytes());
            for k in 2..6 {
                i.ctx[8 * k..8 * k + 8].copy_from_slice(&(k as u64 * 3).to_le_bytes());
            }
            i
        })
        .collect()
}

fn same_results(orig: &[u64], out: &[u64], what: &str) {
    for (n, i) in loop_inputs().iter().enumerate() {
        assert_eq!(run(orig, i).r0(), run(out, i).r0(), "{what}, input #{n}\n{}", text(out));
    }
}

/// The reproducer. Before the fix (store guarded by "some path from S reaches a reload of the slot") the output
/// of the loop above, with `!phi` and 6 or 7 colors, returned 3009 instead of 3003 for `v = 50, w = 1000`: the
/// write-back of `v`'s reload at the start of S overwrote the phi that shared `v`'s slot, so `acc += phi` added
/// `v`. Now no store is inserted (v is dead on entry to S) and the output equals the one without the write-back.
///
/// `bounded` is the same shape with a loop the kernel verifier accepts (3 iterations, returns `r8` of the last one:
/// `w` on the S path): before the fix, `epasstool --gopt ra_colors=6 --popt '!phi'` output of it loaded on Linux
/// 6.12.120 and 6.6.163 as a `syscall` program and returned 50 instead of 1000 for `ctx = (50, 1000)`.
#[test]
fn a_dead_value_does_not_overwrite_a_phi_that_shares_its_slot() {
    let bounded = vec![
        mov64_reg(R6, R1),              // 0 ctx
        mov64_imm(R7, 0),               // 1 i
        ldx(Size::DW, R9, R6, 0),       // 2 H: v
        call(7),                        // 3
        ldx(Size::DW, R8, R6, 8),       // 4 w
        jmp_imm(Jmp::Jgt, R9, 100, 5),  // 5 if v > 100 goto X (11)
        call(7),                        // 6 S: phi(w) live across a call
        alu64_imm(Alu::Add, R7, 1),     // 7 latch
        jmp_imm(Jmp::Jlt, R7, 3, -7),   // 8 goto H (2)
        mov64_reg(R0, R8),              // 9
        exit(),                         // 10
        mov64_imm(R8, 7),               // 11 X
        mov64_imm(R4, 0),               // 12
        jmp_imm(Jmp::Jne, R4, 0, -8),   // 13 never taken (S)
        ja(-8),                         // 14 goto latch (7)
    ];
    for p in [loop_with_phi_successor(false, false, false), bounded] {
        for colors in [6u8, 7] {
            let on = compile_with(&p, colors, true, "!phi");
            let off = compile_with(&p, colors, false, "!phi");
            same_results(&p, &off, &format!("{colors} colors, !phi, norefine"));
            same_results(&p, &on, &format!("{colors} colors, !phi, refine"));
            assert_eq!(on, off, "{colors} colors: v is dead on entry to the bounded successor\n{}", text(&on));
        }
    }
}

/// The same loop with the default pipeline (the `phi` pass removes the single-input phi): no clobber was possible,
/// but the store was inserted although `v` is dead there (a wasted instruction). Also at the production budget of 10
/// colors when `ctx_cse` keeps two context fields live across both calls (`a`, `b` read again after each call).
#[test]
fn a_value_dead_after_the_check_in_a_loop_gets_no_store() {
    let p = loop_with_phi_successor(false, false, false);
    for colors in [6u8, 7, 8] {
        let on = compile_with(&p, colors, true, "");
        let off = compile_with(&p, colors, false, "");
        same_results(&p, &on, &format!("{colors} colors, refine"));
        assert_eq!(on, off, "{colors} colors\n{}", text(&on));
    }
    let mut q = vec![mov64_reg(R6, R1), mov64_imm(R7, 0)];
    let h = q.len() as i64;
    q.extend([ldx(Size::DW, R9, R6, 0), ldx(Size::DW, R1, R6, 16), ldx(Size::DW, R2, R6, 24), call(7)]);
    q.extend([ldx(Size::DW, R1, R6, 16), alu64_reg(Alu::Add, R7, R1), ldx(Size::DW, R2, R6, 24), alu64_reg(Alu::Add, R7, R2)]);
    q.push(ldx(Size::DW, R8, R6, 8));
    let b = q.len();
    q.push(0);
    q.extend([call(7), ldx(Size::DW, R1, R6, 16), alu64_reg(Alu::Add, R7, R1), ldx(Size::DW, R2, R6, 24)]);
    q.extend([alu64_reg(Alu::Add, R7, R2), alu64_reg(Alu::Add, R7, R8), alu64_imm(Alu::Add, R7, 1)]);
    let at = q.len() as i64;
    q.push(jmp_imm(Jmp::Jlt, R7, 3000, (h - at - 1) as i16));
    q.extend([mov64_reg(R0, R7), exit()]);
    let x = q.len() as i64;
    q[b] = jmp_imm(Jmp::Jgt, R9, 100, (x - b as i64 - 1) as i16);
    q.extend([mov64_imm(R0, 0), exit()]);
    let on = compile_with(&q, 10, true, "");
    let off = compile_with(&q, 10, false, "");
    same_results(&q, &on, "ctx_cse loop, 10 colors");
    assert!(on.len() > 21, "the 10-color loop no longer spills\n{}", text(&on));
    assert_eq!(on, off, "10 colors\n{}", text(&on));
}

/// `v` is a loop-header phi (a memory phi once spilled: the back edge's copy writes its slot) that is dead on the
/// bounding edge: no store, with and without the `phi` pass.
#[test]
fn a_loop_header_phi_dead_after_the_check_gets_no_store() {
    let p = vec![
        mov64_reg(R6, R1),              // 0
        mov64_imm(R7, 0),               // 1 acc
        ldx(Size::DW, R9, R6, 0),       // 2 v0
        call(7),                        // 3 H: v = phi(v0, v1) live across a call
        ldx(Size::DW, R8, R6, 8),       // 4 w
        jmp_imm(Jmp::Jgt, R9, 100, 7),  // 5 if v > 100 goto X (13)
        call(7),                        // 6 S
        alu64_reg(Alu::Add, R7, R8),    // 7
        ldx(Size::DW, R9, R6, 32),      // 8 LATCH: v1
        alu64_imm(Alu::Add, R7, 1),     // 9
        jmp_imm(Jmp::Jlt, R7, 3000, -8),// 10 goto H (3)
        mov64_reg(R0, R7),              // 11
        exit(),                         // 12
        mov64_imm(R8, 7),               // 13 X
        mov64_imm(R4, 0),               // 14
        jmp_imm(Jmp::Jne, R4, 0, -10),  // 15 never taken (S)
        ja(-9),                         // 16 goto LATCH (8)
    ];
    for popt in ["", "!phi"] {
        for colors in [6u8, 7] {
            let on = compile_with(&p, colors, true, popt);
            let off = compile_with(&p, colors, false, popt);
            same_results(&p, &on, &format!("{colors} colors, {popt:?}, refine"));
            assert_eq!(on, off, "{colors} colors, {popt:?}\n{}", text(&on));
        }
    }
}

/// `v` live on entry to the bounded successor: the store is still made (the original case, inside the loop). With `!phi`
/// and 6 colors the successor starts with the edge copy of a memory phi whose input is in another slot: a
/// slot-to-slot move through a temporary register, emitted while the reload that the store writes back is live.
/// The temporary must not be the reload's register (`ldx rA, [fp-x]; stx [fp-y], rA; stx [fp-v], rT`, rA != rT,
/// right after `if rT > 100`).
#[test]
fn a_value_live_after_the_check_keeps_its_store() {
    let mut shape_seen = false;
    for (w_before_call, w_again_in_s) in [(false, false), (true, false), (true, true)] {
        let p = loop_with_phi_successor(true, w_before_call, w_again_in_s);
        let mut seen = false;
        for popt in ["", "!phi"] {
            for colors in [6u8, 7, 8] {
                let what = format!("{colors} colors, {popt:?}, w_before_call={w_before_call}, w_again_in_s={w_again_in_s}");
                let on = compile_with(&p, colors, true, popt);
                let off = compile_with(&p, colors, false, popt);
                same_results(&p, &off, &format!("{what}, norefine"));
                same_results(&p, &on, &format!("{what}, refine"));
                if on.len() == off.len() + 1 {
                    seen = true;
                }
                let w: Vec<BpfInsn> = on.iter().map(|&r| BpfInsn::from_u64(r)).collect();
                for k in 0..w.len().saturating_sub(3) {
                    let (j, l, s1, s2) = (w[k], w[k + 1], w[k + 2], w[k + 3]);
                    if j.code == 0x25 && j.imm == 100 && l.code == 0x79 && l.src == 10 && s1.code == 0x7b && s1.dst == 10
                        && s1.src == l.dst && s2.code == 0x7b && s2.dst == 10 && s2.src == j.dst && l.dst != j.dst
                    {
                        shape_seen = true;
                    }
                }
            }
        }
        assert!(seen, "w_before_call={w_before_call}, w_again_in_s={w_again_in_s}: no budget produced the write-back");
    }
    assert!(shape_seen, "no configuration put a slot-to-slot phi copy in front of the write-back");
}

/// A branch whose two edges go to one block is emitted as a plain jump: there is no check to write back.
/// (The lifter already turns `if r > C goto +0` into `br`; the IR can still contain such a branch.)
#[test]
fn both_edges_to_one_block_get_no_store() {
    use epass_core::cg::{self, CgOptions};
    use epass_core::ir::parse::parse;
    let ir = "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = load.u64 [%arg1+8]\n  %2 = load.u64 [%arg1+16]\n  \
              %3 = call helper#7()\n  condbr.64.ugt %0, 100, bb1, bb1\nbb1:\n  %4 = call helper#7()\n  \
              %5 = add.64 %0, %1\n  %6 = add.64 %5, %2\n  ret %6\n}";
    let out = |refine: bool| -> Vec<u64> {
        let host = StdHost::new();
        let heap = Heap::new(&host, 1 << 28);
        let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
        let mut f = parse(ir, &heap, &ctx).unwrap();
        let o = CgOptions { ra_colors: 6, check: true, refine_spills: refine, ..CgOptions::default() };
        let words: Vec<u64> = cg::compile(&mut f, &ctx, &o).unwrap().insns.iter().map(|i| i.to_u64()).collect();
        words
    };
    let (on, off) = (out(true), out(false));
    assert!(off.iter().any(|&w| BpfInsn::from_u64(w).code == 0x7b), "the compared value is not spilled\n{}", text(&off));
    assert_eq!(on, off, "\n{}", text(&on));
}
