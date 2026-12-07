//! Lowerings for older kernels: `xadd_dead` (atomic fetch-add with a dead
//! result becomes a plain add, which kernels before 5.12 accept) and
//! `sdiv_lower` (signed division/remainder below ISA v4).
//!
//! Each test compiles an assembled program through the normal driver and
//! checks the shape of the output (no fetching atomic, no `off = 1`
//! div/mod) and, with the reference interpreter, that the output behaves
//! like the original on edge-case and pseudo-random inputs.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::{DefaultFacts, Isa};
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Input, Insn};
use epass_std::{disasm, StdHost};

fn compile_with(p: &[u64], isa: Option<Isa>, popt: &str) -> Result<Vec<u64>, String> {
    compile_colors(p, isa, popt, 10)
}

fn compile_colors(p: &[u64], isa: Option<Isa>, popt: &str, colors: u8) -> Result<Vec<u64>, String> {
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
        isa,
        ra_colors: colors,
        ..Gopt::default()
    };
    let req = Request {
        input: DInput::Bytecode(&insns),
        gopt,
        popt,
        requested: true,
        func_starts: &[],
    };
    let res = match driver::run(&ctx, &facts, &policy, &req) {
        Ok(Outcome::Compiled(o)) => Ok(o.insns.iter().map(|i| i.to_u64()).collect()),
        Ok(Outcome::LoadOriginal(e)) => Err(format!("failed open: {e:?}")),
        Err(e) => Err(format!("{e}")),
    };
    res
}

fn compile(p: &[u64], isa: Isa) -> Vec<u64> {
    compile_with(p, Some(isa), "").unwrap_or_else(|e| panic!("{e}"))
}

fn text(p: &[u64]) -> String {
    let v: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    disasm::program(&v)
}

fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    Insn {
        code,
        dst,
        src,
        off,
        imm,
    }
    .encode()
}

// -------------------------------------------------------------- xadd_dead

/// imm fields of every `BPF_STX | BPF_ATOMIC` word in `p`.
fn atomics(p: &[u64]) -> Vec<i32> {
    p.iter()
        .filter(|&&r| matches!(r as u8, 0xc3 | 0xdb))
        .map(|&r| (r >> 32) as i32)
        .collect()
}

fn mem_input() -> Input {
    Input::default()
}

#[test]
fn a_fetch_add_with_a_dead_result_becomes_a_plain_add() {
    for (size, store, add) in [
        (Size::DW, 5i32, 7i32),
        (Size::W, 5, 7),
        (Size::DW, -1, 3),
        (Size::W, i32::MAX, 1),
    ] {
        // r1 = 7; fetch_add(*(r10-8), r1)  (r1 dead);  r0 = *(r10-8)
        let p = vec![
            st(size, R10, -8, store),
            mov64_imm(R1, add),
            atomic(size, R10, R1, -8, 0x01),
            ldx(size, R0, R10, -8),
            exit(),
        ];
        let out = compile(&p, Isa::V3);
        assert_eq!(atomics(&out), vec![0], "{size:?}:\n{}", text(&out));
        let (a, b) = (run(&p, &mem_input()), run(&out, &mem_input()));
        assert_eq!(a.r0(), b.r0(), "{size:?}\n{}", text(&out));
        // control: without the pass the fetching form stays
        let off = compile_with(&p, Some(Isa::V3), "!xadd_dead").unwrap();
        assert_eq!(atomics(&off), vec![1], "{}", text(&off));
    }
}

#[test]
fn a_fetch_add_whose_result_is_used_stays() {
    // r0 = fetch_add(...)  (the old value is the return value)
    let p = vec![
        st(Size::DW, R10, -8, 5),
        mov64_imm(R1, 7),
        atomic(Size::DW, R10, R1, -8, 0x01),
        mov64_reg(R0, R1),
        exit(),
    ];
    let out = compile(&p, Isa::V3);
    assert_eq!(atomics(&out), vec![1], "{}", text(&out));
    assert_eq!(run(&p, &mem_input()).r0(), Some(5));
    assert_eq!(run(&out, &mem_input()).r0(), Some(5));
}

#[test]
fn a_result_used_only_by_dead_code_counts_as_dead() {
    // r2 = r1 * 3 is computed from the fetched value but nothing reads r2
    let p = vec![
        st(Size::DW, R10, -8, 5),
        mov64_imm(R1, 7),
        atomic(Size::DW, R10, R1, -8, 0x01),
        mov64_reg(R2, R1),
        alu64_imm(Alu::Mul, R2, 3),
        ldx(Size::DW, R0, R10, -8),
        exit(),
    ];
    let out = compile(&p, Isa::V3);
    assert_eq!(atomics(&out), vec![0], "{}", text(&out));
    assert_eq!(run(&p, &mem_input()).r0(), run(&out, &mem_input()).r0());
}

#[test]
fn a_result_used_on_one_path_only_stays() {
    // if ctx.u64 == 0 { return old value } else { return *(r10-8) }
    let p = vec![
        mov64_reg(R6, R1),
        st(Size::DW, R10, -8, 5),
        mov64_imm(R1, 7),
        atomic(Size::DW, R10, R1, -8, 0x01),
        ldx(Size::DW, R2, R6, 0),
        jmp_imm(Jmp::Jne, R2, 0, 2),
        mov64_reg(R0, R1),
        exit(),
        ldx(Size::DW, R0, R10, -8),
        exit(),
    ];
    let out = compile(&p, Isa::V3);
    assert_eq!(atomics(&out), vec![1], "{}", text(&out));
    for v in [0u64, 1] {
        let mut i = Input::default();
        i.ctx[..8].copy_from_slice(&v.to_le_bytes());
        assert_eq!(
            run(&p, &i).r0(),
            run(&out, &i).r0(),
            "ctx={v}\n{}",
            text(&out)
        );
    }
}

#[test]
fn only_add_is_rewritten() {
    // fetch-or / and / xor / xchg / cmpxchg with a dead result keep their form: no plain form exists before 5.12
    for op in [0x41, 0x51, 0xa1, 0xe1] {
        let p = vec![
            st(Size::DW, R10, -8, 5),
            mov64_imm(R1, 6),
            atomic(Size::DW, R10, R1, -8, op),
            ldx(Size::DW, R0, R10, -8),
            exit(),
        ];
        let out = compile(&p, Isa::V3);
        assert_eq!(atomics(&out), vec![op], "op {op:#x}:\n{}", text(&out));
        assert_eq!(
            run(&p, &mem_input()).r0(),
            run(&out, &mem_input()).r0(),
            "op {op:#x}"
        );
    }
    let p = vec![
        st(Size::DW, R10, -8, 5),
        mov64_imm(R0, 5),
        mov64_imm(R1, 6),
        atomic(Size::DW, R10, R1, -8, 0xf1),
        ldx(Size::DW, R0, R10, -8),
        exit(),
    ];
    let out = compile(&p, Isa::V3);
    assert_eq!(atomics(&out), vec![0xf1], "{}", text(&out));
    assert_eq!(run(&p, &mem_input()).r0(), run(&out, &mem_input()).r0());
}

#[test]
fn a_plain_add_is_untouched_and_the_pass_is_independent_of_the_isa() {
    let p = vec![
        st(Size::W, R10, -4, 1),
        mov64_imm(R1, 2),
        atomic(Size::W, R10, R1, -4, 0x00),
        ldx(Size::W, R0, R10, -4),
        exit(),
    ];
    let p_f = vec![
        st(Size::W, R10, -4, 1),
        mov64_imm(R1, 2),
        atomic(Size::W, R10, R1, -4, 0x01),
        ldx(Size::W, R0, R10, -4),
        exit(),
    ];
    for isa in [Isa::V1, Isa::V2, Isa::V3, Isa::V4] {
        assert_eq!(atomics(&compile(&p, isa)), vec![0]);
        assert_eq!(atomics(&compile(&p_f, isa)), vec![0], "isa {isa:?}");
    }
}

#[test]
fn the_dead_result_register_is_free_for_the_allocator() {
    // Several fetch-adds in a row whose results are dead, on a map value pointer in a callee-saved register.
    let mut p = vec![
        mov64_reg(R6, R1),
        st(Size::DW, R10, -8, 0),
        st(Size::DW, R10, -16, 0),
        ldx(Size::DW, R7, R6, 0),
    ];
    for k in 0..6 {
        p.push(mov64_reg(R1, R7));
        p.push(alu64_imm(Alu::Add, R1, k));
        p.push(atomic(
            Size::DW,
            R10,
            R1,
            if k % 2 == 0 { -8 } else { -16 },
            0x01,
        ));
    }
    p.push(ldx(Size::DW, R0, R10, -8));
    p.push(ldx(Size::DW, R2, R10, -16));
    p.push(alu64_reg(Alu::Xor, R0, R2));
    p.push(exit());
    let out = compile(&p, Isa::V3);
    assert!(atomics(&out).iter().all(|&x| x == 0), "{}", text(&out));
    for v in [0u64, 3, u64::MAX] {
        let mut i = Input::default();
        i.ctx[..8].copy_from_slice(&v.to_le_bytes());
        assert_eq!(run(&p, &i).r0(), run(&out, &i).r0(), "ctx={v}");
    }
}

// -------------------------------------------------------------- sdiv_lower

#[derive(Clone, Copy, Debug)]
enum W {
    W32,
    W64,
}

/// `r0 = r6 s/ r7` (or s%), reading both operands from the context.
fn sdiv_reg(w: W, modulo: bool) -> Vec<u64> {
    let (code, off) = (
        match w {
            W::W32 => 0x04 | 0x08,
            W::W64 => 0x07 | 0x08,
        } | if modulo { 0x90 } else { 0x30 },
        1,
    );
    vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R0, R6, 0),
        ldx(Size::DW, R7, R6, 8),
        raw(code, R0, R7, off, 0),
        exit(),
    ]
}

/// `r0 = r6 s/ imm`.
fn sdiv_imm(w: W, modulo: bool, imm: i32) -> Vec<u64> {
    let code = match w {
        W::W32 => 0x04,
        W::W64 => 0x07,
    } | if modulo { 0x90 } else { 0x30 };
    vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R0, R6, 0),
        raw(code, R0, 0, 1, imm),
        exit(),
    ]
}

fn ctx2(a: u64, b: u64) -> Input {
    let mut i = Input::default();
    i.ctx[..8].copy_from_slice(&a.to_le_bytes());
    i.ctx[8..16].copy_from_slice(&b.to_le_bytes());
    i
}

fn has_signed_divmod(p: &[u64]) -> bool {
    p.iter().any(|&r| {
        let i = Insn::decode(r);
        // ALU/ALU64 DIV/MOD, K or X source (bit 3 masked), off = 1: signed
        matches!(i.code & 0xf7, 0x37 | 0x97 | 0x34 | 0x94) && i.off == 1
    })
}

fn edge_values() -> Vec<u64> {
    let mut v = vec![
        0u64,
        1,
        2,
        3,
        7,
        10,
        u64::MAX,
        u64::MAX - 1,
        (-7i64) as u64,
        (-2i64) as u64,
        1 << 63,
        (1 << 63) + 1,
        (1 << 63) - 1,
        0x8000_0000,
        0x7fff_ffff,
        0xffff_ffff,
        0xffff_ffff_8000_0000,
        0x1_0000_0000,
        0x1_8000_0000,
        0xdead_beef_0000_0001,
    ];
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..24 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.push(x);
        v.push(x >> 32);
        v.push(x as u32 as u64);
        v.push(((x as i64) >> 40) as u64);
    }
    v
}

fn check_pairs(p: &[u64], out: &[u64], what: &str) {
    let vals = edge_values();
    for &a in &vals {
        for &b in &vals {
            let (x, y) = (run(p, &ctx2(a, b)), run(out, &ctx2(a, b)));
            assert_eq!(x.r0(), y.r0(), "{what}: a={a:#x} b={b:#x}\n{}", text(out));
        }
    }
}

#[test]
fn signed_division_and_remainder_below_v4_match_the_reference() {
    for isa in [Isa::V1, Isa::V3] {
        for w in [W::W32, W::W64] {
            for modulo in [false, true] {
                let p = sdiv_reg(w, modulo);
                let out = compile(&p, isa);
                assert!(
                    !has_signed_divmod(&out),
                    "{w:?} mod={modulo}:\n{}",
                    text(&out)
                );
                check_pairs(&p, &out, &format!("{w:?} mod={modulo} {isa:?}"));
            }
        }
    }
}

#[test]
fn signed_division_by_constants_below_v4_matches_the_reference() {
    let imms = [
        1,
        -1,
        2,
        -2,
        3,
        -3,
        7,
        -7,
        10,
        255,
        256,
        1000,
        i32::MAX,
        i32::MIN,
        i32::MIN + 1,
        0x4000_0000,
    ];
    for w in [W::W32, W::W64] {
        for modulo in [false, true] {
            for imm in imms {
                let p = sdiv_imm(w, modulo, imm);
                let out = compile(&p, Isa::V3);
                assert!(
                    !has_signed_divmod(&out),
                    "{w:?} mod={modulo} imm={imm}:\n{}",
                    text(&out)
                );
                check_pairs(&p, &out, &format!("{w:?} mod={modulo} imm={imm}"));
            }
        }
    }
}

#[test]
fn a_constant_zero_divisor_folds_below_v4() {
    // The verifier rejects `r0 s/= 0` (imm form) but the lifter may produce it from a register that holds 0.
    for w in [W::W32, W::W64] {
        for modulo in [false, true] {
            let code = match w {
                W::W32 => 0x04 | 0x08,
                W::W64 => 0x07 | 0x08,
            } | if modulo { 0x90 } else { 0x30 };
            let p = vec![
                mov64_reg(R6, R1),
                ldx(Size::DW, R0, R6, 0),
                mov64_imm(R7, 0),
                raw(code, R0, R7, 1, 0),
                exit(),
            ];
            let out = compile(&p, Isa::V3);
            assert!(!has_signed_divmod(&out), "{}", text(&out));
            check_pairs(&p, &out, &format!("zero divisor {w:?} mod={modulo}"));
        }
    }
}

#[test]
fn v4_keeps_the_signed_instruction_and_ablation_restores_the_refusal() {
    let p = sdiv_reg(W::W64, false);
    let out = compile(&p, Isa::V4);
    assert!(has_signed_divmod(&out), "{}", text(&out));
    // without the pass, a v3 target cannot encode the instruction (the behaviour without these lowerings)
    let e = compile_with(&p, Some(Isa::V3), "!sdiv_lower").unwrap_err();
    assert!(e.contains("sdiv/smod"), "{e}");
}

#[test]
fn the_expansion_survives_small_register_budgets() {
    // Many live values around the division: forces spills at 4 colors.
    let mut p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        ldx(Size::DW, R8, R6, 8),
        ldx(Size::DW, R9, R6, 16),
    ];
    p.push(mov64_reg(R0, R7));
    p.push(raw(0x07 | 0x08 | 0x30, R0, R8, 1, 0));
    p.push(mov64_reg(R2, R9));
    p.push(raw(0x04 | 0x08 | 0x90, R2, R8, 1, 0));
    p.push(alu64_reg(Alu::Add, R0, R2));
    p.push(alu64_reg(Alu::Add, R0, R7));
    p.push(alu64_reg(Alu::Add, R0, R9));
    p.push(exit());
    for colors in [4u8, 5, 6, 10] {
        let out = compile_colors(&p, Some(Isa::V3), "", colors)
            .unwrap_or_else(|e| panic!("{colors} colors: {e}"));
        assert!(!has_signed_divmod(&out), "{}", text(&out));
        for (a, b, c) in [
            (100u64, 7u64, 9u64),
            (u64::MAX, 3, 1 << 63),
            (1 << 63, u64::MAX, 5),
            (5, 0, 5),
        ] {
            let mut i = ctx2(a, b);
            i.ctx[16..24].copy_from_slice(&c.to_le_bytes());
            assert_eq!(
                run(&p, &i).r0(),
                run(&out, &i).r0(),
                "{colors} colors: {a:#x} {b:#x} {c:#x}\n{}",
                text(&out)
            );
        }
    }
}
