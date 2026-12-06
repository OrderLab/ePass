//! `edge_eq`: a compare against a register that is known, on that edge, to
//! hold a constant uses the constant instead. gcc keeps the result of a call
//! that returned 0 on the path that goes on and compares a later pointer with
//! that register; the verifier only recognises a null check against the
//! immediate 0.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::{DefaultFacts, Facts};
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{prog, run, Input, MapDef};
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

/// gcc keeps the result of `bpf_map_update_elem` (0 on the path that goes on)
/// in a register and later compares a lookup result against it instead of
/// against the immediate 0:
///   r7 = update(...); if (r0 != 0) goto out; r8 = lookup(...); if (r8 == r7) goto out; *r8 = ctx
fn null_check_against_a_zero_register(use_zero_reg: bool) -> Vec<u64> {
    prog![
        mov64_reg(R6, R1),
        ldx(Size::DW, R9, R6, 0),
        st(Size::W, R10, -4, 0),
        st(Size::DW, R10, -16, 0),
        ld_map_fd(R1, 0),
        mov64_reg(R2, R10),
        alu64_imm(Alu::Add, R2, -4),
        mov64_reg(R3, R10),
        alu64_imm(Alu::Add, R3, -16),
        mov64_imm(R4, 0),
        call(2), // map_update_elem: 0
        mov64_reg(R7, R0),
        jmp_imm(Jmp::Jne, R0, 0, 10), // -> out
        ld_map_fd(R1, 0),
        mov64_reg(R2, R10),
        alu64_imm(Alu::Add, R2, -4),
        call(1), // map_lookup_elem
        mov64_reg(R8, R0),
        if use_zero_reg { jmp_reg(Jmp::Jeq, R0, R7, 3) } else { jmp_imm(Jmp::Jeq, R0, 0, 3) },
        stx(Size::W, R8, R9, 0),
        mov64_imm(R0, 1),
        exit(),
        mov64_imm(R0, 0), // out
        exit()
    ]
}

/// Register-form compares of two registers (`if rA == rB`, `if rA != rB`).
fn register_equality_compares(out: &[u64]) -> usize {
    insns_of(out)
        .iter()
        .filter(|i| i.code & 7 == 5 && i.code & 8 != 0 && matches!(i.code & 0xf0, 0x10 | 0x50))
        .count()
}

fn map_input(a: u64) -> Input {
    let mut i = ctx_input(a);
    i.maps.insert(0, MapDef { key_size: 4, value_size: 64 });
    i
}

#[test]
fn a_null_check_against_a_register_known_to_be_zero_uses_the_immediate() {
    let p = null_check_against_a_zero_register(true);
    assert_eq!(register_equality_compares(&p), 1);
    let out = compile(&p);
    assert_eq!(register_equality_compares(&out), 0, "{}", text(&out));
    // the lookup result is compared with the immediate 0: a null check
    let t = text(&out);
    assert!(t.contains("if r0 == 0x0") || t.contains("if r8 == 0x0"), "{t}");
    for a in [0u64, 1, 0x1234_5678_9abc_def0] {
        let (x, y) = (run(&p, &map_input(a)), run(&out, &map_input(a)));
        assert_eq!(x.r0(), y.r0(), "ctx={a:#x}\n{t}");
        assert_eq!(x.events, y.events, "ctx={a:#x}\n{t}");
    }
    // control: with the pass off the register form stays
    let off = compile_with(&p, "!edge_eq", &DefaultFacts::default());
    assert_eq!(register_equality_compares(&off), 1, "{}", text(&off));
    // and the program that already uses the immediate is not changed in that respect
    let q = null_check_against_a_zero_register(false);
    assert_eq!(register_equality_compares(&compile(&q)), 0);
}

#[test]
fn a_compare_against_a_register_that_is_not_known_to_be_zero_is_left_alone() {
    // r7 = update result, but the check is `if r0 == 0 goto out` (so r7 is NOT known on the
    // continuing path to be anything): the lookup result is compared with r7 as it is.
    let mut p = null_check_against_a_zero_register(true);
    // jne -> jeq: the compare now sits on the path where the update result is nonzero
    assert_eq!(p[13], jmp_imm(Jmp::Jne, R0, 0, 10));
    p[13] = jmp_imm(Jmp::Jeq, R0, 0, 10);
    let out = compile(&p);
    assert_eq!(register_equality_compares(&out), 1, "{}", text(&out));
    for a in [0u64, 1, 77] {
        let (x, y) = (run(&p, &map_input(a)), run(&out, &map_input(a)));
        assert_eq!(x.r0(), y.r0(), "ctx={a:#x}\n{}", text(&out));
    }
}

#[test]
fn only_the_compare_operand_is_replaced_by_the_known_constant() {
    // x = update result, `if x != 0 goto out`; later `*(u32 *)(r10 - 8) = x` and a call using x:
    // the stored value stays a register read of the same value (not rewritten), the program behaves the same.
    let p = prog![
        mov64_reg(R6, R1),
        st(Size::W, R10, -4, 0),
        st(Size::DW, R10, -16, 0),
        ld_map_fd(R1, 0),
        mov64_reg(R2, R10),
        alu64_imm(Alu::Add, R2, -4),
        mov64_reg(R3, R10),
        alu64_imm(Alu::Add, R3, -16),
        mov64_imm(R4, 0),
        call(2),
        mov64_reg(R7, R0),
        jmp_imm(Jmp::Jne, R0, 0, 4),
        ldx(Size::DW, R8, R6, 0),
        jmp_reg(Jmp::Jeq, R8, R7, 2), // compare against x (== 0 here)
        mov64_reg(R0, R8),
        exit(),
        mov64_imm(R0, 99),
        exit()
    ];
    let out = compile(&p);
    assert_eq!(register_equality_compares(&out), 0, "{}", text(&out));
    for a in [0u64, 5] {
        let (x, y) = (run(&p, &map_input(a)), run(&out, &map_input(a)));
        assert_eq!(x.r0(), y.r0(), "ctx={a}\n{}", text(&out));
    }
}
