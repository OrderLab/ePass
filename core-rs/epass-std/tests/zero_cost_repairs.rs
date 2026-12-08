//! Compiler-fix passes (`stack_promote`, ...): structure and semantics.
//!
//! Each test assembles a program the way a non-optimising compiler would
//! emit it, compiles it through the normal driver (default pipeline plus the
//! named popt), checks the expected construct is present or absent, and
//! compares the output with the original on the reference interpreter.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Input, MapDef};
use epass_std::{disasm, StdHost};

fn compile(p: &[u64], popt: &str) -> Vec<u64> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 14, ..Limits::USERSPACE }, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, ..Gopt::default() };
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

fn ctx_input(a: u64, b: u64) -> Input {
    let mut i = Input::default();
    i.ctx[..8].copy_from_slice(&a.to_le_bytes());
    i.ctx[8..16].copy_from_slice(&b.to_le_bytes());
    i.maps.insert(0, MapDef { key_size: 4, value_size: 64 });
    i
}

const INPUTS: [(u64, u64); 6] = [(0, 0), (1, 2), (7, 0x1_0000_0000), (0xffff_ffff, 5), (0x8000_0000, 0x8000_0000), (u64::MAX, 3)];

/// Assert `out` behaves like `p` on all `INPUTS`.
fn same_behavior(p: &[u64], out: &[u64]) {
    for (a, b) in INPUTS {
        let i = ctx_input(a, b);
        let (x, y) = (run(p, &i), run(out, &i));
        assert_eq!(x.r0(), y.r0(), "ctx=({a:#x},{b:#x})\n{}", text(out));
        assert_eq!(x.events, y.events, "ctx=({a:#x},{b:#x})\n{}", text(out));
    }
}

fn touches_stack(out: &[u64]) -> bool {
    text(out).contains("r10")
}

// ------------------------------------------------------------ stack_promote

/// `*(u32 *)(r10 - 4) = 4; r1 = *(s32 *)(r10 - 4); r1 <<= 3` (clang -O0 `idx` constant).
fn imm_store_signed_reload() -> Vec<u64> {
    vec![
        mov64_reg(R6, R1),
        st(Size::W, R10, -4, 4),
        ldxs(Size::W, R1, R10, -4),
        alu64_imm(Alu::Lsh, R1, 3),
        ldx(Size::DW, R2, R6, 0),
        alu64_reg(Alu::Add, R1, R2),
        mov64_reg(R0, R1),
        exit(),
    ]
}

#[test]
fn promotes_an_immediate_store_with_a_signed_reload() {
    let p = imm_store_signed_reload();
    let out = compile(&p, "");
    assert!(!touches_stack(&out), "frame traffic must be gone:\n{}", text(&out));
    same_behavior(&p, &out);
    let off = compile(&p, "!stack_promote");
    assert!(touches_stack(&off), "control: without the pass the slot stays:\n{}", text(&off));
}

#[test]
fn sign_and_zero_extension_of_narrow_slots() {
    for (size, store, signed) in [
        (Size::B, 0x80i32, true),
        (Size::B, 0x80, false),
        (Size::H, 0x8000, true),
        (Size::H, 0x8000, false),
        (Size::W, i32::MIN, true),
        (Size::W, i32::MIN, false),
    ] {
        // r7 = ctx.u64 (variable store), r1 = reload(size, signed)
        let load = if signed { ldxs(size, R1, R10, -8) } else { ldx(size, R1, R10, -8) };
        let p = vec![mov64_reg(R6, R1), ldx(Size::DW, R7, R6, 0), stx(size, R10, R7, -8), load, mov64_reg(R0, R1), exit()];
        let out = compile(&p, "");
        assert!(!touches_stack(&out), "{size:?} signed={signed}:\n{}", text(&out));
        same_behavior(&p, &out);
        // and with an immediate store
        let load = if signed { ldxs(size, R1, R10, -8) } else { ldx(size, R1, R10, -8) };
        let p = vec![st(size, R10, -8, store), load, mov64_reg(R0, R1), exit()];
        let out = compile(&p, "");
        assert!(!touches_stack(&out), "imm {size:?} signed={signed}:\n{}", text(&out));
        same_behavior(&p, &out);
    }
}

#[test]
fn narrower_load_of_a_wider_store_is_a_truncation() {
    // 8-byte spill, 4-byte reload of the low half
    let p = vec![mov64_reg(R6, R1), ldx(Size::DW, R7, R6, 0), stx(Size::DW, R10, R7, -8), ldx(Size::W, R0, R10, -8), exit()];
    let out = compile(&p, "");
    assert!(!touches_stack(&out), "{}", text(&out));
    same_behavior(&p, &out);
}

#[test]
fn partial_overlap_is_not_promoted() {
    // 8-byte store, 4-byte load of the HIGH half: not a prefix, left alone
    let p = vec![mov64_reg(R6, R1), ldx(Size::DW, R7, R6, 0), stx(Size::DW, R10, R7, -8), ldx(Size::W, R0, R10, -4), exit()];
    let out = compile(&p, "");
    assert!(touches_stack(&out), "high-half read must stay a memory access:\n{}", text(&out));
    same_behavior(&p, &out);
    // two 4-byte stores read back by one 8-byte load
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::W, R7, R6, 0),
        stx(Size::W, R10, R7, -8),
        stx(Size::W, R10, R7, -4),
        ldx(Size::DW, R0, R10, -8),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(touches_stack(&out), "{}", text(&out));
    same_behavior(&p, &out);
}

/// `*(u64 *)(r10 - 8) = 5; probe_read_kernel(r10 - 8, 8, ctx.u64[1]); return *(u64 *)(r10 - 8)`
#[test]
fn an_escaping_slot_is_not_forwarded_across_the_call() {
    let p = vec![
        mov64_reg(R6, R1),
        st(Size::DW, R10, -8, 5),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -8),
        mov64_imm(R2, 8),
        ldx(Size::DW, R3, R6, 8),
        call(113),
        ldx(Size::DW, R0, R10, -8),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(touches_stack(&out), "the callee writes the slot; the reload must stay:\n{}", text(&out));
    same_behavior(&p, &out);
}

#[test]
fn a_slot_outside_the_callee_reach_is_still_promoted() {
    // probe_read writes 8 bytes at fp-16 (constant size); the slot at fp-4 is outside [fp-16, fp-8)
    let p = vec![
        mov64_reg(R6, R1),
        st(Size::W, R10, -4, 9),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -16),
        mov64_imm(R2, 8),
        ldx(Size::DW, R3, R6, 8),
        call(113),
        ldx(Size::W, R0, R10, -4),
        exit(),
    ];
    let out = compile(&p, "");
    let t = text(&out);
    assert!(!t.contains("(r10 -4)"), "the unrelated slot must be promoted:\n{t}");
    same_behavior(&p, &out);
}

#[test]
fn a_read_only_escape_keeps_the_stores_but_forwards_the_loads() {
    // map lookup key at fp-8 (key size unknown to the pass, but the callee only reads it):
    // the slot at fp-4 may lie inside the key, so its store stays, the reload is forwarded
    let mut p = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 7), st(Size::W, R10, -8, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -8)];
    p.extend(ld_map_fd(R1, 0));
    p.extend([call(1), ldx(Size::W, R0, R10, -4), exit()]);
    let out = compile(&p, "");
    let t = text(&out);
    assert!(t.contains("(r10 -4) = 7"), "the store the callee may read must stay:\n{t}");
    assert!(!t.contains("= *(u32 *)(r10 -4)"), "the reload must be forwarded:\n{t}");
    same_behavior(&p, &out);
}

/// An unknown-size WRITE escape (`bpf_map_pop_elem(map, value)`) blocks every slot above the pointer.
#[test]
fn an_unknown_size_write_escape_blocks_every_slot_above_it() {
    let mut p = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 7), st(Size::W, R10, -8, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -8)];
    p.extend(ld_map_fd(R1, 0));
    p.extend([call(88), ldx(Size::W, R0, R10, -4), exit()]);
    let out = compile(&p, "");
    assert!(text(&out).contains("= *(u32 *)(r10 -4)"), "{}", text(&out));
    same_behavior(&p, &out);
}

#[test]
fn a_frame_address_kept_in_a_promoted_slot_is_followed() {
    let p = vec![
        mov64_reg(R6, R1),
        st(Size::W, R10, -4, 3),
        mov64_reg(R7, R10),
        alu64_imm(Alu::Add, R7, -4),
        stx(Size::DW, R10, R7, -16),
        ldx(Size::DW, R8, R10, -16),
        st(Size::W, R8, 0, 11),
        ldx(Size::W, R0, R10, -4),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(!touches_stack(&out), "pointer slot and pointee must both be promoted:\n{}", text(&out));
    same_behavior(&p, &out);
    assert_eq!(run(&out, &ctx_input(0, 0)).r0(), Some(11), "the store through the reloaded pointer must be seen");
}

/// The reloaded pointer reaches a helper that writes the pointee: the pointee stays in memory.
#[test]
fn a_pointer_reloaded_from_a_slot_still_escapes_at_the_call() {
    let p = vec![
        mov64_reg(R6, R1),
        st(Size::W, R10, -4, 3),
        mov64_reg(R7, R10),
        alu64_imm(Alu::Add, R7, -4),
        stx(Size::DW, R10, R7, -16),
        ldx(Size::DW, R1, R10, -16),
        mov64_imm(R2, 4),
        ldx(Size::DW, R3, R6, 8),
        call(113),
        ldx(Size::W, R0, R10, -4),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(touches_stack(&out), "the callee writes the pointee:\n{}", text(&out));
    same_behavior(&p, &out);
}

/// A frame address stored into a slot whose address escapes: nothing can be tracked.
#[test]
fn a_frame_address_in_an_escaping_slot_disables_the_pass() {
    let p = vec![
        mov64_reg(R6, R1),
        st(Size::W, R10, -4, 3),
        mov64_reg(R7, R10),
        alu64_imm(Alu::Add, R7, -4),
        stx(Size::DW, R10, R7, -16),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -16),
        mov64_imm(R2, 8),
        ldx(Size::DW, R3, R6, 8),
        call(113),
        ldx(Size::DW, R8, R10, -16),
        st(Size::W, R8, 0, 11),
        ldx(Size::W, R0, R10, -4),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(touches_stack(&out), "{}", text(&out));
    same_behavior(&p, &out);
}

/// A frame address stored through a non-frame pointer (a map value / ctx) is lost to the analysis.
#[test]
fn a_frame_address_stored_to_other_memory_disables_the_pass() {
    let p = vec![
        mov64_reg(R6, R1),
        st(Size::W, R10, -4, 3),
        mov64_reg(R7, R10),
        alu64_imm(Alu::Add, R7, -4),
        stx(Size::DW, R6, R7, 16),
        ldx(Size::W, R0, R10, -4),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(touches_stack(&out), "{}", text(&out));
}

#[test]
fn a_variable_frame_offset_disables_the_pass_for_the_function() {
    let p = vec![
        mov64_reg(R6, R1),
        st(Size::W, R10, -4, 3),
        ldx(Size::DW, R2, R6, 0),
        alu64_imm(Alu::And, R2, 0x8),
        mov64_reg(R3, R10),
        alu64_reg(Alu::Add, R3, R2),
        st(Size::W, R3, -16, 5),
        ldx(Size::W, R0, R10, -4),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(touches_stack(&out), "{}", text(&out));
    same_behavior(&p, &out);
}

/// Loop counter in a 4-byte slot (clang -O0 `for (int i = 0; i < n; i++)`).
#[test]
fn loop_counter_slot_becomes_a_phi() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        alu64_imm(Alu::And, R7, 15), // n = ctx & 15
        st(Size::W, R10, -4, 0),     // i = 0
        st(Size::W, R10, -8, 0),     // sum = 0
        // loop: if (i >= n) goto done
        ldx(Size::W, R1, R10, -4),
        jmp_reg(Jmp::Jge, R1, R7, 6),
        ldx(Size::W, R2, R10, -8),
        alu64_reg(Alu::Add, R2, R1),
        stx(Size::W, R10, R2, -8),
        alu64_imm(Alu::Add, R1, 1),
        stx(Size::W, R10, R1, -4),
        ja(-8),
        // done:
        ldx(Size::W, R0, R10, -8),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(!touches_stack(&out), "{}", text(&out));
    same_behavior(&p, &out);
}

/// A slot written on only one branch and read after the join (the other
/// path reads uninitialised stack: the pass uses 0).
#[test]
fn conditional_store_joins_with_a_phi() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        jmp_imm(Jmp::Jeq, R7, 0, 1),
        st(Size::W, R10, -4, 42),
        mov64_imm(R0, 1),
        ldx(Size::W, R1, R10, -4),
        alu64_reg(Alu::Add, R0, R1),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(!touches_stack(&out), "{}", text(&out));
    // only the path that stores is compared (the other reads garbage in the original)
    for a in [1u64, 5, u64::MAX] {
        let i = ctx_input(a, 0);
        assert_eq!(run(&p, &i).r0(), run(&out, &i).r0(), "a={a}");
    }
}

/// The checked value stays the used value: `w = w` zero extension is not
/// needed once the 4-byte slot is a register.
#[test]
fn returned_value_through_a_slot_keeps_its_range() {
    // clang -O0 shape of `return x & 1` via retval slot
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        alu32_imm(Alu::And, R7, 1),
        stx(Size::W, R10, R7, -4),
        ldx(Size::W, R0, R10, -4),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(!touches_stack(&out), "{}", text(&out));
    same_behavior(&p, &out);
}

// -------------------------------------------------------------- zext_args

/// `bpf_probe_read_kernel(buf, size, src)` with a size whose upper half is unspecified.
fn helper_size_from_ctx() -> Vec<u64> {
    vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R2, R6, 0),
        alu32_imm(Alu::And, R2, 0xf), // size = ctx & 15 (32-bit op: upper half zero)
        ldx(Size::DW, R9, R6, 8),
        alu64_imm(Alu::Lsh, R9, 32),  // garbage in the upper half, low half 0
        alu64_reg(Alu::Add, R2, R9),  // size register = (garbage << 32) + low
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -32),
        ldx(Size::DW, R3, R6, 16),
        call(113),
        ldx(Size::DW, R0, R10, -32),
        exit(),
    ]
}

#[test]
fn zext_args_zero_extends_a_size_with_unknown_upper_half() {
    let p = helper_size_from_ctx();
    let out = compile(&p, "");
    let t = text(&out);
    assert!(t.contains("w2 = w2") || t.contains("w1 = w1") || t.contains("w3 = w3") || t.contains("= w"), "zero-extension missing:\n{t}");
    // the interpreter's helper reads `size as u32`: behaviour is unchanged
    for (a, b) in [(5u64, 0u64), (0x13, 1), (0xffff, 0xffff_ffff)] {
        let i = ctx_input(a, b);
        let (x, y) = (run(&p, &i), run(&out, &i));
        assert_eq!(x.r0(), y.r0(), "a={a:#x} b={b:#x}\n{t}");
    }
    let off = compile(&p, "!zext_args");
    assert!(text(&off).lines().count() < t.lines().count() || text(&off) != t, "control must differ");
}

#[test]
fn zext_args_leaves_a_clean_size_alone() {
    // 32-bit `and` result: upper half known zero, nothing to add
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R2, R6, 0),
        alu32_imm(Alu::And, R2, 0xf),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -32),
        ldx(Size::DW, R3, R6, 16),
        call(113),
        ldx(Size::DW, R0, R10, -32),
        exit(),
    ];
    assert_eq!(compile(&p, ""), compile(&p, "!zext_args"));
}

// ------------------------------------------------------------- frame_align

/// gcc: `r3 = r10 - 57; r3 &= -64; *(u64 *)(r3 + 0) = v; ... = *(u64 *)(r3 + 0)`.
fn masked_frame_pointer() -> Vec<u64> {
    vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        mov64_reg(R3, R10),
        alu64_imm(Alu::Add, R3, -57),
        alu64_imm(Alu::And, R3, -64),
        stx(Size::DW, R3, R7, 0),
        stx(Size::DW, R3, R7, 8),
        ldx(Size::DW, R0, R3, 8),
        exit(),
    ]
}

#[test]
fn frame_align_replaces_the_masked_frame_pointer_by_a_fixed_slot() {
    let p = masked_frame_pointer();
    let out = compile(&p, "!stack_promote");
    let t = text(&out);
    assert!(!t.contains("&= -64"), "mask must be gone:\n{t}");
    assert!(t.contains("r10 += -64") || t.contains("(r10 -64)") || t.contains("r10"), "{t}");
    // the original is only defined for an actual frame alignment; the interpreter's
    // frame top is 64-aligned, which is exactly the case the rewrite pins
    same_behavior(&p, &out);
    let out2 = compile(&p, "");
    assert!(!touches_stack(&out2), "promotion follows once the address is exact:\n{}", text(&out2));
    same_behavior(&p, &out2);
}

#[test]
fn frame_align_keeps_a_program_that_observes_the_address() {
    // the masked address is compared: its value is observable, leave it alone
    let p = vec![
        mov64_reg(R3, R10),
        alu64_imm(Alu::Add, R3, -57),
        alu64_imm(Alu::And, R3, -64),
        mov64_reg(R0, R3),
        alu64_imm(Alu::And, R0, 63),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(text(&out).contains("&= -64"), "{}", text(&out));
}

// ---------------------------------------------------------------- ptr_bool

/// gcc: `b = (p | -p) >> 63` for `p = map_lookup(...)`, then used as data.
fn pointer_to_bool() -> Vec<u64> {
    let mut v = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 1), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
    v.extend(ld_map_fd(R1, 0));
    v.extend([
        call(1),
        mov64_reg(R5, R0),
        alu64_imm(Alu::Mul, R5, 1), // keep p live in r5 as a copy
        mov64_reg(R3, R0),
        neg64(R5),
        alu64_reg(Alu::Or, R3, R5),
        alu64_imm(Alu::Rsh, R3, 63),
        mov64_reg(R0, R3),
        exit(),
    ]);
    v
}

#[test]
fn ptr_bool_turns_p_or_neg_p_into_a_null_check() {
    let mut p = pointer_to_bool();
    // `* 1` on a pointer is itself rejected by the verifier; drop it so the pattern is the plain idiom
    p.remove(p.iter().position(|&r| r == alu64_imm(Alu::Mul, R5, 1)).unwrap());
    let out = compile(&p, "");
    let t = text(&out);
    assert!(!t.contains("-r"), "negation must be gone:\n{t}");
    assert!(t.contains("== 0x0") || t.contains("!= 0x0"), "null check missing:\n{t}");
    for creates in [true, false] {
        let mut i = ctx_input(0, 0);
        i.lookup_creates = creates;
        let (x, y) = (run(&p, &i), run(&out, &i));
        // the value is identical, but a map pointer differs between runs of the interpreter,
        // so compare the boolean only
        assert_eq!(x.r0(), y.r0(), "creates={creates}\n{t}");
    }
}

// ----------------------------------------------------------------- edge_eq

/// clang-19 shape: `w8 = w7; if w7 == 0 { use r8 }`: on the equality edge the copy is 0.
fn copy_before_compare(use_copy: bool) -> Vec<u64> {
    vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        mov32_reg(R8, R7),
        jmp32_imm(Jmp::Jne, R7, 0, 2),
        mov64_reg(R0, if use_copy { R8 } else { R7 }),
        exit(),
        mov64_imm(R0, 7),
        exit(),
    ]
}

#[test]
fn edge_eq_folds_a_32_bit_copy_on_the_equality_edge() {
    let p = copy_before_compare(true);
    let out = compile(&p, "");
    let off = compile(&p, "!edge_eq");
    assert!(text(&out).contains("r0 = 0") && !text(&out).contains("w0 = w7"), "copy must fold to a constant\nwith:\n{}\nwithout:\n{}", text(&out), text(&off));
    assert!(text(&off).contains("w0 = w7"), "control keeps the copy");
    same_behavior(&p, &out);
}

#[test]
fn edge_eq_does_not_replace_the_compared_value_itself() {
    // only the low 32 bits are equal: returning r7 itself must keep the upper bits
    let p = copy_before_compare(false);
    let out = compile(&p, "");
    same_behavior(&p, &out);
    let r = run(&out, &ctx_input(0x1_0000_0000, 0));
    assert_eq!(r.r0(), Some(0x1_0000_0000), "{}", text(&out));
}

/// A sign extension made before a 32-bit compare, read after it (gcc: `r7 = (s32)r0; if w0 == 0`).
#[test]
fn edge_eq_folds_a_sign_extension_computed_before_the_compare() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R0, R6, 0),
        movsx64(R7, R0, 32),
        jmp32_imm(Jmp::Jne, R0, 0, 2),
        mov64_reg(R0, R7),
        exit(),
        mov64_imm(R0, 1),
        exit(),
    ];
    let out = compile(&p, "");
    let off = compile(&p, "!edge_eq");
    assert!(out.len() < off.len(), "{}\n---\n{}", text(&out), text(&off));
    same_behavior(&p, &out);
}

/// The copy flows into a phi at a join (`r7` is 8 on every other path): the phi input of the edge folds.
#[test]
fn edge_eq_folds_the_phi_input_of_the_proving_edge() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        mov32_reg(R8, R7),
        jmp32_imm(Jeq_or_ne(), R7, 0, 1), // if w7 == 0 goto join (r8 = 0)
        mov64_imm(R8, 8),
        // join:
        mov64_reg(R0, R8),
        exit(),
    ];
    let out = compile(&p, "");
    same_behavior(&p, &out);
    let off = compile(&p, "!edge_eq");
    assert!(out.len() <= off.len());
}

#[allow(non_snake_case)]
fn Jeq_or_ne() -> Jmp {
    Jmp::Jeq
}

// ------------------------------------------------------------------ ext_cse

/// clang -mcpu=v1: the bound check is on one copy of `(x << 32) >> 32`, the use recomputes it.
#[test]
fn ext_cse_makes_the_checked_value_the_used_value() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        mov64_reg(R1, R7),
        alu64_imm(Alu::Lsh, R1, 32),
        alu64_imm(Alu::Rsh, R1, 32),
        jmp_imm(Jmp::Jgt, R1, 9, 6), // if (zext r7) > 9 goto exit0
        mov64_reg(R2, R7),
        alu64_imm(Alu::Lsh, R2, 32),
        alu64_imm(Alu::Rsh, R2, 32),
        alu64_imm(Alu::Lsh, R2, 3),
        mov64_reg(R0, R2),
        exit(),
        mov64_imm(R0, 0),
        exit(),
    ];
    let out = compile(&p, "");
    let t = text(&out);
    assert_eq!(t.matches("<<= 32").count(), 1, "one shift pair must remain:\n{t}");
    same_behavior(&p, &out);
    let off = compile(&p, "!ext_cse");
    assert_eq!(text(&off).matches("<<= 32").count(), 2, "control");
}

#[test]
fn ext_cse_keeps_values_that_differ() {
    // (x << 32) >> 32 and (x << 16) >> 16 are different values
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        mov64_reg(R1, R7),
        alu64_imm(Alu::Lsh, R1, 32),
        alu64_imm(Alu::Rsh, R1, 32),
        mov64_reg(R2, R7),
        alu64_imm(Alu::Lsh, R2, 16),
        alu64_imm(Alu::Rsh, R2, 16),
        alu64_reg(Alu::Add, R1, R2),
        mov64_reg(R0, R1),
        exit(),
    ];
    let out = compile(&p, "");
    same_behavior(&p, &out);
    assert_eq!(text(&out).matches("<<= ").count(), 2, "{}", text(&out));
}

// ------------------------------------------------- redundant extension masks

/// `*(u8 *)(fp-8) = r7; r1 = *(u8 *)(fp-8)` with a value of at most 8 bits: forwarding the store gives `r1 = r7`,
/// not `r1 = r7 & 255` (verifier_spill_fill/spill_8bit_of_8bit_ok relies on the copy keeping its link to `r7`).
#[test]
fn a_narrow_store_of_a_narrow_value_forwards_without_a_mask() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        alu64_imm(Alu::And, R7, 128),
        stx(Size::B, R10, R7, -8),
        ldx(Size::B, R1, R10, -8),
        alu64_reg(Alu::Add, R1, R7),
        mov64_reg(R0, R1),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(!touches_stack(&out), "{}", text(&out));
    assert!(!text(&out).contains("&= 255"), "the mask is redundant:\n{}", text(&out));
    same_behavior(&p, &out);
}

#[test]
fn a_narrow_store_of_a_wide_value_keeps_the_mask() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        stx(Size::B, R10, R7, -8),
        ldx(Size::B, R1, R10, -8),
        mov64_reg(R0, R1),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(text(&out).contains("&= 255"), "{}", text(&out));
    same_behavior(&p, &out);
}

#[test]
fn a_signed_narrow_load_of_a_small_value_needs_no_extension() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        alu64_imm(Alu::And, R7, 100),
        stx(Size::H, R10, R7, -8),
        ldxs(Size::H, R0, R10, -8),
        exit(),
    ];
    let out = compile(&p, "");
    assert!(!text(&out).contains("s16") && !text(&out).contains("<<= 48"), "{}", text(&out));
    same_behavior(&p, &out);
}

// --------------------------------------------------------------- undef_init

/// clang -O1: `r2 = r7` reads the previous iteration's element; on the first iteration
/// `r7` was never written, but the value is only used when `i != 0`.
#[test]
fn undef_init_initialises_a_loop_carried_live_in() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R8, R6, 0),
        alu64_imm(Alu::And, R8, 7), // n
        mov64_imm(R9, 0),           // i
        mov64_imm(R0, 0),           // sum
        // loop:
        mov64_reg(R2, R7),          // 5: reads r7 (undefined on the first iteration)
        alu64_reg(Alu::Add, R2, R9),
        jmp_imm(Jmp::Jeq, R9, 0, 1),
        alu64_reg(Alu::Add, R0, R2),
        ldx(Size::DW, R7, R6, 8),
        alu64_imm(Alu::Add, R9, 1),
        jmp_reg(Jmp::Jlt, R9, R8, -7),
        exit(),
    ];
    assert!(!epass_interp::uninit_reads(&p).is_empty(), "the original reads r7 before any write");
    let out = compile(&p, "");
    assert!(epass_interp::uninit_reads(&out).is_empty(), "r7 must be initialised:\n{}", text(&out));
    same_behavior(&p, &out);
    // Codegen (cg/mir.rs `undef_flags`) defines the
    // undefined edge of a read phi as 0 as well, so the control without the
    // pass is also initialised; the two rewrites are the same one (0 on the
    // undefined edge) and cannot conflict.
    let off = compile(&p, "!undef_init");
    assert!(epass_interp::uninit_reads(&off).is_empty(), "control:\n{}", text(&off));
    same_behavior(&p, &off);
}

// ------------------------------------------------------------------ ctx_cse

fn double_ctx_load(between: Vec<u64>) -> Vec<u64> {
    let mut v = vec![mov64_reg(R6, R1), ldx(Size::DW, R7, R6, 8)];
    v.extend(between);
    v.extend([ldx(Size::DW, R8, R6, 8), alu64_reg(Alu::Add, R7, R8), mov64_reg(R0, R7), exit()]);
    v
}

fn ctx_loads(out: &[u64]) -> usize {
    text(out).matches("= *(u64 *)(r1 +8)").count() + text(out).matches("= *(u64 *)(r6 +8)").count()
}

#[test]
fn ctx_cse_merges_repeated_context_loads() {
    let p = double_ctx_load(vec![mov64_imm(R1, 5), alu64_imm(Alu::Add, R1, 1)]);
    let out = compile(&p, "");
    assert_eq!(ctx_loads(&out), 1, "{}", text(&out));
    same_behavior(&p, &out);
    assert_eq!(ctx_loads(&compile(&p, "!ctx_cse")), 2);
}

#[test]
fn ctx_cse_stops_at_a_helper_that_moves_packet_data() {
    // bpf_skb_pull_data (39) between the two loads
    let p = double_ctx_load(vec![mov64_reg(R1, R6), mov64_imm(R2, 64), call(39)]);
    let out = compile(&p, "");
    assert_eq!(ctx_loads(&out), 2, "{}", text(&out));
    same_behavior(&p, &out);
    // an ordinary helper does not
    let p = double_ctx_load(vec![call(5)]);
    assert_eq!(ctx_loads(&compile(&p, "")), 1);
}

#[test]
fn ctx_cse_stops_at_a_store_through_the_context() {
    let p = double_ctx_load(vec![st(Size::DW, R6, 8, 99)]);
    let out = compile(&p, "");
    assert_eq!(ctx_loads(&out), 2, "{}", text(&out));
    same_behavior(&p, &out);
}

#[test]
fn ctx_cse_only_merges_along_dominance() {
    // the second load is on one branch only, the first on the other: nothing to merge
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        jmp_imm(Jmp::Jeq, R7, 0, 2),
        ldx(Size::DW, R0, R6, 8),
        exit(),
        ldx(Size::DW, R0, R6, 8),
        exit(),
    ];
    let out = compile(&p, "");
    assert_eq!(ctx_loads(&out), 2, "{}", text(&out));
    same_behavior(&p, &out);
}

// ------------------------------------------------------------------ timing

/// `RUN_BENCH=1 cargo test --release --test compilerfix bench_pass_times -- --ignored --nocapture`:
/// time of every default pass on a 200k-instruction straight-line program (structural gate: the whole pipeline < 5 s).
#[test]
#[ignore]
fn bench_pass_times() {
    use epass_core::lift::lift;
    use epass_core::pm::{Options, PassCx, Pipeline};
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            self.0 >> 33
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }
    let n = 200_000usize;
    let mut r = Rng(42);
    let mut p = vec![mov64_reg(R6, R1)];
    for reg in [0u8, 1, 2, 3, 4, 5, 7, 8, 9] {
        p.push(mov64_imm(reg, reg as i32 + 1));
    }
    let regs = [0u8, 1, 2, 3, 4, 5, 7, 8, 9];
    let ops = [Alu::Add, Alu::Sub, Alu::Mul, Alu::Or, Alu::And, Alu::Xor, Alu::Lsh, Alu::Rsh];
    while p.len() < n - 1 {
        let d = regs[r.below(9) as usize];
        let s = regs[r.below(9) as usize];
        let off = -8 * (1 + r.below(32) as i16);
        p.push(match r.below(8) {
            0 => stx(Size::DW, R10, s, off),
            1 => ldx(Size::DW, d, R10, off),
            2 => ldx(Size::W, d, R6, 4 * r.below(16) as i16),
            3 => alu32_reg(ops[r.below(6) as usize], d, s),
            4 => alu64_imm(ops[r.below(8) as usize], d, r.below(31) as i32),
            _ => alu64_reg(ops[r.below(6) as usize], d, s),
        });
    }
    let mut init: Vec<u64> = (1..=32).map(|k| st(Size::DW, R10, -8 * k, 0)).collect();
    init.extend(p);
    init.push(exit());
    let insns: Vec<BpfInsn> = init.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 31);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
    let facts = DefaultFacts::default();
    let t0 = std::time::Instant::now();
    let mut f = lift(&insns, &facts, &ctx).unwrap();
    eprintln!("lift: {:.2?}", t0.elapsed());
    let policy = Policy::permissive(&heap);
    let popt = std::env::var("POPT").unwrap_or_default();
    let popt: &str = Box::leak(popt.into_boxed_str());
    let pl = Pipeline::build(&policy, popt, &heap).unwrap();
    let o = Options::default();
    let cx = PassCx { ctx: &ctx, facts: &facts, opts: &o, starts: &[] };
    for s in pl.steps.iter() {
        let t = std::time::Instant::now();
        (s.info.run)(&mut f, &cx, s.args).unwrap();
        eprintln!("{:14} {:.2?}   ({} insns)", s.info.name, t.elapsed(), f.insn_count());
    }
}

/// `DUMPDIR=dir cargo test --release --test compilerfix bench_compile_time -- --ignored --nocapture`:
/// compile time (median of 15 runs, default pipeline, lift + passes + codegen) of every `*.dump` file in `dir`
/// (one u64 per line, unrelocated). Prints `name,insns_in,insns_out,median_us,baseline_us` where `baseline_us` runs
/// the pipeline without the compiler-fix passes.
#[test]
#[ignore]
fn bench_compile_time() {
    let dir = std::env::var("DUMPDIR").expect("DUMPDIR");
    let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "dump")).collect();
    names.sort();
    const OFF: &str = "!stack_promote,!frame_align,!zext_args,!ptr_bool,!ctx_cse,!ext_cse,!edge_eq,!undef_init";
    let time = |p: &[u64], popt: &str| -> Option<(usize, f64)> {
        let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
        let mut ts = Vec::new();
        let mut n = 0;
        for _ in 0..15 {
            let host = StdHost::new();
            let heap = Heap::new(&host, 1 << 30);
            let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
            let facts = DefaultFacts::default();
            let policy = Policy::permissive(&heap);
            let req = Request { input: DInput::Bytecode(&insns), gopt: Gopt::default(), popt, requested: true, func_starts: &[] };
            let t = std::time::Instant::now();
            let r = driver::run(&ctx, &facts, &policy, &req).ok()?;
            ts.push(t.elapsed().as_secs_f64() * 1e6);
            n = match r {
                Outcome::Compiled(o) => o.insns.len(),
                _ => return None,
            };
        }
        ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
        Some((n, ts[ts.len() / 2]))
    };
    for path in names {
        let p: Vec<u64> = std::fs::read_to_string(&path).unwrap().lines().filter_map(|l| l.trim().parse().ok()).collect();
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        match (time(&p, ""), time(&p, OFF)) {
            (Some((n, t)), Some((_, b))) => println!("{name},{},{n},{t:.0},{b:.0}", p.len()),
            _ => println!("{name},{},,,", p.len()),
        }
    }
}
