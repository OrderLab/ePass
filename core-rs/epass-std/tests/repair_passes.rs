//! Repair passes (`clamp`, `remat`, `loop_counter`): structure and semantics.
//!
//! Every test lifts a hand-assembled program, runs the pass through the
//! normal driver (popt string, exactly as the repair loop passes it), and
//! compares with the reference interpreter:
//!
//! * inputs the original program handles are unchanged by the repair
//!   (semantics preservation: `remat` always, `clamp` inside the bound);
//! * inputs for which the original program faults (out of bounds) end in the
//!   guard (`throw_ret`) instead of a fault;
//! * the repaired program contains the expected construct.
//!
//! The verifier-facing effect (the program loads) is measured on the guest
//! by `epass-load`, not here.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{prog, run, Fault, Input, MapDef, Outcome as RunOutcome};
use epass_std::{disasm, StdHost};

/// Compile `p` with `popt`; returns (bytecode, origins).
fn compile(p: &[u64], popt: &str) -> (Vec<u64>, Vec<u32>) {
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
        Outcome::Compiled(o) => (o.insns.iter().map(|i| i.to_u64()).collect(), o.origins.as_slice().to_vec()),
        Outcome::LoadOriginal(e) => panic!("ePass failed open: {e:?}"),
    };
    res
}

fn text(p: &[u64]) -> String {
    let v: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    disasm::program(&v)
}

fn input_with_ctx_u32(v: u32) -> Input {
    input_with_ctx_u64(u64::from(v))
}

fn input_with_ctx_u64(v: u64) -> Input {
    let mut i = Input::default();
    i.ctx[..8].copy_from_slice(&v.to_le_bytes());
    i.maps.insert(0, MapDef { key_size: 4, value_size: 64 });
    i
}

/// `idx = ctx.u32[0]; p = lookup(map0, 0); return p[idx]` with no bounds
/// check; the byte load is the instruction the verifier would reject.
fn unbounded_index() -> Vec<u64> {
    let mut v = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
    v.extend(ld_map_fd(R1, 0));
    v.extend([
        call(1),
        jmp_imm(Jmp::Jeq, R0, 0, 4),
        ldx(Size::W, R3, R6, 0),
        alu64_reg(Alu::Add, R0, R3),
        ldx(Size::B, R0, R0, 0),
        exit(),
        mov64_imm(R0, 0),
        exit(),
    ]);
    v
}

#[test]
fn clamp_ptr_turns_an_out_of_bounds_access_into_the_guard() {
    let p = unbounded_index();
    // The byte load is at index 10 (after the inserted `mov r6, r1`).
    let at = p.iter().position(|&r| r == ldx(Size::B, R0, R0, 0)).unwrap();
    let (out, origins) = compile(&p, &format!("clamp(ptr:{at}:0:63)"));
    let t = text(&out);
    assert!(t.contains("> 0x3f"), "guard missing:\n{t}");
    // Inserted code maps back to the protected instruction.
    assert!(origins.iter().all(|&o| o == u32::MAX || (o as usize) < p.len()));
    for idx in [0u32, 5, 62, 63] {
        let i = input_with_ctx_u32(idx);
        let a = run(&p, &i);
        let b = run(&out, &i);
        assert_eq!(a.r0(), b.r0(), "in-range idx {idx} must be unchanged\n{t}");
    }
    for idx in [64u32, 65, 1000, 0xffff_ffff] {
        let i = input_with_ctx_u32(idx);
        assert!(matches!(run(&p, &i).outcome, RunOutcome::Fault(Fault::OutOfBounds { .. })), "original must fault at {idx}");
        assert_eq!(run(&out, &i).r0(), Some(0), "repaired must hit the guard at {idx} (throw_ret = 0)\n{t}");
    }
}

#[test]
fn clamp_mask_wraps_instead_of_guarding() {
    let p = unbounded_index();
    let at = p.iter().position(|&r| r == ldx(Size::B, R0, R0, 0)).unwrap();
    let (out, _) = compile(&p, &format!("clamp(ptr:{at}:0:63:mask)"));
    let t = text(&out);
    assert!(t.contains("&= 63"), "mask missing:\n{t}");
    // Never faults, even out of range (it wraps: documented narrowing of data, not of safety).
    for idx in [0u32, 7, 64, 1000, 0xffff_ffff] {
        let r = run(&out, &input_with_ctx_u32(idx));
        assert!(matches!(r.outcome, RunOutcome::Exit(_)), "idx {idx}: {:?}", r.outcome);
    }
    // In range it agrees with the original.
    for idx in [0u32, 7, 63] {
        let i = input_with_ctx_u32(idx);
        assert_eq!(run(&p, &i).r0(), run(&out, &i).r0());
    }
}

#[test]
fn clamp_nonnull_guards_a_missing_null_check() {
    // p = lookup(map0, key from ctx); return *p  (no NULL check)
    let mut v = vec![mov64_reg(R6, R1), ldx(Size::W, R3, R6, 0), stx(Size::W, R10, R3, -4), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
    v.extend(ld_map_fd(R1, 0));
    v.extend([call(1), ldx(Size::B, R0, R0, 0), exit()]);
    let at = v.iter().position(|&r| r == ldx(Size::B, R0, R0, 0)).unwrap();
    let (out, _) = compile(&v, &format!("clamp(nonnull:{at}:0)"));
    let mut i = input_with_ctx_u32(3);
    i.lookup_creates = false; // lookup returns NULL
    assert!(matches!(run(&v, &i).outcome, RunOutcome::Fault(_)), "original dereferences NULL");
    assert_eq!(run(&out, &i).r0(), Some(0), "guard fires instead of the NULL dereference\n{}", text(&out));
    i.lookup_creates = true;
    assert_eq!(run(&v, &i).r0(), run(&out, &i).r0());
}

/// `mulbefore`: `off = (zext w) << 3` is computed before `if w > 7 -> exit`,
/// then used as a map offset after the check.
fn mul_before_check() -> Vec<u64> {
    let mut v = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
    v.extend(ld_map_fd(R1, 0));
    v.extend([
        call(1),                          // r0 = map value
        mov64_reg(R7, R0),
        jmp_imm(Jmp::Jeq, R7, 0, 7),      // -> exit 1
        ldx(Size::DW, R8, R6, 0),         // x = ctx.u64[0] (upper bits unknown)
        mov32_reg(R1, R8),                // r1 = zext(w)
        alu64_imm(Alu::Lsh, R1, 3),       // r1 <<= 3   (before the check)
        jmp32_imm(Jmp::Jgt, R8, 7, 3),    // if w > 7 -> exit 1
        alu64_reg(Alu::Add, R7, R1),      // ptr = map + r1
        ldx(Size::DW, R0, R7, 0),         // use (reject point)
        exit(),
        mov64_imm(R0, 1),
        exit(),
    ]);
    v
}

#[test]
fn remat_moves_the_scaling_after_the_check_without_changing_behavior() {
    let p = mul_before_check();
    let at = p.iter().position(|&r| r == ldx(Size::DW, R0, R7, 0)).unwrap();
    let (base, _) = compile(&p, "");
    let (out, _) = compile(&p, &format!("remat({at}:0)"));
    assert_eq!(out.len(), base.len(), "remat must not grow the program\nbase:\n{}\nremat:\n{}", text(&base), text(&out));
    assert_ne!(out, base, "remat must have moved/recomputed something\n{}", text(&out));
    for w in (0u64..16).chain([0x1_0000_0003, 0xdead_0000_0007, 0xffff_ffff_ffff_fff8]) {
        let i = input_with_ctx_u64(w);
        let (a, b) = (run(&p, &i), run(&out, &i));
        assert_eq!(a.r0(), b.r0(), "w={w}\n{}", text(&out));
        assert_eq!(a.events, b.events);
    }
}

/// `rangefold`: check on `(w - 1) <= 6`, use of `w`: remat must use `(w-1)+1`.
fn range_fold() -> Vec<u64> {
    let mut v = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
    v.extend(ld_map_fd(R1, 0));
    v.extend([
        call(1),
        mov64_reg(R7, R0),
        jmp_imm(Jmp::Jeq, R7, 0, 9),
        ldx(Size::DW, R8, R6, 0),
        mov32_reg(R2, R8),
        alu32_imm(Alu::Add, R2, -1),      // r2 = w - 1
        jmp32_imm(Jmp::Jgt, R2, 6, 5),    // if (w-1) > 6 -> exit 1
        mov32_reg(R1, R8),                // r1 = w  (the use recomputes from w)
        alu64_imm(Alu::Lsh, R1, 3),
        alu64_reg(Alu::Add, R7, R1),
        ldx(Size::DW, R0, R7, 0),
        exit(),
        mov64_imm(R0, 1),
        exit(),
    ]);
    v
}

#[test]
fn remat_inverts_an_offset_check() {
    let p = range_fold();
    let at = p.iter().position(|&r| r == ldx(Size::DW, R0, R7, 0)).unwrap();
    let (base, _) = compile(&p, "");
    let (out, _) = compile(&p, &format!("remat({at}:0)"));
    let t = text(&out);
    assert_ne!(out, base, "nothing recomputed\n{t}");
    assert!(out.len() <= base.len() + 1, "remat must not grow the program: {} vs {}\n{t}", out.len(), base.len());
    for w in (0u64..16).chain([0x1_0000_0003, 0xdead_0000_0007, 0xffff_ffff_ffff_fff8]) {
        let i = input_with_ctx_u64(w);
        assert_eq!(run(&p, &i).r0(), run(&out, &i).r0(), "w={w:#x}\n{t}");
    }
}

/// `for (i = 0; i < n; i++) acc += 3; return acc` with n from ctx.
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

#[test]
fn loop_counter_cuts_long_loops_and_leaves_short_ones() {
    let p = counted_loop();
    let (out, _) = compile(&p, "loop_counter(10)");
    for n in [0u32, 1, 5, 9, 10] {
        let i = input_with_ctx_u32(n);
        assert_eq!(run(&p, &i).r0(), run(&out, &i).r0(), "n={n} within the budget must be unchanged\n{}", text(&out));
    }
    for n in [11u32, 50, 1000] {
        let i = input_with_ctx_u32(n);
        assert_eq!(run(&out, &i).r0(), Some(0), "n={n} exceeds the budget: throw_ret\n{}", text(&out));
    }
}

#[test]
fn directive_syntax_is_validated_up_front() {
    let p = counted_loop();
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 24);
    let policy = Policy::permissive(&heap);
    for bad in ["clamp(ptr:1:0)", "clamp(wat:1:0:1)", "clamp(ptr:1:0:62:mask)", "remat(1)", "loop_counter(0)", "loop_counter(x)"] {
        let r = epass_core::pm::Pipeline::build(&policy, bad, &heap);
        assert!(r.is_err(), "{bad} must be rejected when the pipeline is built");
    }
    let _ = p;
}
