//! The C core's in-kernel masking pass (`masking_all`, and its two copies
//! registered as `masking_dupload` and `masking_puc`, which are the same code)
//! is `clamp ptr:AT:OPND:MAX` with `MAX = value_size - access size`.
//!
//! The C pass ran after the verifier reported an out-of-bounds map value
//! access at a `LDX MEM` whose source register was a map value pointer: it
//! found the `add` that formed the address from an `ld_imm64` and an index
//! and put `if index > value_size - size -> return 1` in front of it. The
//! test builds that program, applies `clamp` at the load with the bound the
//! C pass computed, and checks the C pass's behaviour: in-range indexes are
//! unchanged, an out-of-range index returns 1 (`throw_ret=1`) instead of
//! faulting. `clamp` also covers the shapes the C pass returned early on
//! (the index added to a lookup result, a constant added after the index)
//! and offers the AND mask.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Fault, Input, MapDef, Outcome as RunOutcome};
use epass_std::StdHost;

fn compile(p: &[u64], popt: &str) -> Vec<u64> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 14, ..Limits::USERSPACE }, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, throw_ret: 1, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&insns), gopt, popt, requested: true, func_starts: &[] };
    let out = driver::run(&ctx, &facts, &policy, &req).unwrap_or_else(|e| panic!("compile with '{popt}': {e}"));
    let code = match out {
        Outcome::Compiled(o) => o.insns.iter().map(|i| i.to_u64()).collect(),
        Outcome::LoadOriginal(e) => panic!("ePass failed open: {e:?}"),
    };
    code
}

fn input(idx: u32) -> Input {
    let mut i = Input::default();
    i.ctx[..4].copy_from_slice(&idx.to_le_bytes());
    i.maps.insert(0, MapDef { key_size: 4, value_size: 64 });
    i
}

/// `r1 = ld_imm64 map_value(map 0, +0); r1 += ctx.u32[0]; r0 = *(u32 *)(r1 + 0)`:
/// the shape `masking.c` handled (the address is an `add` of an `ld_imm64` and an index).
fn indexed_map_value() -> Vec<u64> {
    let mut v = vec![ldx(Size::W, R2, R1, 0)];
    v.extend(ld_imm64_src(R1, 2, 0));
    v.extend([alu64_reg(Alu::Add, R1, R2), ldx(Size::W, R0, R1, 0), alu64_imm(Alu::Add, R0, 2), exit()]);
    v
}

#[test]
fn clamp_is_the_c_masking_pass() {
    let p = indexed_map_value();
    let at = p.iter().position(|&r| r == ldx(Size::W, R0, R1, 0)).unwrap();
    // masking.c: max_num = value_size - sizeof(access) = 64 - 4
    let out = compile(&p, &format!("clamp(ptr:{at}:0:60)"));
    for idx in [0u32, 4, 59, 60] {
        assert_eq!(run(&p, &input(idx)).r0(), Some(2));
        assert_eq!(run(&out, &input(idx)).r0(), Some(2), "in range {idx}");
    }
    for idx in [61u32, 64, 1000, 0xffff_ffff] {
        assert!(matches!(run(&p, &input(idx)).outcome, RunOutcome::Fault(Fault::OutOfBounds { .. })), "original faults at {idx}");
        assert_eq!(run(&out, &input(idx)).r0(), Some(1), "masking.c returned 1 at {idx}");
    }
}

#[test]
fn clamp_also_covers_shapes_masking_skipped() {
    // index added to a lookup result, and a constant after the index (`[base + idx + 8]`)
    let mut p = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
    p.extend(ld_map_fd(R1, 0));
    p.extend([
        call(1),
        jmp_imm(Jmp::Jeq, R0, 0, 5),
        ldx(Size::W, R3, R6, 0),
        alu64_reg(Alu::Add, R0, R3),
        alu64_imm(Alu::Add, R0, 8),
        ldx(Size::W, R0, R0, 0),
        exit(),
        mov64_imm(R0, 9),
        exit(),
    ]);
    let at = p.iter().position(|&r| r == ldx(Size::W, R0, R0, 0)).unwrap();
    // the whole offset (index + 8) may be at most 60
    let out = compile(&p, &format!("clamp(ptr:{at}:0:60)"));
    for idx in [0u32, 52] {
        assert_eq!(run(&p, &input(idx)).r0(), run(&out, &input(idx)).r0());
    }
    for idx in [53u32, 56, 0xffff_fff8] {
        assert!(matches!(run(&p, &input(idx)).outcome, RunOutcome::Fault(Fault::OutOfBounds { .. })), "original faults at {idx}");
        assert_eq!(run(&out, &input(idx)).r0(), Some(1), "guard at {idx}");
    }
}
