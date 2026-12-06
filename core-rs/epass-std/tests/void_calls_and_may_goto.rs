//! Calls that return nothing, and `may_goto` (both found on Linux 6.12).
//!
//! * a call that returns nothing (`RET_VOID` helper, kfunc declared `void`)
//!   leaves r0 not initialised: the output must not read it, in particular
//!   not through a phi copy at a shared `exit` (sched_ext `scx_bpf_error_bstr`
//!   in struct_ops programs that return void);
//! * `may_goto` whose two edges meet must not be emitted as `may_goto +0`
//!   (6.12: "invalid may_goto off 0").

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::{DefaultFacts, Facts, RetClass, Sig};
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

/// Whether the instruction reads r0 (conservative: `exit` is not counted, a
/// void program may exit with r0 undefined).
fn reads_r0(i: BpfInsn) -> bool {
    let class = i.code & 7;
    let op = i.code & 0xf0;
    let x = i.code & 8 != 0;
    match class {
        // ALU/ALU64: dst is read unless it is a plain mov/neg-less write; src read when X
        4 | 7 => (i.dst == 0 && op != 0xb0) || (x && i.src == 0),
        // LDX: src is the base
        1 => i.src == 0,
        // ST: dst is the base; STX: dst base, src value
        2 => i.dst == 0,
        3 => i.dst == 0 || i.src == 0,
        // JMP/JMP32
        5 | 6 => match op {
            0x80 | 0x90 | 0x00 => false, // call, exit, ja
            _ => i.dst == 0 || (x && i.src == 0),
        },
        _ => false,
    }
}

/// After every `call <id>` (helper `id`, or any kfunc when `kfunc`), the code
/// that follows (up to the next jump, call or exit) must not read r0.
fn no_r0_read_after_call(out: &[u64], is_target: impl Fn(BpfInsn) -> bool) -> usize {
    let v = insns_of(out);
    let mut n = 0;
    for (k, i) in v.iter().enumerate() {
        if !is_target(*i) {
            continue;
        }
        n += 1;
        let mut j = k + 1;
        // follow straight-line code and unconditional jumps into the exit block
        let mut steps = 0;
        while let Some(&c) = v.get(j) {
            steps += 1;
            assert!(steps < 32, "runaway:\n{}", text(out));
            if c.code == 0x95 {
                break; // exit
            }
            assert!(!reads_r0(c), "r0 is read after the void call at {k}: `{}`\n{}", disasm::insn(j, c, None), text(out));
            if c.code == 0x05 {
                j = (j as i64 + c.off as i64 + 1) as usize; // ja
                continue;
            }
            if c.code & 7 >= 5 && c.code & 0xf0 != 0x80 {
                break; // conditional jump: the other paths are checked from their own calls
            }
            if c.code == 0x85 {
                break;
            }
            j += 1;
        }
    }
    n
}

fn is_helper(id: i32) -> impl Fn(BpfInsn) -> bool {
    move |i| i.code == 0x85 && i.src == 0 && i.imm == id
}

fn ctx_input(a: u64) -> Input {
    let mut i = Input::default();
    i.ctx[..8].copy_from_slice(&a.to_le_bytes());
    i
}

/// Two paths reach one `exit`: one calls `helper` (void), the other sets r0.
///   if (ctx[0] == 0) { helper(); } else { r0 = 7 }  exit
fn void_call_into_a_shared_exit(helper: i32) -> Vec<u64> {
    vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        jmp_imm(Jmp::Jne, R7, 0, 5), // -> 8
        mov64_reg(R1, R6),
        mov64_imm(R2, 0),
        mov64_imm(R3, 0),
        call(helper),
        ja(1), // -> 9
        mov64_imm(R0, 7),
        exit(),
    ]
}

#[test]
fn a_void_helper_result_is_not_read_at_a_shared_exit() {
    // spin_unlock (94), ringbuf_submit (132), tail_call (12): RET_VOID.
    for id in [94, 132, 12] {
        let p = void_call_into_a_shared_exit(id);
        let out = compile(&p);
        let n = no_r0_read_after_call(&out, is_helper(id));
        assert_eq!(n, 1, "helper {id} must survive:\n{}", text(&out));
        // the other path still returns 7
        assert_eq!(run(&out, &ctx_input(5)).r0(), Some(7), "{}", text(&out));
        assert_eq!(run(&p, &ctx_input(5)).r0(), Some(7));
        // and both call the helper with the same argument
        assert_eq!(run(&out, &ctx_input(0)).events, run(&p, &ctx_input(0)).events, "{}", text(&out));
    }
}

/// The shape that made the pipeline copy r0 after a void call: the other
/// path keeps its return value in a callee-saved register, so the register
/// allocator puts the phi of the shared exit there as well and copies the
/// (undefined) r0 of the void path into it (`r7 = r0` after the call).
fn void_call_and_a_saved_value(helper: i32) -> Vec<u64> {
    vec![
        mov64_reg(R6, R1),            // 0
        ldx(Size::DW, R8, R6, 0),     // 1
        call(5),                      // 2: r0 = ktime
        mov64_reg(R7, R0),            // 3
        jmp_imm(Jmp::Jne, R8, 0, 5),  // 4 -> 10
        mov64_reg(R1, R6),            // 5
        mov64_imm(R2, 0),             // 6
        mov64_imm(R3, 0),             // 7
        call(helper),                 // 8: void
        ja(3),                        // 9 -> 13
        call(5),                      // 10
        mov64_reg(R0, R7),            // 11
        alu64_imm(Alu::Add, R0, 1),   // 12
        exit(),                       // 13
    ]
}

#[test]
fn a_void_helper_result_is_not_copied_into_the_register_of_the_exit_phi() {
    for id in [94, 132, 12] {
        let p = void_call_and_a_saved_value(id);
        let out = compile(&p);
        let n = no_r0_read_after_call(&out, is_helper(id));
        assert_eq!(n, 1, "helper {id} must survive:\n{}", text(&out));
        // the path that returns a value still returns it
        for a in [1u64, 9] {
            assert_eq!(run(&out, &ctx_input(a)).r0(), run(&p, &ctx_input(a)).r0(), "ctx={a}\n{}", text(&out));
        }
        assert_eq!(run(&out, &ctx_input(0)).events, run(&p, &ctx_input(0)).events, "{}", text(&out));
    }
}

#[test]
fn a_helper_that_returns_a_value_is_still_returned_through_the_shared_exit() {
    // control: ktime_get_ns (5) returns a scalar; r0 after the call is the
    // value the program returns, the output has to keep it.
    let p = void_call_into_a_shared_exit(5);
    let out = compile(&p);
    for a in [0u64, 5] {
        assert_eq!(run(&out, &ctx_input(a)).r0(), run(&p, &ctx_input(a)).r0(), "ctx={a}\n{}", text(&out));
    }
}

fn kfunc(btf_id: i32) -> u64 {
    BpfInsn::new(0x85, 0, 2, 0, btf_id).to_u64()
}

/// kfunc 100 returns void, kfunc 101 returns a scalar.
struct Kf;
impl Facts for Kf {
    fn kfunc(&self, btf_id: i32, _fd: i16) -> Option<Sig> {
        (btf_id == 100).then_some(Sig { nargs: 5, optional_from: 0, ret: RetClass::Void })
    }
    fn allow_unknown_calls(&self) -> bool {
        true
    }
}

#[test]
fn a_void_kfunc_result_is_not_read_at_a_shared_exit() {
    // the shape of sched_ext `scx_bpf_error_bstr(...)` before `goto exit`
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        jmp_imm(Jmp::Jne, R7, 0, 3), // -> 6
        mov64_reg(R1, R6),
        kfunc(100),
        ja(1), // -> 7
        mov64_imm(R0, 7),
        exit(),
    ];
    let out = compile_with(&p, "", &Kf);
    let n = no_r0_read_after_call(&out, |i| i.code == 0x85 && i.src == 2);
    assert_eq!(n, 1, "{}", text(&out));
    // the shape that makes the allocator copy r0 (see above)
    let q: Vec<u64> = void_call_and_a_saved_value(94).iter().map(|&x| if x == call(94) { kfunc(100) } else { x }).collect();
    let out = compile_with(&q, "", &Kf);
    let n = no_r0_read_after_call(&out, |i| i.code == 0x85 && i.src == 2);
    assert_eq!(n, 1, "{}", text(&out));
    // control: the same bytecode with a kfunc that returns a scalar keeps
    // r0 (the program returns whatever the kfunc returned)
    let q: Vec<u64> = p.iter().map(|&x| if x == kfunc(100) { kfunc(101) } else { x }).collect();
    let out = compile_with(&q, "", &Kf);
    let t = text(&out);
    assert!(t.contains("call kfunc"), "{t}");
}

#[test]
fn a_loop_with_a_void_call_into_a_shared_exit() {
    // r7 = ctx[0] & 3; while (r7 != 0) { spin_unlock(ctx); r7 -= 1 }  -> exit
    // (r0 undefined after the loop), or r0 = 3 when r7 was 0 at the start.
    let p = vec![
        mov64_reg(R6, R1),      // 0
        ldx(Size::DW, R7, R6, 0), // 1
        alu64_imm(Alu::And, R7, 3), // 2
        jmp_imm(Jmp::Jeq, R7, 0, 5), // 3 -> 9
        mov64_reg(R1, R6),      // 4
        call(94),               // 5
        alu64_imm(Alu::Sub, R7, 1), // 6
        jmp_imm(Jmp::Jne, R7, 0, -4), // 7 -> 4
        ja(1),                  // 8 -> 10
        mov64_imm(R0, 3),       // 9
        exit(),                 // 10
    ];
    let out = compile(&p);
    let n = no_r0_read_after_call(&out, is_helper(94));
    assert_eq!(n, 1, "{}", text(&out));
    assert_eq!(run(&out, &ctx_input(0)).r0(), Some(3), "{}", text(&out));
    for a in [1u64, 2, 3] {
        assert_eq!(run(&out, &ctx_input(a)).events, run(&p, &ctx_input(a)).events, "ctx={a}\n{}", text(&out));
    }
}

// ------------------------------------------------------------------ may_goto

fn may_goto_offsets(out: &[u64]) -> Vec<i16> {
    insns_of(out).iter().filter(|i| i.code == 0xe5).map(|i| i.off).collect()
}

#[test]
fn may_goto_with_equal_edges_is_dropped() {
    // may_goto +0: both outcomes continue at the next instruction. Linux 6.12
    // rejects an offset of 0 ("invalid may_goto off 0"), so none is emitted.
    let p = vec![may_goto(0), mov64_imm(R0, 4), exit()];
    let out = compile(&p);
    assert!(may_goto_offsets(&out).is_empty(), "{}", text(&out));
    assert_eq!(run(&out, &Input::default()).r0(), Some(4));
}

#[test]
fn may_goto_over_code_that_is_removed_is_dropped() {
    // the verifier selftest `may_goto_interaction`: `may_goto +1` skips a
    // store that no later load reads, the pipeline deletes the store, and the
    // jump would be `may_goto +0`.
    let p = vec![
        mov64_imm(R1, 1),
        stx(Size::DW, R10, R1, -16),
        call(8),
        ldx(Size::DW, R1, R10, -16),
        may_goto(1),
        stx(Size::DW, R10, R1, -8),
        exit(),
    ];
    let out = compile(&p);
    assert!(may_goto_offsets(&out).iter().all(|&o| o != 0), "{}", text(&out));
    assert_eq!(run(&out, &Input::default()).r0(), run(&p, &Input::default()).r0());
}

#[test]
fn a_may_goto_with_distinct_edges_is_kept() {
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        mov64_imm(R0, 0),
        may_goto(2),
        alu64_reg(Alu::Add, R0, R7),
        ja(-3),
        exit(),
    ];
    let out = compile(&p);
    let offs = may_goto_offsets(&out);
    assert_eq!(offs.len(), 1, "{}", text(&out));
    assert!(offs[0] != 0, "{}", text(&out));
}

#[test]
fn may_goto_over_dead_code_is_dropped() {
    // `may_goto +1` skips an instruction that dce deletes (r2 is never read)
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        mov64_imm(R0, 1),
        may_goto(1),
        mov64_imm(R2, 7),
        alu64_reg(Alu::Add, R0, R7),
        exit(),
    ];
    let out = compile(&p);
    assert!(may_goto_offsets(&out).iter().all(|&o| o != 0), "{}", text(&out));
    for a in [0u64, 5] {
        assert_eq!(run(&out, &ctx_input(a)).r0(), run(&p, &ctx_input(a)).r0());
    }
}
