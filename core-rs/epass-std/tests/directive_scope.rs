//! A repair directive (`clamp` in every form, `remat`) names an instruction by its index in the *whole original
//! program* (the verifier log's numbering), but a program with subprograms is compiled function by function, each
//! lifted from its own slice, so instruction origins are function-local. A directive must apply exactly once, in the
//! function whose slot range contains its index (at `index - start`), and must be an error when it names nothing
//! there.
//!
//! Matching the index against the local origins of *every* function instead applies a directive for the main
//! function a second time in a subprogram that happens to have an instruction with that local number (spurious
//! guards in `siphash_2u64` of the selftest `tcp_custom_syncookie`), applies a directive for a subprogram at the
//! wrong instruction or nowhere, and silently ignores an index that names nothing.
//!
//! This file uses only the public driver API.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::{Pipeline, Policy};
use epass_core::{Ctx, Error, ErrorKind, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Fault, Input, MapDef, Outcome as RunOutcome};
use epass_std::{disasm, StdHost};

// ------------------------------------------------------------------ assembler (as `subprog.rs`)

enum I {
    Raw(u64),
    Call(usize),
}

impl From<u64> for I {
    fn from(x: u64) -> I {
        I::Raw(x)
    }
}

fn raw(v: impl IntoIterator<Item = u64>) -> Vec<I> {
    v.into_iter().map(I::Raw).collect()
}

/// Lay the functions out in order and resolve calls to relative offsets, as libbpf does. Returns the program and
/// the first slot of every function.
fn assemble(funcs: &[Vec<I>]) -> (Vec<u64>, Vec<usize>) {
    let mut starts = Vec::new();
    let mut at = 0usize;
    for f in funcs {
        starts.push(at);
        at += f.len();
    }
    let mut out = Vec::new();
    for f in funcs {
        for i in f {
            let pc = out.len();
            match i {
                I::Raw(x) => out.push(*x),
                I::Call(k) => out.push(call_local((starts[*k] as i64 - pc as i64 - 1) as i32)),
            }
        }
    }
    (out, starts)
}

// ------------------------------------------------------------------ driving

struct Out {
    insns: Vec<u64>,
    starts: Vec<u32>,
}

fn compile(p: &[u64], popt: &str, poison: bool) -> Result<Out, Error> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 14, ..Limits::USERSPACE }, Level::Error).unwrap();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let pipeline = Pipeline::build(&policy, popt, &heap).unwrap_or_else(|e| panic!("popt '{popt}': {e}"));
    let ins: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let gopt = Gopt { check: true, verify_each: true, poison, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&ins), gopt, popt, requested: true, func_starts: &[] };
    let o = driver::compile(&ctx, &facts, &policy, &pipeline, &req)?;
    Ok(Out { insns: o.insns.iter().map(|i| i.to_u64()).collect(), starts: o.starts.iter().copied().collect() })
}

fn ok(p: &[u64], popt: &str) -> Out {
    compile(p, popt, false).unwrap_or_else(|e| panic!("compile with '{popt}': {e}"))
}

fn text(p: &[u64]) -> String {
    let v: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    disasm::program(&v)
}

/// The output split into its functions; the pc-relative immediates of calls and function references are masked
/// (they change when another function changes size).
fn functions(o: &Out) -> Vec<Vec<u64>> {
    let mut v = Vec::new();
    for (k, &s) in o.starts.iter().enumerate() {
        let e = o.starts.get(k + 1).map_or(o.insns.len(), |&e| e as usize);
        v.push(
            o.insns[s as usize..e]
                .iter()
                .map(|&r| {
                    let i = BpfInsn::from_u64(r);
                    if (i.code == 0x85 && i.src == 1) || (i.code == 0x18 && i.src == 4) {
                        r & 0xffff_ffff
                    } else {
                        r
                    }
                })
                .collect(),
        );
    }
    v
}

/// Per function: does `o` differ from `base`?
fn changed(base: &Out, o: &Out) -> Vec<bool> {
    let (a, b) = (functions(base), functions(o));
    assert_eq!(a.len(), b.len(), "function count");
    a.iter().zip(&b).map(|(x, y)| x != y).collect()
}

/// Per function: conditional jumps into a poisoned trap block (`r0 = 0; r0 = *(u64 *)(r0 +0)`, gopt `poison`),
/// i.e. the guards the instrumentation passes placed there.
fn guards(o: &Out) -> Vec<usize> {
    let ins: Vec<BpfInsn> = o.insns.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let is_trap = |t: usize| -> bool {
        let (Some(a), Some(b)) = (ins.get(t), ins.get(t + 1)) else { return false };
        a.code == 0xb7 && a.dst == 0 && a.imm == 0 && b.code == 0x79 && b.dst == 0 && b.src == 0 && b.off == 0
    };
    let mut per = vec![0usize; o.starts.len()];
    for (pc, i) in ins.iter().enumerate() {
        let cls = i.code & 7;
        let op = i.code & 0xf0;
        if (cls == 0x05 || cls == 0x06) && op != 0x00 && op != 0x80 && op != 0x90 {
            let t = pc as i64 + 1 + i64::from(i.off);
            if t >= 0 && is_trap(t as usize) {
                let k = o.starts.iter().rposition(|&s| s as usize <= pc).unwrap();
                per[k] += 1;
            }
        }
    }
    per
}

fn with_maps(idx: u32) -> Input {
    let mut i = Input::default();
    i.ctx[..4].copy_from_slice(&idx.to_le_bytes());
    i.maps.insert(0, MapDef { key_size: 4, value_size: 64 });
    i.maps.insert(1, MapDef { key_size: 4, value_size: 256 });
    i
}

// ------------------------------------------------------------------ programs

/// The body shared by every function of the twin programs: the same instruction kinds at the same *local*
/// indices, so a directive matched against local origins fits in every function (as in `tcp_custom_syncookie`):
///
/// ```text
///  0: r6 = r1                 4-5: r1 = map MAP        8: r1 = idx (main: *(u32 *)(r6 +0), subprogram: r6)
///  1: *(u32 *)(r10 -4) = 0      6: call 1 (lookup)     9: r7 += r1            <- SIZE / CONST site, operand 1
///  2: r2 = r10                  7: r7 = r0            10: r0 = *(u8 *)(r7 +0) <- PTR / NONNULL site, operand 0
///  3: r2 += -4
/// ```
const SIZE_AT: usize = 9;
const PTR_AT: usize = 10;
const CALL_AT: usize = 6;

fn body(map: u32, idx_from_ctx: bool) -> Vec<I> {
    let mut v = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
    v.extend(ld_map_fd(R1, map));
    v.extend([
        call(1),
        mov64_reg(R7, R0),
        if idx_from_ctx { ldx(Size::W, R1, R6, 0) } else { mov64_reg(R1, R6) },
        alu64_reg(Alu::Add, R7, R1),
        ldx(Size::B, R0, R7, 0),
    ]);
    raw(v)
}

/// main(ctx): `v = map0[ctx.u32[0]]` (64-byte values; an index >= 64 is out of bounds), then `return sub(v + 128)`.
/// sub(a): `w = map1[a]` (256-byte values), `return w | 7`. Valid executions (index < 64) return 7; inside `sub` the
/// index is 128 + a zero byte, so a bound of 63 applied there (the spurious guard) fires on every valid execution.
fn twin() -> (Vec<u64>, Vec<usize>) {
    let mut main = body(0, true);
    main.extend(raw([mov64_reg(R1, R0), alu64_imm(Alu::Add, R1, 128)]));
    main.push(I::Call(1));
    main.push(I::Raw(exit()));
    let mut sub = body(1, false);
    sub.extend(raw([alu64_imm(Alu::Or, R0, 7), exit()]));
    assemble(&[main, sub])
}

/// Three functions: main and sub as in [`twin`] (sub also calls f3), and f3 = 15 dead `r0 = 0` followed by the
/// body, so f3's *local* index `15 + k` equals sub's *global* index `15 + k`: an index of sub that is matched
/// against local origins lands in f3.
fn triple() -> (Vec<u64>, Vec<usize>) {
    let mut main = body(0, true);
    main.extend(raw([mov64_reg(R1, R0), alu64_imm(Alu::Add, R1, 128)]));
    main.push(I::Call(1));
    main.push(I::Raw(exit()));
    let mut sub = body(1, false);
    sub.extend(raw([mov64_reg(R1, R0), alu64_imm(Alu::Add, R1, 128)]));
    sub.push(I::Call(2));
    sub.push(I::Raw(exit()));
    let main_len = main.len();
    let mut f3: Vec<I> = (0..main_len).map(|_| I::Raw(mov64_imm(R0, 0))).collect();
    f3.extend(body(1, false));
    f3.extend(raw([alu64_imm(Alu::Or, R0, 7), exit()]));
    assemble(&[main, sub, f3])
}

// ------------------------------------------------------------------ clamp: every form, index in main

/// Each form, placed at an index of the main function, changes the main function only (the subprogram's output is
/// identical to the compile without the directive) and puts exactly the expected number of guards there.
#[test]
fn every_clamp_form_for_main_is_applied_in_main_only() {
    let (p, starts) = twin();
    assert_eq!(starts, vec![0, 15]);
    let base = ok(&p, "");
    let cases: [(String, usize); 8] = [
        (format!("clamp(size:{SIZE_AT}:1:63:0)"), 1),
        (format!("clamp(size:{SIZE_AT}:1:63:2)"), 2), // `v > 63` and `v < 2`
        (format!("clamp(size:{SIZE_AT}:1:63:mask)"), 0),
        (format!("clamp(ptr:{PTR_AT}:0:63)"), 1),
        (format!("clamp(ptr:{PTR_AT}:0:63:mask)"), 0),
        (format!("clamp(nonnull:{PTR_AT}:0)"), 1),
        (format!("clamp(const:{SIZE_AT}:1:5)"), 1),
        (format!("clamp(narrow:{CALL_AT}:0:1:64)"), 1), // operand 0 is the map, not `base + offset`: only the size guard
    ];
    for (popt, want) in &cases {
        let o = ok(&p, popt);
        assert_eq!(changed(&base, &o), vec![true, false], "{popt}: only the main function may change\n{}", text(&o.insns));
        let g = guards(&compile(&p, popt, true).unwrap());
        assert_eq!(g, vec![*want, 0], "{popt}: guards per function\n{}", text(&o.insns));
    }
}

/// The semantic consequence (`siphash_2u64` of `tcp_custom_syncookie`): with the bound applied in the subprogram as well, every valid
/// execution leaves through the subprogram's trap. Applied once, valid executions are unchanged and only the
/// out-of-bounds ones end in the guard.
#[test]
fn a_guard_for_main_does_not_fire_in_the_subprogram() {
    let (p, _) = twin();
    for popt in [format!("clamp(size:{SIZE_AT}:1:63:0)"), format!("clamp(ptr:{PTR_AT}:0:63)")] {
        let o = ok(&p, &popt);
        let t = text(&o.insns);
        for idx in [0u32, 1, 17, 63] {
            let i = with_maps(idx);
            assert_eq!(run(&p, &i).r0(), Some(7), "original, idx {idx}");
            assert_eq!(run(&o.insns, &i).r0(), Some(7), "{popt}: in-range idx {idx} must be unchanged\n{t}");
        }
        for idx in [64u32, 65, 1000, u32::MAX] {
            let i = with_maps(idx);
            assert!(matches!(run(&p, &i).outcome, RunOutcome::Fault(Fault::OutOfBounds { .. })), "original faults at {idx}");
            assert_eq!(run(&o.insns, &i).r0(), Some(0), "{popt}: idx {idx} ends in the guard (throw_ret 0)\n{t}");
        }
    }
}

// ------------------------------------------------------------------ clamp: index in a subprogram

/// An index of the subprogram is applied there, at the instruction it names (global 15 + k = local k), and nowhere
/// else. Before the fix it was looked up as local 15 + k, which neither function has: silently nothing.
#[test]
fn every_clamp_form_for_a_subprogram_is_applied_there() {
    let (p, starts) = twin();
    let s = starts[1];
    let base = ok(&p, "");
    let cases: [(String, usize); 6] = [
        (format!("clamp(size:{}:1:255:0)", s + SIZE_AT), 1),
        (format!("clamp(size:{}:1:255:mask)", s + SIZE_AT), 0),
        (format!("clamp(ptr:{}:0:255)", s + PTR_AT), 1),
        (format!("clamp(nonnull:{}:0)", s + PTR_AT), 1),
        (format!("clamp(const:{}:1:128)", s + SIZE_AT), 1),
        (format!("clamp(narrow:{}:0:1:64)", s + CALL_AT), 1),
    ];
    for (popt, want) in &cases {
        let o = ok(&p, popt);
        assert_eq!(changed(&base, &o), vec![false, true], "{popt}: only the subprogram may change\n{}", text(&o.insns));
        let g = guards(&compile(&p, popt, true).unwrap());
        assert_eq!(g, vec![0, *want], "{popt}: guards per function\n{}", text(&o.insns));
    }
    // The guard sits in front of the named instruction: sub's index is 128 + byte, inside a bound of 255.
    let o = ok(&p, &format!("clamp(size:{}:1:255:0)", s + SIZE_AT));
    for idx in [0u32, 5, 63] {
        assert_eq!(run(&o.insns, &with_maps(idx)).r0(), Some(7), "idx {idx}\n{}", text(&o.insns));
    }
    // ... and a bound of 127 fires on every execution that reaches the subprogram.
    let o = ok(&p, &format!("clamp(size:{}:1:127:0)", s + SIZE_AT));
    assert_eq!(run(&o.insns, &with_maps(3)).r0(), Some(0), "{}", text(&o.insns));
}

/// Three functions: an index of the middle function lands in the middle function (range [start, next start)), not
/// in the third one whose *local* numbering contains the same number.
#[test]
fn an_index_of_the_middle_function_does_not_land_in_the_third() {
    let (p, starts) = triple();
    assert_eq!(starts, vec![0, 15, 30]);
    let base = ok(&p, "");
    let at = starts[1] + SIZE_AT; // 24 = sub's local 9 = f3's local 24 (f3's body index 9)
    let o = ok(&p, &format!("clamp(size:{at}:1:255:0)"));
    assert_eq!(changed(&base, &o), vec![false, true, false], "\n{}", text(&o.insns));
    assert_eq!(guards(&compile(&p, &format!("clamp(size:{at}:1:255:0)"), true).unwrap()), vec![0, 1, 0]);
    // An index of f3 is applied in f3 (local index - 30), the last function.
    let at3 = starts[2] + 15 + PTR_AT;
    let o = ok(&p, &format!("clamp(ptr:{at3}:0:255)"));
    assert_eq!(changed(&base, &o), vec![false, false, true], "\n{}", text(&o.insns));
    for idx in [0u32, 9, 63] {
        let i = with_maps(idx);
        assert_eq!(run(&p, &i).r0(), Some(7));
        assert_eq!(run(&o.insns, &i).r0(), Some(7), "idx {idx}\n{}", text(&o.insns));
    }
}

/// Several items in one directive: each goes to its own function, every item exactly once.
#[test]
fn items_of_one_directive_go_to_their_own_functions() {
    let (p, starts) = twin();
    let s = starts[1];
    let popt = format!("clamp(size:{SIZE_AT}:1:63:0;ptr:{PTR_AT}:0:63;size:{}:1:255:0)", s + SIZE_AT);
    let g = guards(&compile(&p, &popt, true).unwrap());
    assert_eq!(g, vec![2, 1], "{popt}");
    let o = ok(&p, &popt);
    for idx in [0u32, 63] {
        assert_eq!(run(&o.insns, &with_maps(idx)).r0(), Some(7));
    }
    assert_eq!(run(&o.insns, &with_maps(64)).r0(), Some(0));
}

// ------------------------------------------------------------------ remat

/// `mulbefore` of `repair.rs` (a scaling computed before the bounds check) as the body of both functions, at the
/// same local indices. `remat` at the main function's use recomputes it there only.
fn remat_body(map: u32, from_ctx: bool) -> Vec<I> {
    let mut v = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
    v.extend(ld_map_fd(R1, map));
    v.extend([
        call(1),                                                               // 6
        mov64_reg(R7, R0),                                                     // 7
        jmp_imm(Jmp::Jeq, R7, 0, 7),                                           // 8 -> exit 1
        if from_ctx { ldx(Size::DW, R8, R6, 0) } else { mov64_reg(R8, R6) }, // 9
        mov32_reg(R1, R8),                                                     // 10
        alu64_imm(Alu::Lsh, R1, 3),                                            // 11 (before the check)
        jmp32_imm(Jmp::Jgt, R8, 7, 3),                                         // 12 -> exit 1
        alu64_reg(Alu::Add, R7, R1),                                           // 13
        ldx(Size::DW, R0, R7, 0),                                              // 14 use
        exit(),                                                                // 15 (patched below)
        mov64_imm(R0, 1),
        exit(),
    ]);
    raw(v)
}
const REMAT_AT: usize = 14;

fn remat_twin() -> (Vec<u64>, Vec<usize>) {
    let mut main = remat_body(0, true);
    // main: 15 = `r1 = r0`, then call sub and return; the early exits (8, 12) return 1.
    let tail = main.split_off(15);
    main.extend(raw([mov64_reg(R1, R0)]));
    main.push(I::Call(1));
    main.push(I::Raw(exit()));
    let _ = tail;
    // Fix the forward jumps of main: 8 -> 17 (mov 1), 12 -> 17 after the three inserted slots.
    main.extend(raw([mov64_imm(R0, 1), exit()]));
    let fix = |v: &mut Vec<I>, at: usize, to: usize| {
        if let I::Raw(r) = v[at] {
            let i = BpfInsn::from_u64(r);
            let off = (to as i64 - at as i64 - 1) as i16;
            v[at] = I::Raw(BpfInsn { off, ..i }.to_u64());
        }
    };
    fix(&mut main, 8, 18);
    fix(&mut main, 12, 18);
    let sub = remat_body(1, false);
    assemble(&[main, sub])
}

#[test]
fn remat_for_main_is_applied_in_main_only_and_for_sub_in_sub_only() {
    let (p, starts) = remat_twin();
    let base = ok(&p, "");
    let o = ok(&p, &format!("remat({REMAT_AT}:0)"));
    assert_eq!(changed(&base, &o), vec![true, false], "remat for main\n{}", text(&o.insns));
    let o2 = ok(&p, &format!("remat({}:0)", starts[1] + REMAT_AT));
    assert_eq!(changed(&base, &o2), vec![false, true], "remat for sub\n{}", text(&o2.insns));
    // remat is exact: same results as the original on every input.
    for w in [0u32, 3, 7, 8, 100, u32::MAX] {
        let i = with_maps(w);
        for out in [&o, &o2] {
            assert_eq!(run(&p, &i).r0(), run(&out.insns, &i).r0(), "w={w}\n{}", text(&out.insns));
        }
    }
}

// ------------------------------------------------------------------ a directive that resolves nowhere

fn unresolved(p: &[u64], popt: &str, at: u32) {
    match compile(p, popt, false) {
        Ok(o) => panic!("'{popt}' names no instruction but compiled:\n{}", text(&o.insns)),
        Err(e) => {
            assert_eq!(e.kind, ErrorKind::InvalidInput, "'{popt}': {e}");
            assert_eq!(e.pos, Some(at), "'{popt}': the error names the directive's index: {e}");
        }
    }
}

/// An index past the end of the program, an index that names an instruction without the operand (`exit`, the
/// second slot of an `ld_imm64`, a register move that leaves no IR instruction) is an error, in a single function
/// and in a program with subprograms, for `clamp` and for `remat`.
#[test]
fn a_directive_that_names_nothing_is_an_error() {
    let (p, starts) = twin();
    let n = p.len() as u32;
    unresolved(&p, "clamp(size:999:1:15:0)", 999);
    unresolved(&p, &format!("clamp(ptr:{n}:0:15)"), n);
    unresolved(&p, "clamp(size:5:0:15:0)", 5); // second slot of `ld_imm64`
    unresolved(&p, &format!("clamp(nonnull:{}:0)", starts[1] - 1), starts[1] as u32 - 1); // main's `exit`
    unresolved(&p, &format!("clamp(size:{}:0:15:0)", starts[1] + 8), (starts[1] + 8) as u32); // sub's `r1 = r6`
    unresolved(&p, "remat(999:0)", 999);
    unresolved(&p, &format!("remat({}:0)", n - 1), n - 1); // sub's `exit`
    // the same in a program without subprograms
    let single: Vec<u64> = {
        let mut v = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
        v.extend(ld_map_fd(R1, 0));
        v.extend([call(1), mov64_reg(R7, R0), ldx(Size::W, R1, R6, 0), alu64_reg(Alu::Add, R7, R1), ldx(Size::B, R0, R7, 0), exit()]);
        v
    };
    unresolved(&single, "clamp(ptr:40:0:63)", 40);
    unresolved(&single, "clamp(size:11:0:63:0)", 11); // `exit`
    unresolved(&single, "remat(40:0)", 40);
    // ... while the directive that names the access still compiles and guards it
    let o = ok(&single, &format!("clamp(ptr:{PTR_AT}:0:63)"));
    assert_eq!(run(&o.insns, &with_maps(64)).r0(), Some(0), "{}", text(&o.insns));
    // An operand that is not `base + variable offset` is a directive that resolved (it names the instruction) but
    // has nothing to bound: a warning, not an error, as before.
    ok(&p, &format!("clamp(ptr:{CALL_AT}:0:63)"));
}
