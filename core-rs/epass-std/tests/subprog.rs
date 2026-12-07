//! Programs with subprograms (bpf-to-bpf calls, function
//! references used as callbacks) and `may_goto`.
//!
//! The driver compiles one function at a time and links the results. Every
//! test here checks (1) that the program compiles, or falls back with the
//! right reason, (2) the structure the verifier needs (function order,
//! function starts, exits, call targets), and (3) with the reference
//! interpreter that the output behaves like the input on several inputs at
//! several register budgets (4 colors forces spills everywhere).

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::{Pipeline, Policy};
use epass_core::{Ctx, ErrorKind, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{compare, compare_observable, run, Input, Mismatch, RunResult};
use epass_std::StdHost;

// ----------------------------------------------------------------- assembler

/// One instruction of a function; calls and function references name the
/// target function by index.
enum I {
    Raw(u64),
    Call(usize),
    LdFunc(u8, usize),
}

impl From<u64> for I {
    fn from(x: u64) -> I {
        I::Raw(x)
    }
}

macro_rules! func {
    ($($e:expr),* $(,)?) => { vec![$(I::from($e)),*] };
}

/// Lay the functions out in order and resolve calls to relative offsets, as
/// libbpf does.
fn assemble(funcs: &[Vec<I>]) -> Vec<u64> {
    let size = |i: &I| if matches!(i, I::LdFunc(..)) { 2 } else { 1 };
    let mut starts = Vec::new();
    let mut at = 0usize;
    for f in funcs {
        starts.push(at);
        at += f.iter().map(size).sum::<usize>();
    }
    let mut out = Vec::new();
    for f in funcs {
        for i in f {
            let pc = out.len();
            match i {
                I::Raw(x) => out.push(*x),
                I::Call(k) => out.push(call_local((starts[*k] as i64 - pc as i64 - 1) as i32)),
                I::LdFunc(d, k) => out.extend(ld_func(*d, (starts[*k] as i64 - pc as i64 - 1) as i32)),
            }
        }
    }
    out
}

// ------------------------------------------------------------------- driving

struct Out {
    insns: Vec<u64>,
    offsets: Vec<u32>,
    origins: Vec<u32>,
    starts: Vec<u32>,
}

fn insns(p: &[u64]) -> Vec<BpfInsn> {
    p.iter().map(|&r| BpfInsn::from_u64(r)).collect()
}

fn drive_with(p: &[u64], gopt: Gopt, popt: &str, extra: &[u32]) -> Result<Out, epass_core::Error> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let pipeline = Pipeline::build(&policy, popt, &heap).unwrap();
    let ins = insns(p);
    let req = Request { input: DInput::Bytecode(&ins), gopt, popt, requested: true, func_starts: extra };
    let o = driver::compile(&ctx, &facts, &policy, &pipeline, &req)?;
    Ok(Out {
        insns: o.insns.iter().map(|i| i.to_u64()).collect(),
        offsets: o.offsets.iter().copied().collect(),
        origins: o.origins.iter().copied().collect(),
        starts: o.starts.iter().copied().collect(),
    })
}

fn gopt(colors: u8) -> Gopt {
    Gopt { ra_colors: colors, check: true, verify_each: true, ..Gopt::default() }
}

/// The tests of ePass's own stack accounting (spill slots, frame chains) pin
/// the pipeline without `stack_promote`: it deletes stack traffic of the
/// original, which changes the frames these tests measure and the strict
/// "every stack byte the original wrote is unchanged" comparison. The default
/// pipeline is covered by `check_equal`, the random test and the `promote_*`
/// tests, which compare r0, ctx and helper events.
fn drive(p: &[u64], colors: u8) -> Result<Out, epass_core::Error> {
    drive_with(p, gopt(colors), "!stack_promote", &[])
}

/// Strict comparison when `stack_promote` is off, observable behavior otherwise.
fn cmp_for(popt: &str, a: &RunResult, b: &RunResult) -> Result<(), Mismatch> {
    if popt.contains("!stack_promote") {
        compare(a, b)
    } else {
        compare_observable(a, b)
    }
}

/// Function starts and, per function, the functions it calls or references,
/// found the way the verifier finds them.
fn functions(p: &[u64]) -> (Vec<usize>, Vec<Vec<usize>>) {
    let ins = insns(p);
    let mut edges: Vec<(usize, usize)> = Vec::new(); // (pc, target)
    let mut pc = 0;
    while pc < ins.len() {
        let i = ins[pc];
        if i.code == 0x18 {
            if i.src == 4 {
                edges.push((pc, (pc as i64 + i.imm as i64 + 1) as usize));
            }
            pc += 2;
            continue;
        }
        if i.code == 0x85 && i.src == 1 {
            edges.push((pc, (pc as i64 + i.imm as i64 + 1) as usize));
        }
        pc += 1;
    }
    let mut starts: Vec<usize> = std::iter::once(0).chain(edges.iter().map(|e| e.1)).collect();
    starts.sort_unstable();
    starts.dedup();
    let mut callees = vec![Vec::new(); starts.len()];
    for &(at, t) in &edges {
        let from = starts.iter().rposition(|&s| s <= at).unwrap();
        let to = starts.binary_search(&t).unwrap();
        if !callees[from].contains(&to) {
            callees[from].push(to);
        }
    }
    for c in &mut callees {
        c.sort_unstable();
    }
    (starts, callees)
}

fn ctx_input(words: &[u64]) -> Input {
    let mut v: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    v.resize(256, 0);
    Input { ctx: v, ..Input::default() }
}

fn some_inputs() -> Vec<Input> {
    vec![
        ctx_input(&[0, 0, 0, 0, 0, 0, 0, 0]),
        ctx_input(&[1, 2, 3, 4, 5, 6, 7, 8]),
        ctx_input(&[7, 100, 33, 9, 1 << 40, 5, 77, 12]),
        ctx_input(&[u64::MAX, 3, u64::MAX - 1, 1, 0, 2, 9, 4]),
        ctx_input(&[5, 0, 0, 0, 0, 0, 0, 0]),
        ctx_input(&[200, 1, 1, 1, 1, 1, 1, 1]),
    ]
}

fn disasm(p: &[u64]) -> String {
    let mut s = String::new();
    for (i, &r) in p.iter().enumerate() {
        let x = BpfInsn::from_u64(r);
        s.push_str(&format!("  {i:4}: code={:#04x} dst=r{} src=r{} off={} imm={}\n", x.code, x.dst, x.src, x.off, x.imm));
    }
    s
}

/// Function starts and every edge of a program, found the way the verifier
/// finds them: `(from, to, by_reference)`, where `by_reference` is an
/// `ld_imm64` function reference and otherwise a bpf-to-bpf call.
fn edges_of(p: &[u64]) -> (Vec<usize>, Vec<(usize, usize, bool)>) {
    let ins = insns(p);
    let mut raw: Vec<(usize, usize, bool)> = Vec::new(); // (pc, target, by_reference)
    let mut pc = 0;
    while pc < ins.len() {
        let i = ins[pc];
        if i.code == 0x18 {
            if i.src == 4 {
                raw.push((pc, (pc as i64 + i.imm as i64 + 1) as usize, true));
            }
            pc += 2;
            continue;
        }
        if i.code == 0x85 && i.src == 1 {
            raw.push((pc, (pc as i64 + i.imm as i64 + 1) as usize, false));
        }
        pc += 1;
    }
    let mut starts: Vec<usize> = std::iter::once(0).chain(raw.iter().map(|e| e.1)).collect();
    starts.sort_unstable();
    starts.dedup();
    let edges = raw
        .iter()
        .map(|&(at, t, r)| (starts.iter().rposition(|&s| s <= at).unwrap(), starts.binary_search(&t).unwrap(), r))
        .collect();
    (starts, edges)
}

/// One BTF `func_info` record as the kernel sees it: first slot, global
/// linkage, and whether the function is a root that only BTF names (an
/// exception callback, which nothing may call).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FuncRec {
    off: usize,
    global: bool,
    root: bool,
}

/// The loader's remapping of `func_info` (and `line_info`) records through
/// ePass's offset map (`epass_remap_recs` in the libbpf hook): a record whose
/// new offset is not below the output length is dropped, the rest are sorted
/// stably by the new offset and the first record of each offset is kept.
fn remap_records(recs: &[FuncRec], offsets: &[u32], out_len: usize) -> Vec<FuncRec> {
    let mut keys: Vec<(usize, usize)> = Vec::new();
    for (idx, r) in recs.iter().enumerate() {
        match offsets.get(r.off) {
            Some(&o) if (o as usize) < out_len => keys.push((o as usize, idx)),
            _ => {}
        }
    }
    keys.sort_unstable();
    keys.dedup_by_key(|k| k.0);
    keys.iter().map(|&(o, idx)| FuncRec { off: o, ..recs[idx] }).collect()
}

/// The checks of the kernel's program structure that do not depend on
/// values (`check_subprogs`, `check_btf_func`, `check_cfg`, `check_ld_imm`),
/// for the given `func_info` records, on a kernel that knows function
/// references (`ld_imm64` with `BPF_PSEUDO_FUNC`, Linux 5.13 and later) or
/// on one that does not. The error is the verifier's message.
fn kernel_structure(p: &[u64], recs: &[FuncRec], knows_func_refs: bool) -> Result<(), String> {
    let (starts, edges) = edges_of(p);
    if starts.len() != recs.len() {
        return Err("number of funcs in func_info doesn't match number of subprogs".into());
    }
    if starts.iter().zip(recs).any(|(&s, r)| s != r.off) {
        return Err("func_info BTF section doesn't match subprog layout".into());
    }
    for k in 0..starts.len() {
        let end = starts.get(k + 1).copied().unwrap_or(p.len());
        if !matches!(BpfInsn::from_u64(p[end - 1]).code, 0x95 | 0x05 | 0x06) {
            return Err("last insn is not an exit or jmp".into());
        }
    }
    for &(_, t, by_ref) in &edges {
        if by_ref && !knows_func_refs {
            return Err("unrecognized bpf_ld_imm64 insn".into());
        }
        if by_ref && recs[t].global {
            return Err("callback function not static".into());
        }
        if !by_ref && recs[t].root {
            return Err("cannot call exception cb directly".into());
        }
    }
    let mut seen = vec![false; starts.len()];
    let mut work: Vec<usize> = (0..starts.len()).filter(|&k| k == 0 || recs[k].root).collect();
    for &k in &work {
        seen[k] = true;
    }
    while let Some(f) = work.pop() {
        for &(from, to, _) in &edges {
            if from == f && !seen[to] {
                seen[to] = true;
                work.push(to);
            }
        }
    }
    match seen.iter().position(|&s| !s) {
        Some(k) => Err(format!("unreachable insn {}", starts[k])),
        None => Ok(()),
    }
}

/// The properties the verifier needs of a linked program, checked against
/// the program it came from. A function that lost every reference may be
/// left out: its slots then map to the output length, so the loader drops
/// its `func_info` and `line_info` records.
fn check_structure(name: &str, orig: &[u64], out: &Out) {
    let (os, oe) = edges_of(orig);
    let (ns, ne) = edges_of(&out.insns);
    assert_eq!(out.starts.len(), ns.len(), "{name}: reported function starts\n{}", disasm(&out.insns));
    for (a, b) in out.starts.iter().zip(&ns) {
        assert_eq!(*a as usize, *b, "{name}: function start mismatch");
    }
    // The offset map: the start of every function that is still there maps
    // to its new start, in the original order; every slot of a function
    // that is not maps to the end.
    assert_eq!(out.offsets.len(), orig.len() + 1, "{name}: offsets length");
    assert_eq!(*out.offsets.last().unwrap() as usize, out.insns.len(), "{name}: offsets end");
    let kept: Vec<usize> = (0..os.len()).filter(|&k| (out.offsets[os[k]] as usize) < out.insns.len()).collect();
    assert_eq!(kept.len(), ns.len(), "{name}: function count\n{}", disasm(&out.insns));
    assert_eq!(kept.first(), Some(&0), "{name}: the main function is gone");
    for (j, &k) in kept.iter().enumerate() {
        assert_eq!(out.offsets[os[k]] as usize, ns[j], "{name}: offsets[start {k}]");
        let o_end = if k + 1 < os.len() { os[k + 1] } else { orig.len() };
        let n_end = if j + 1 < ns.len() { ns[j + 1] } else { out.insns.len() };
        for pc in os[k]..o_end {
            let v = out.offsets[pc] as usize;
            assert!(v >= ns[j] && v < n_end, "{name}: offsets[{pc}] = {v} outside function {k} ({}..{n_end})", ns[j]);
        }
        // The origin map stays inside each function.
        for jj in ns[j]..n_end {
            let o = out.origins[jj];
            assert!(o == u32::MAX || (o as usize >= os[k] && (o as usize) < o_end), "{name}: origin of {jj} is {o}");
        }
    }
    for k in (0..os.len()).filter(|k| !kept.contains(k)) {
        let o_end = if k + 1 < os.len() { os[k + 1] } else { orig.len() };
        for pc in os[k]..o_end {
            assert_eq!(out.offsets[pc] as usize, out.insns.len(), "{name}: slot {pc} of dropped function {k}");
        }
    }
    assert_eq!(out.origins.len(), out.insns.len(), "{name}: origins length");
    // Every edge of the output existed in the input, in the same form: a
    // call stays a call and a function reference stays a reference.
    for &(f, t, r) in &ne {
        let (of, ot) = (kept[f], kept[t]);
        assert!(
            oe.contains(&(of, ot, r)),
            "{name}: new {} {of}->{ot}\n{}",
            if r { "function reference" } else { "call" },
            disasm(&out.insns)
        );
    }
    // Whatever the linkage of each function and whatever the kernel, the
    // structure of the output is accepted wherever that of the original is.
    let n = os.len();
    let roots: Vec<bool> = (0..n).map(|k| k > 0 && !oe.iter().any(|e| e.1 == k)).collect();
    let combos = if n > 1 { 1u32 << (n - 1).min(8) } else { 1 };
    for mask in 0..combos {
        let recs: Vec<FuncRec> = (0..n).map(|k| FuncRec { off: os[k], global: k > 0 && mask & (1 << ((k - 1) % 8)) != 0, root: roots[k] }).collect();
        let out_recs = remap_records(&recs, &out.offsets, out.insns.len());
        for knows in [true, false] {
            if kernel_structure(orig, &recs, knows).is_ok() {
                if let Err(e) = kernel_structure(&out.insns, &out_recs, knows) {
                    let g: Vec<bool> = recs.iter().map(|r| r.global).collect();
                    panic!(
                        "{name}: the original's structure is accepted (global {g:?}, function references known {knows}), the output's is not: {e}\n{}",
                        disasm(&out.insns)
                    );
                }
            }
        }
    }
}

/// Compile at every register budget; each output must keep the structure,
/// read no register the verifier would call uninitialized, and behave like
/// the original on `inputs`.
fn check_equal(name: &str, p: &[u64], inputs: &[Input]) {
    assert!(epass_interp::uninit_reads(p).is_empty(), "{name}: the test program reads an uninitialized register");
    for popt in ["!stack_promote", "", "!phi", "!const_prop,!phi,!zext_elim,!dce"] {
        for colors in [10u8, 6, 4] {
            let out = match drive_with(p, gopt(colors), popt, &[]) {
                Ok(o) => o,
                Err(e) => panic!("{name} (popt={popt:?}, colors={colors}): {e}\n{}", disasm(p)),
            };
            check_structure(&format!("{name} popt={popt:?} colors={colors}"), p, &out);
            let bad = epass_interp::uninit_reads(&out.insns);
            assert!(bad.is_empty(), "{name} (popt={popt:?}, colors={colors}): uninitialized reads {bad:?}\n{}", disasm(&out.insns));
            for input in inputs {
                let (a, b) = (run(p, input), run(&out.insns, input));
                if let Err(m) = cmp_for(popt, &a, &b) {
                    panic!(
                        "{name} (popt={popt:?}, colors={colors}): {m}\noriginal:\n{}rewritten:\n{}",
                        disasm(p),
                        disasm(&out.insns)
                    );
                }
            }
        }
    }
}

fn count(p: &[u64], pred: impl Fn(&BpfInsn) -> bool) -> usize {
    insns(p).iter().filter(|i| pred(i)).count()
}

// ------------------------------------------------------------------ programs

fn simple_call() -> Vec<u64> {
    assemble(&[
        func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R1, R6, 0),
            I::Call(1),
            ldx(Size::DW, R2, R6, 8),
            alu64_reg(Alu::Add, R0, R2),
            exit(),
        ],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Mul, R0, 3), alu64_imm(Alu::Add, R0, 1), exit()],
    ])
}

#[test]
fn a_bpf_to_bpf_call_compiles_and_behaves() {
    check_equal("simple_call", &simple_call(), &some_inputs());
}

#[test]
fn nested_calls() {
    // main -> f -> g, and main also calls g directly.
    let p = assemble(&[
        func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R1, R6, 0),
            I::Call(1),
            mov64_reg(R7, R0),
            ldx(Size::DW, R1, R6, 16),
            I::Call(2),
            alu64_reg(Alu::Add, R0, R7),
            exit(),
        ],
        func![alu64_imm(Alu::Add, R1, 1), I::Call(2), alu64_imm(Alu::Mul, R0, 2), exit()],
        func![mov64_reg(R0, R1), alu64_reg(Alu::Mul, R0, R1), exit()],
    ]);
    check_equal("nested", &p, &some_inputs());
}

#[test]
fn a_call_to_an_earlier_function_has_a_negative_offset() {
    // Layout main, g, f with main -> f -> g: the call from f goes backwards.
    let p = assemble(&[
        func![mov64_reg(R6, R1), ldx(Size::DW, R1, R6, 0), I::Call(2), alu64_imm(Alu::Add, R0, 1), exit()],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Xor, R0, 0x55), exit()],
        func![alu64_imm(Alu::Add, R1, 3), I::Call(1), alu64_imm(Alu::Mul, R0, 2), exit()],
    ]);
    assert!(insns(&p).iter().any(|i| i.code == 0x85 && i.src == 1 && i.imm < 0), "the test needs a backward call");
    check_equal("backward_call", &p, &some_inputs());
}

#[test]
fn a_function_with_five_arguments() {
    let p = assemble(&[
        func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R1, R6, 0),
            ldx(Size::DW, R2, R6, 8),
            ldx(Size::DW, R3, R6, 16),
            ldx(Size::DW, R4, R6, 24),
            ldx(Size::DW, R5, R6, 32),
            I::Call(1),
            exit(),
        ],
        func![
            // r0 = r1 + 2*r2 + 3*r3 + 4*r4 + 5*r5
            mov64_reg(R0, R1),
            alu64_imm(Alu::Mul, R2, 2),
            alu64_reg(Alu::Add, R0, R2),
            alu64_imm(Alu::Mul, R3, 3),
            alu64_reg(Alu::Add, R0, R3),
            alu64_imm(Alu::Mul, R4, 4),
            alu64_reg(Alu::Add, R0, R4),
            alu64_imm(Alu::Mul, R5, 5),
            alu64_reg(Alu::Add, R0, R5),
            exit(),
        ],
    ]);
    check_equal("five_args", &p, &some_inputs());
}

#[test]
fn a_call_inside_a_loop() {
    // acc = f(i, acc) for i in 0..6; values live across the call.
    let p = assemble(&[
        func![
            mov64_reg(R9, R1),
            ldx(Size::DW, R7, R9, 0),
            mov64_imm(R6, 0),
            jmp_imm(Jmp::Jge, R6, 6, 6),
            mov64_reg(R1, R6),
            mov64_reg(R2, R7),
            I::Call(1),
            mov64_reg(R7, R0),
            alu64_imm(Alu::Add, R6, 1),
            ja(-7),
            mov64_reg(R0, R7),
            exit(),
        ],
        func![
            mov64_reg(R0, R2),
            alu64_imm(Alu::Mul, R0, 3),
            alu64_reg(Alu::Add, R0, R1),
            exit(),
        ],
    ]);
    check_equal("call_in_loop", &p, &some_inputs());
}

#[test]
fn a_call_in_each_arm_and_arguments_set_on_one_path() {
    // r2 is set on one path only; the callee ignores it, so the program is
    // valid. ePass must not read r2 where it was never written.
    let p = assemble(&[
        func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R1, R6, 0),
            jmp_imm(Jmp::Jeq, R1, 0, 2),
            ldx(Size::DW, R2, R6, 8),
            ja(0),
            I::Call(1),
            alu64_imm(Alu::Add, R0, 7),
            exit(),
        ],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Lsh, R0, 1), exit()],
    ]);
    check_equal("args_on_one_path", &p, &some_inputs());
}

#[test]
fn unused_arguments_are_still_passed() {
    // A global function declared with three arguments reads only the first;
    // the verifier still requires all three to be set at the call.
    let p = assemble(&[
        func![mov64_imm(R1, 11), mov64_imm(R2, 77), mov64_imm(R3, 88), I::Call(1), exit()],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Add, R0, 1), exit()],
    ]);
    let out = drive(&p, 10).unwrap();
    let ins = insns(&out.insns);
    for (r, v) in [(2u8, 77), (3, 88)] {
        assert!(
            ins.iter().any(|i| i.code == 0xb7 && i.dst == r && i.imm == v),
            "r{r} = {v} must stay before the call:\n{}",
            disasm(&out.insns)
        );
    }
    check_equal("unused_args", &p, &some_inputs());
}

#[test]
fn recursion_and_bad_targets_fall_back() {
    let p = assemble(&[func![I::Call(1), exit()], func![mov64_imm(R1, 0), I::Call(1), exit()]]);
    let e = drive(&p, 10).err().expect("recursion");
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
    // A call that was never resolved (imm = -1) and one outside the program.
    let e = drive(&[call_local(-1), exit()], 10).err().expect("unresolved");
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
    assert!(e.to_string().contains("bpf-to-bpf"), "{e}");
    let e = drive(&[call_local(100), exit()], 10).err().expect("outside");
    assert_eq!(e.kind, ErrorKind::InvalidInput, "{e}");
    // A call into the main program is recursion.
    let e = drive(&[mov64_imm(R0, 0), call_local(-2), exit()], 10).err().expect("to main");
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
}

#[test]
fn subprograms_can_be_refused() {
    let g = Gopt { subprog: false, ..gopt(10) };
    let e = drive_with(&simple_call(), g, "", &[]).err().expect("refused");
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
    assert!(drive_with(&simple_call(), gopt(10), "", &[]).is_ok());
}

// ------------------------------------------------------ callbacks (bpf_loop)

fn bpf_loop_program(nr: i32, stop: i32) -> Vec<u64> {
    // callback(i, ctx): *(u64 *)ctx += i; return i == stop (ctx + 8).
    assemble(&[
        func![
            mov64_reg(R6, R1),
            st(Size::DW, R10, -16, 0),
            st(Size::DW, R10, -8, stop),
            mov64_imm(R1, nr),
            I::LdFunc(R2, 1),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, -16),
            mov64_imm(R4, 0),
            call(181),
            ldx(Size::DW, R1, R10, -16),
            alu64_imm(Alu::Mul, R0, 100),
            alu64_reg(Alu::Add, R0, R1),
            exit(),
        ],
        func![
            ldx(Size::DW, R3, R2, 0),
            alu64_reg(Alu::Add, R3, R1),
            stx(Size::DW, R2, R3, 0),
            ldx(Size::DW, R4, R2, 8),
            mov64_imm(R0, 0),
            jmp_reg(Jmp::Jne, R1, R4, 1),
            mov64_imm(R0, 1),
            exit(),
        ],
    ])
}

#[test]
fn a_callback_through_bpf_loop() {
    for (nr, stop) in [(4, 99), (4, 2), (0, 99), (9, 0)] {
        let p = bpf_loop_program(nr, stop);
        check_equal(&format!("bpf_loop({nr},{stop})"), &p, &some_inputs());
    }
}

#[test]
fn the_function_reference_survives_dead_code_elimination() {
    // `r2 = &f` is never used, but removing it would leave `f` without any
    // reference ("unreachable insn" in the verifier).
    let p = assemble(&[
        func![I::LdFunc(R2, 1), mov64_imm(R0, 5), exit()],
        func![mov64_imm(R0, 0), exit()],
    ]);
    let out = drive(&p, 10).unwrap();
    assert_eq!(count(&out.insns, |i| i.code == 0x18 && i.src == 4), 1, "{}", disasm(&out.insns));
    check_structure("dead_ref", &p, &out);
}

#[test]
fn a_callback_that_calls_a_function() {
    // The callback itself makes a bpf-to-bpf call.
    let p = assemble(&[
        func![
            st(Size::DW, R10, -8, 0),
            mov64_imm(R1, 3),
            I::LdFunc(R2, 1),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, -8),
            mov64_imm(R4, 0),
            call(181),
            ldx(Size::DW, R1, R10, -8),
            alu64_reg(Alu::Add, R0, R1),
            exit(),
        ],
        func![
            mov64_reg(R6, R2),
            I::Call(2),
            ldx(Size::DW, R3, R6, 0),
            alu64_reg(Alu::Add, R3, R0),
            stx(Size::DW, R6, R3, 0),
            mov64_imm(R0, 0),
            exit(),
        ],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Add, R0, 10), exit()],
    ]);
    check_equal("callback_calls", &p, &some_inputs());
}

// --------------------------------------------------------------- stack frames

/// A chain of `n` functions; each keeps `frame` bytes of its own stack in use
/// and calls the next with the context pointer.
fn chain(n: usize, frame: i16) -> Vec<u64> {
    let mut fs = Vec::new();
    for k in 0..n {
        let mut f = func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R7, R6, 0),
            st(Size::DW, R10, -frame, 0),
            stx(Size::DW, R10, R7, -frame),
        ];
        if k + 1 < n {
            f.push(I::Raw(mov64_reg(R1, R6)));
            f.push(I::Call(k + 1));
        } else {
            f.push(I::Raw(mov64_imm(R0, 1)));
        }
        f.extend(func![
            ldx(Size::DW, R2, R10, -frame),
            alu64_reg(Alu::Add, R0, R2),
            alu64_reg(Alu::Add, R0, R7),
            exit(),
        ]);
        fs.push(f);
    }
    assemble(&fs)
}

#[test]
fn a_chain_at_the_depth_limit() {
    // 8 frames (the call-depth limit) of 64 bytes: 8 * 64 = 512 bytes, the
    // verifier's combined limit. With the registers it has, ePass adds no
    // slots and the chain compiles unchanged in size.
    let p = chain(8, 64);
    let out = drive(&p, 10).unwrap_or_else(|e| panic!("{e}"));
    check_structure("chain8", &p, &out);
    for input in some_inputs() {
        compare(&run(&p, &input), &run(&out.insns, &input)).unwrap();
    }
    // With four registers every value live across a call is spilled: each
    // function needs a slot below its 64 bytes, which the verifier rounds up
    // to 80 or 96, and the chain would exceed 512. That is a clean fallback,
    // not an output the verifier rejects.
    match drive(&p, 4) {
        Err(e) => assert_eq!(e.kind, ErrorKind::NoStack, "{e}"),
        Ok(o) => panic!("must fall back:\n{}", disasm(&o.insns)),
    }
}

#[test]
fn spill_slots_in_a_short_chain_are_fine() {
    let p = chain(3, 40);
    check_equal("chain3", &p, &some_inputs());
}

#[test]
fn a_callee_that_writes_below_its_pointer_keeps_the_callers_bytes() {
    // The callee writes *below* the pointer it is given (r1 - 8), into the
    // caller's frame at a place the caller itself never touches. If ePass
    // put a spill slot there it would be overwritten. (Before the callee
    // summaries this exposed the whole frame and fell back at 4 registers;
    // now the callee's reach, 8 bytes below the pointer, extends the
    // caller's extent to r10-16 and the spill slots go below it.)
    let p = assemble(&[
        func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R7, R6, 0),
            ldx(Size::DW, R8, R6, 8),
            st(Size::DW, R10, -8, 7),
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            I::Call(1),
            ldx(Size::DW, R2, R10, -16),
            alu64_reg(Alu::Add, R0, R2),
            alu64_reg(Alu::Add, R0, R7),
            alu64_reg(Alu::Add, R0, R8),
            exit(),
        ],
        func![st(Size::DW, R1, -8, 99), ldx(Size::DW, R0, R1, 0), exit()],
    ]);
    check_equal("callee_writes_below", &p, &some_inputs());
    // Four registers need spill slots: they go below r10-16.
    let out = drive(&p, 4).unwrap_or_else(|e| panic!("{e}"));
    assert!(disasm(&out.insns).contains("dst=r10"), "spills expected:\n{}", disasm(&out.insns));
    for input in some_inputs() {
        compare(&run(&p, &input), &run(&out.insns, &input)).unwrap();
    }
}

#[test]
fn a_callee_that_moves_its_pointer_by_an_unknown_amount_exposes_the_whole_frame() {
    // The callee subtracts a loaded value from the pointer: no bound below,
    // so the caller cannot get a spill slot (four registers need one).
    let p = assemble(&[
        func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R7, R6, 0),
            ldx(Size::DW, R8, R6, 8),
            st(Size::DW, R10, -8, 8),
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            I::Call(1),
            ldx(Size::DW, R2, R10, -16),
            alu64_reg(Alu::Add, R0, R2),
            alu64_reg(Alu::Add, R0, R7),
            alu64_reg(Alu::Add, R0, R8),
            exit(),
        ],
        func![ldx(Size::DW, R2, R1, 0), alu64_reg(Alu::Sub, R1, R2), st(Size::DW, R1, 0, 99), ldx(Size::DW, R0, R1, 0), exit()],
    ]);
    let out = drive(&p, 10).unwrap();
    for input in some_inputs() {
        compare(&run(&p, &input), &run(&out.insns, &input)).unwrap();
    }
    let e = drive(&p, 4).err().expect("must fall back");
    assert_eq!(e.kind, ErrorKind::NoStack, "{e}");
}

// ------------------------------------------------- stack_promote and callees
//
// `stack_promote` forwards values stored in frame slots and deletes the
// stores. A frame address handed to code of the program itself (a local call,
// a callback) exposes the whole frame to it (it does not use the frame-reach
// summaries): that code may read or write below the pointer it was given. These programs have the slot the callee
// touches *below* the pointer; only the default pipeline (with
// `stack_promote`) can get them wrong, `check_equal` runs both.

#[test]
fn promote_keeps_a_slot_that_a_callee_overwrites_below_its_pointer() {
    let p = assemble(&[
        func![
            st(Size::DW, R10, -16, 1),
            st(Size::DW, R10, -8, 7),
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            I::Call(1),
            ldx(Size::DW, R0, R10, -16),
            exit(),
        ],
        func![st(Size::DW, R1, -8, 99), mov64_imm(R0, 0), exit()],
    ]);
    check_equal("callee_writes_below", &p, &some_inputs());
    let out = drive_with(&p, gopt(10), "", &[]).unwrap();
    let r = run(&out.insns, &some_inputs()[0]);
    assert_eq!(r.r0(), Some(99), "{}", disasm(&out.insns));
}

#[test]
fn promote_keeps_a_store_that_a_callee_reads_below_its_pointer() {
    let p = assemble(&[
        func![
            st(Size::DW, R10, -16, 42),
            st(Size::DW, R10, -8, 7),
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            I::Call(1),
            exit(),
        ],
        func![ldx(Size::DW, R0, R1, -8), exit()],
    ]);
    check_equal("callee_reads_below", &p, &some_inputs());
    let out = drive_with(&p, gopt(10), "", &[]).unwrap();
    assert_eq!(run(&out.insns, &some_inputs()[0]).r0(), Some(42), "{}", disasm(&out.insns));
}

#[test]
fn promote_keeps_a_slot_that_a_callback_overwrites_below_its_context() {
    // bpf_loop passes its context pointer to a function of the program
    let p = assemble(&[
        func![
            st(Size::DW, R10, -16, 1),
            st(Size::DW, R10, -8, 0),
            mov64_imm(R1, 2),
            I::LdFunc(R2, 1),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, -8),
            mov64_imm(R4, 0),
            call(181),
            ldx(Size::DW, R0, R10, -16),
            exit(),
        ],
        func![st(Size::DW, R2, -8, 55), mov64_imm(R0, 0), exit()],
    ]);
    check_equal("callback_writes_below", &p, &some_inputs());
    let out = drive_with(&p, gopt(10), "", &[]).unwrap();
    assert_eq!(run(&out.insns, &some_inputs()[0]).r0(), Some(55), "{}", disasm(&out.insns));
}

#[test]
fn the_compiler_fix_passes_run_in_every_function() {
    // clang -O0 shape in the callee: a constant parked in a slot and reloaded
    // sign-extended; and in main the same. Both slots are promoted.
    let p = assemble(&[
        func![
            st(Size::W, R10, -4, 4),
            ldxs(Size::W, R6, R10, -4),
            mov64_imm(R1, 7),
            I::Call(1),
            alu64_reg(Alu::Add, R0, R6),
            exit(),
        ],
        func![
            st(Size::W, R10, -4, 3),
            ldxs(Size::W, R2, R10, -4),
            alu64_reg(Alu::Add, R1, R2),
            mov64_reg(R0, R1),
            exit(),
        ],
    ]);
    check_equal("promote_in_callee", &p, &some_inputs());
    let out = drive_with(&p, gopt(10), "", &[]).unwrap();
    assert!(!disasm(&out.insns).contains("r10"), "both frames are promoted:\n{}", disasm(&out.insns));
    assert_eq!(run(&out.insns, &some_inputs()[0]).r0(), Some(14), "{}", disasm(&out.insns));
}

#[test]
fn promote_still_works_when_no_frame_address_reaches_a_callee() {
    // The slot is private to main: the call passes only a scalar.
    let p = assemble(&[
        func![
            st(Size::DW, R10, -16, 5),
            mov64_imm(R1, 3),
            I::Call(1),
            ldx(Size::DW, R2, R10, -16),
            alu64_reg(Alu::Add, R0, R2),
            exit(),
        ],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Mul, R0, 2), exit()],
    ]);
    check_equal("private_slot", &p, &some_inputs());
    let out = drive_with(&p, gopt(10), "", &[]).unwrap();
    assert!(!disasm(&out.insns).contains("r10"), "the private slot is promoted:\n{}", disasm(&out.insns));
    assert_eq!(run(&out.insns, &some_inputs()[0]).r0(), Some(11));
}

/// `driver::run` (the entry point libepass uses): compile at `colors` registers, default pipeline.
fn run_driver(p: &[u64], colors: u8) -> Result<Vec<u64>, String> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let ins = insns(p);
    let req = Request { input: DInput::Bytecode(&ins), gopt: gopt(colors), popt: "", requested: true, func_starts: &[] };
    let out = driver::run(&ctx, &facts, &policy, &req).map_err(|e| e.to_string())?;
    let res = match out {
        driver::Outcome::Compiled(o) => Ok(o.insns.iter().map(|i| i.to_u64()).collect()),
        driver::Outcome::LoadOriginal(e) => Err(format!("fell back: {e:?}")),
    };
    res
}

#[test]
fn promotion_that_needs_spill_slots_is_retried_without_it() {
    // main hands the address of a local to `g`, which moves it by an amount
    // the frame-reach analysis cannot bound, so main's frame (and every chain
    // through it) has an unknown extent; `f` keeps 8 values in its own frame
    // across helper calls. `stack_promote` turns them into SSA values, which
    // with few registers need spill slots: the frame grows past its rounding
    // and the chain cannot be proven to stay under 512 bytes. Without the
    // pass nothing grows. The driver retries without `stack_promote`.
    // The slot at -64 is handed to a helper (not promotable) and keeps the frame
    // extent at 64 bytes; the seven above it are promoted and their registers
    // need spill slots, which go below the extent.
    let mut f: Vec<I> = func![
        st(Size::DW, R10, -64, 1),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -64),
        mov64_imm(R2, 8),
        call(16),
    ];
    for k in 0..7i16 {
        f.push(I::Raw(call(5)));
        f.push(I::Raw(stx(Size::DW, R10, R0, -8 * (k + 1))));
    }
    f.push(I::Raw(call(5)));
    f.push(I::Raw(ldx(Size::DW, R0, R10, -64)));
    for k in 0..7i16 {
        f.push(I::Raw(ldx(Size::DW, R2, R10, -8 * (k + 1))));
        f.push(I::Raw(alu64_reg(Alu::Add, R0, R2)));
    }
    f.push(I::Raw(exit()));
    let p = assemble(&[
        func![
            st(Size::DW, R10, -8, 7),
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            I::Call(1),
            I::Call(2),
            exit(),
        ],
        // q = p - (p[0] & 0): the same address, but moved by an amount the
        // frame-reach analysis cannot bound, so main's frame is unknown.
        func![ldx(Size::DW, R2, R1, 0), alu64_imm(Alu::And, R2, 0), alu64_reg(Alu::Sub, R1, R2), ldx(Size::DW, R0, R1, 0), exit()],
        f,
    ]);
    // the pipeline alone cannot place its spill slots
    let e = drive_with(&p, gopt(10), "", &[]).err().expect("promotion needs slots");
    assert_eq!(e.kind, ErrorKind::NoStack, "{e}");
    assert!(e.to_string().contains("combined stack"), "{e}");
    // without the pass it compiles
    let plain = drive_with(&p, gopt(10), "!stack_promote", &[]).unwrap();
    // and the driver gets there by itself
    let out = run_driver(&p, 10).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out, plain.insns, "the retry is the pipeline without stack_promote");
    for input in some_inputs() {
        compare_observable(&run(&p, &input), &run(&out, &input)).unwrap();
    }
}

#[test]
fn a_chain_through_an_unknown_frame_is_accepted_only_if_no_frame_grew() {
    // main passes the address of a local to `g`, so its frame extent is
    // unknown; it also calls `f`, which keeps `n` values alive across a
    // helper call. With four registers they are spilled. One 8-byte slot
    // fits in the 32 bytes the verifier already counts for f's 24-byte
    // frame, four slots do not.
    let prog = |n: usize| {
        let mut f = func![mov64_reg(R9, R1)];
        for k in 0..n {
            f.push(I::Raw(ldx(Size::DW, [R6, R7, R8, R9][k.min(3)], R1, 8 * k as i16)));
        }
        let mut body = func![call(5)];
        f.append(&mut body);
        f.push(I::Raw(mov64_imm(R0, 0)));
        for k in 0..n {
            f.push(I::Raw(alu64_reg(Alu::Add, R0, [R6, R7, R8, R9][k.min(3)])));
        }
        f.push(I::Raw(exit()));
        // The 24-byte frame is accessed first.
        let mut pre = func![mov64_reg(R9, R1), st(Size::DW, R10, -24, 5)];
        pre.extend(f.into_iter().skip(1));
        assemble(&[
            func![
                st(Size::DW, R10, -8, 7),
                I::Call(1),
                mov64_reg(R1, R10),
                alu64_imm(Alu::Add, R1, -8),
                I::Call(2),
                exit(),
            ],
            pre,
            // moves the pointer by a loaded amount: main's frame is unknown
            func![ldx(Size::DW, R2, R1, 0), alu64_reg(Alu::Sub, R1, R2), ldx(Size::DW, R0, R1, 0), exit()],
        ])
    };
    // No slot at all (ten registers): the chain is as long as before.
    let p1 = prog(1);
    let out = drive(&p1, 10).unwrap_or_else(|e| panic!("{e}"));
    for input in some_inputs() {
        compare(&run(&p1, &input), &run(&out.insns, &input)).unwrap();
    }
    // n = 1 at four registers: a single slot that stays inside f's rounded
    // static size. This used to be accepted, but the verifier may have
    // measured f smaller than its static extent (accesses on paths it
    // proves dead), and then the slot lengthens a chain whose total is not
    // known: any added slot now counts.
    let e = drive(&p1, 4).err().expect("must fall back");
    assert!(e.to_string().contains("combined stack"), "{e}");
    // n = 4: the frame of f grows past its rounding, and main's depth is unknown.
    let p4 = prog(4);
    let e = drive(&p4, 4).err().expect("must fall back");
    assert_eq!(e.kind, ErrorKind::NoStack, "{e}");
    assert!(e.to_string().contains("combined stack"), "{e}");
}

// ------------------------------------------------------------ program rules

#[test]
fn a_function_called_only_from_a_folded_branch_is_left_out() {
    // `r1 = 0; if r1 == 0 goto skip; call f; skip:` folds to an
    // unconditional jump and the call vanishes. The verifier rejects a
    // function that nothing refers to ("unreachable insn"); a bare
    // `ld_imm64` of `f` in its place is rejected when `f` is global
    // ("callback function not static") and by every kernel before 5.13,
    // where the original loads. So `f` is left out of the output, which is
    // what the kernel does with the original after verification: a function
    // the verifier never entered is removed as dead code.
    let p = assemble(&[
        func![mov64_imm(R1, 0), jmp_imm(Jmp::Jeq, R1, 0, 2), mov64_imm(R1, 5), I::Call(1), mov64_imm(R0, 3), exit()],
        func![mov64_reg(R0, R1), exit()],
    ]);
    let out = drive(&p, 10).unwrap_or_else(|e| panic!("{e}"));
    check_structure("folded_call", &p, &out);
    assert_eq!(count(&out.insns, |i| i.code == 0x18 && i.src == 4), 0, "{}", disasm(&out.insns));
    assert_eq!(count(&out.insns, |i| i.code == 0x85 && i.src == 1), 0, "the call itself is gone");
    assert_eq!(out.starts, vec![0]);
    assert!(out.offsets[6..8].iter().all(|&o| o as usize == out.insns.len()), "{:?}", out.offsets);
    for input in some_inputs() {
        compare(&run(&p, &input), &run(&out.insns, &input)).unwrap();
    }
    // Without constant folding the call and the function stay.
    let out = drive_with(&p, gopt(10), "!const_prop", &[]).unwrap();
    check_structure("kept_call", &p, &out);
    assert_eq!(count(&out.insns, |i| i.code == 0x85 && i.src == 1), 1);
    assert_eq!(out.starts.len(), 2);
}

#[test]
fn a_function_only_func_info_knows_is_a_root() {
    // The second function is an exception callback: nothing calls it, BTF
    // names it. The loader passes its start.
    let p = assemble(&[func![mov64_imm(R0, 1), exit()], func![mov64_reg(R0, R1), alu64_imm(Alu::Add, R0, 2), exit()]]);
    let e = drive(&p, 10).err().expect("unreachable code without func_info");
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
    let out = drive_with(&p, gopt(10), "", &[2]).unwrap();
    assert_eq!(out.starts.len(), 2);
    assert_eq!(out.starts[0], 0);
    assert_eq!(out.offsets[2], out.starts[1], "func_info of the callback maps to its new start");
    assert_eq!(*out.offsets.last().unwrap() as usize, out.insns.len());
    // Both functions behave as before, run on their own.
    for (o, n) in [(0usize, 0usize), (2, out.starts[1] as usize)] {
        let end = if o == 0 { 2 } else { p.len() };
        let nend = if o == 0 { out.starts[1] as usize } else { out.insns.len() };
        for input in some_inputs() {
            let a = run(&p[o..end], &input);
            let b = run(&out.insns[n..nend], &input);
            assert_eq!(a.r0(), b.r0(), "function at {o}");
        }
    }
}

// -------------------------------------------------------------------- may_goto

fn may_goto_loop() -> Vec<u64> {
    // r0 = 0; r6 = ctx[0]; while (may_goto) { r0 += r6; }
    prog_vec(&[
        mov64_reg(R7, R1),
        ldx(Size::DW, R6, R7, 0),
        mov64_imm(R0, 0),
        may_goto(2),
        alu64_reg(Alu::Add, R0, R6),
        ja(-3),
        exit(),
    ])
}

fn prog_vec(x: &[u64]) -> Vec<u64> {
    x.to_vec()
}

#[test]
fn may_goto_stays_in_its_loop() {
    let p = may_goto_loop();
    for budget in [0u64, 1, 5, 17] {
        let mut inputs = some_inputs();
        for i in &mut inputs {
            i.may_goto_limit = budget;
        }
        check_equal(&format!("may_goto budget {budget}"), &p, &inputs);
    }
    let out = drive(&p, 10).unwrap();
    assert_eq!(count(&out.insns, |i| i.code == 0xe5 && i.src == 0 && i.imm == 0), 1, "{}", disasm(&out.insns));
}

#[test]
fn may_goto_with_a_call_and_nested_loops() {
    // Two may_goto loops, the inner one calling a function.
    let p = assemble(&[
        func![
            mov64_reg(R9, R1),
            ldx(Size::DW, R7, R9, 0),
            mov64_imm(R8, 0),
            may_goto(7),             // 3: outer, exits to `r0 = r8`
            may_goto(4),             // 4: inner, exits to the outer step
            mov64_reg(R1, R7),       // 5
            I::Call(1),              // 6
            alu64_reg(Alu::Add, R8, R0), // 7
            ja(-5),                  // 8: -> 4
            alu64_imm(Alu::Add, R7, 1), // 9
            ja(-8),                  // 10: -> 3
            mov64_reg(R0, R8),
            exit(),
        ],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Add, R0, 1), exit()],
    ]);
    for budget in [1u64, 3, 8] {
        let mut inputs = some_inputs();
        for i in &mut inputs {
            i.may_goto_limit = budget;
        }
        check_equal(&format!("nested may_goto {budget}"), &p, &inputs);
    }
    let out = drive(&p, 4).unwrap();
    assert_eq!(count(&out.insns, |i| i.code == 0xe5), 2, "{}", disasm(&out.insns));
}

#[test]
fn may_goto_with_equal_edges_is_not_emitted() {
    // may_goto +0: both outcomes continue at the next instruction. The
    // Linux 6.12 verifier rejects an offset of 0 ("invalid
    // may_goto off 0"; 7.2.8 accepts it), the instruction has no effect, so
    // it is not emitted (this test used to expect it to stay).
    let p = vec![may_goto(0), mov64_imm(R0, 4), exit()];
    let out = drive(&p, 10).unwrap();
    assert_eq!(count(&out.insns, |i| i.code == 0xe5), 0, "{}", disasm(&out.insns));
    assert_eq!(run(&out.insns, &Input::default()).r0(), Some(4));
}

// ------------------------------------------------- forget and flip per function

#[test]
fn forget_and_flip_directives_can_be_restricted_to_one_function() {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let policy = Policy::permissive(&heap);
    for ok in ["forget(set:1:r:m@12)", "forget(all@3)", "forget(set:1:a:e@0;set:2:a:e@7)", "flip(set:1@5)", "flip(all@5)", "flip(4@5)"] {
        assert!(Pipeline::build(&policy, ok, &heap).is_ok(), "{ok}");
    }
    for bad in ["forget(set:1:r:m@)", "forget(set:1:r:m@x)", "flip(set:1@zz)"] {
        assert!(Pipeline::build(&policy, bad, &heap).is_err(), "{bad}");
    }
}

/// Instructions `forget` emitted, per output function.
fn forget_tags_per_function(o: &Out) -> Vec<usize> {
    (0..o.starts.len())
        .map(|k| {
            let end = o.starts.get(k + 1).map_or(o.insns.len(), |&e| e as usize);
            o.origins[o.starts[k] as usize..end].iter().filter(|&&x| epass_core::passes::forget::is_forget_origin(x)).count()
        })
        .collect()
}

#[test]
fn a_function_qualified_forget_applies_only_in_that_function() {
    // main calls a function with a diamond (a phi of r0 at the join), the callee starts at slot 2.
    let p = assemble(&[
        func![I::Call(1), exit()],
        func![
            ldx(Size::DW, R2, R1, 0),
            mov64_imm(R0, 1),
            jmp_imm(Jmp::Jeq, R2, 0, 1),
            mov64_imm(R0, 2),
            exit(),
        ],
    ]);
    let base = drive_with(&p, gopt(10), "!phi", &[]).unwrap_or_else(|e| panic!("{e}"));
    let hit = drive_with(&p, gopt(10), "!phi,forget(set:1:a:m@2)", &[]).unwrap_or_else(|e| panic!("{e}"));
    let miss = drive_with(&p, gopt(10), "!phi,forget(set:1:a:m@3)", &[]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(forget_tags_per_function(&hit)[0], 0);
    assert!(forget_tags_per_function(&hit)[1] > 0, "the directive for the callee's start slot must apply");
    assert_eq!(forget_tags_per_function(&miss), vec![0, 0], "a directive for another function must not apply");
    assert_eq!(miss.insns, base.insns);
    assert!(hit.insns.len() > base.insns.len());
    for input in some_inputs() {
        compare(&run(&p, &input), &run(&hit.insns, &input)).unwrap();
    }
}

/// `forget(AT:REG@START)` applies only in the function that starts at START
/// (a single item, like the `set:`/`all` selections).
#[test]
fn a_qualified_single_forget_item_applies_in_its_function_only() {
    // main: r6 = ctx.u32[0]; r0 = 1; if r6 > 5 goto +1; r0 = 2; (join at 4: phi of r0 in {1,2}); r1 = r0; call sub; exit
    // sub:  r6 = r1;         r0 = 1; if r6 > 5 goto +1; r0 = 2; (join at 4); r0 += r6; exit
    let p = assemble(&[
        func![ldx(Size::W, R6, R1, 0), mov64_imm(R0, 1), jmp_imm(Jmp::Jgt, R6, 5, 1), mov64_imm(R0, 2), mov64_reg(R1, R0), I::Call(1), exit()],
        func![mov64_reg(R6, R1), mov64_imm(R0, 1), jmp_imm(Jmp::Jgt, R6, 5, 1), mov64_imm(R0, 2), alu64_reg(Alu::Add, R0, R6), exit()],
    ]);
    let sub = functions(&p).0[1];
    let tags = |popt: &str| forget_tags_per_function(&drive_with(&p, gopt(10), popt, &[]).unwrap_or_else(|e| panic!("{popt}: {e}")));
    assert!(tags("!phi,forget(4:0:x:m)").iter().all(|&n| n > 0), "an unqualified item is function-local and applies in every function");
    let main_only = tags("!phi,forget(4:0:x:m@0)");
    assert!(main_only[0] > 0 && main_only[1] == 0, "@0: main only {main_only:?}");
    let sub_only = tags(&format!("!phi,forget(4:0:x:m@{sub})"));
    assert!(sub_only[0] == 0 && sub_only[1] > 0, "@{sub}: sub only {sub_only:?}");
    let o = drive_with(&p, gopt(10), &format!("!phi,forget(4:0:x:m@{sub})"), &[]).unwrap();
    for w in [0u32, 5, 6, 100] {
        let mut i = Input::default();
        i.ctx[..4].copy_from_slice(&w.to_le_bytes());
        assert_eq!(run(&p, &i).r0(), run(&o.insns, &i).r0(), "w={w}");
    }
}

// ------------------------------------------------------------- IR round trips

#[test]
fn may_goto_in_the_text_and_blob_formats() {
    use epass_core::ir::{parse, print};
    use epass_core::{bin, mem::FVec};
    let src = "; epir v2\nfunc main {\nbb0:\n  br bb1\nbb1: ; preds bb0, bb2\n  maygoto bb3, bb2\nbb2: ; preds bb1\n  br bb1\nbb3: ; preds bb1\n  ret 0\n}\n";
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 24);
    let ctx = Ctx::new(&heap, Limits::USERSPACE, Level::Error).unwrap();
    let f = parse::parse(src, &heap, &ctx).unwrap_or_else(|e| panic!("{e}"));
    let mut text = String::new();
    print::print(&mut text, &f).unwrap();
    assert!(text.contains("maygoto bb3, bb2"), "{text}");
    let mut blob: FVec<'_, u8> = FVec::new(&heap);
    bin::encode(&f, &mut blob).unwrap();
    let g = bin::decode(blob.as_slice(), &heap, &ctx).unwrap();
    let mut text2 = String::new();
    print::print(&mut text2, &g).unwrap();
    assert_eq!(text, text2);
}

// ------------------------------------------------- random multi-function programs

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
    fn imm(&mut self) -> i32 {
        match self.below(5) {
            0 => self.pick(&[0, 1, -1, 2, 7, 31, 32]),
            1 => self.pick(&[i32::MIN, i32::MAX, 0xffff]),
            _ => (self.next() as i32) >> self.below(28),
        }
    }
}

/// Registers the generated code computes with. r9 holds the context pointer
/// in every function.
const POOL: [u8; 7] = [0, 2, 3, 4, 5, 6, 7];

/// What a generated function does: a plain body that may call later
/// functions, or a `bpf_loop` callback (index, pointer to two stack words).
struct Gen {
    rng: Rng,
    /// Function count; function k may call functions k+1.. only.
    nfuncs: usize,
    /// Which functions are callbacks (never called directly).
    callback: Vec<bool>,
    nargs: Vec<u8>,
}

struct Frame {
    code: Vec<I>,
    /// Registers that hold a value.
    defined: u16,
    /// Stack slots r10-8k (k = 1..=6) that have been written.
    written: u8,
    me: usize,
    budget: u32,
}

impl Gen {
    fn regs(defined: u16) -> Vec<u8> {
        POOL.iter().copied().filter(|&r| defined & (1 << r) != 0).collect()
    }

    fn alu(&mut self, f: &mut Frame) {
        let regs = Self::regs(f.defined);
        let dsts = [2u8, 3, 4, 5, 6, 7];
        let dst = self.rng.pick(&dsts);
        let a = self.rng.pick(&regs);
        if f.defined & (1 << dst) == 0 {
            f.code.push(mov64_reg(dst, a).into());
            f.defined |= 1 << dst;
        }
        let ops = [Alu::Add, Alu::Sub, Alu::Mul, Alu::Or, Alu::And, Alu::Xor, Alu::Lsh, Alu::Rsh, Alu::Arsh];
        let op = self.rng.pick(&ops);
        let src = self.rng.pick(&regs);
        let ins = match (self.rng.below(2) == 0, self.rng.below(2) == 0) {
            (true, true) => alu64_imm(op, dst, self.rng.imm()),
            (true, false) => alu64_reg(op, dst, src),
            (false, true) => alu32_imm(op, dst, self.rng.imm()),
            (false, false) => alu32_reg(op, dst, src),
        };
        f.code.push(ins.into());
    }

    fn load_ctx(&mut self, f: &mut Frame) {
        let dst = self.rng.pick(&[0u8, 2, 3, 4, 5, 6, 7]);
        f.code.push(ldx(Size::DW, dst, R9, (self.rng.below(16) * 8) as i16).into());
        f.defined |= 1 << dst;
    }

    fn stack(&mut self, f: &mut Frame) {
        let k = 1 + self.rng.below(6) as i16;
        let regs = Self::regs(f.defined);
        if f.written & (1 << k) != 0 && self.rng.below(2) == 0 {
            let dst = self.rng.pick(&[0u8, 2, 3, 4, 5, 6, 7]);
            f.code.push(ldx(Size::DW, dst, R10, -8 * k).into());
            f.defined |= 1 << dst;
        } else {
            let src = self.rng.pick(&regs);
            f.code.push(stx(Size::DW, R10, src, -8 * k).into());
            f.written |= 1 << k;
        }
    }

    /// Call function `to` (a plain one): r1 = ctx, the other arguments from
    /// defined registers or constants.
    fn call(&mut self, f: &mut Frame, to: usize) {
        let n = self.nargs[to];
        let regs = Self::regs(f.defined);
        // Registers that serve as sources may be among r2..r5 themselves, so
        // stage them through stack slots (r10-56 and below) before the moves.
        let mut staged: Vec<(u8, Option<i16>, i32)> = Vec::new();
        for j in 0..(n as usize).saturating_sub(1) {
            let dst = 2 + j as u8;
            if self.rng.below(3) == 0 {
                staged.push((dst, None, self.rng.imm()));
            } else {
                let r = self.rng.pick(&regs);
                let slot = 7 + j as i16;
                f.code.push(stx(Size::DW, R10, r, -8 * slot).into());
                staged.push((dst, Some(slot), 0));
            }
        }
        f.code.push(mov64_reg(R1, R9).into());
        for (dst, slot, v) in staged {
            match slot {
                Some(sl) => f.code.push(ldx(Size::DW, dst, R10, -8 * sl).into()),
                None => f.code.push(mov64_imm(dst, v).into()),
            }
        }
        f.code.push(I::Call(to));
        f.defined &= !0b11_1110;
        f.defined |= 1;
    }

    fn pick_callee(&mut self, f: &Frame) -> Option<usize> {
        let c: Vec<usize> = (f.me + 1..self.nfuncs).filter(|&j| !self.callback[j]).collect();
        if c.is_empty() {
            None
        } else {
            Some(self.rng.pick(&c))
        }
    }

    fn bpf_loop(&mut self, f: &mut Frame) {
        let cbs: Vec<usize> = (f.me + 1..self.nfuncs).filter(|&j| self.callback[j]).collect();
        if cbs.is_empty() {
            return;
        }
        let cb = self.rng.pick(&cbs);
        // The callback context is two stack words at r10-16 and r10-8.
        let regs = Self::regs(f.defined);
        let (a, b) = (self.rng.pick(&regs), self.rng.pick(&regs));
        f.code.push(stx(Size::DW, R10, a, -16).into());
        f.code.push(stx(Size::DW, R10, b, -8).into());
        f.written |= 0b110;
        f.code.push(mov64_imm(R1, 1 + self.rng.below(4) as i32).into());
        f.code.push(I::LdFunc(R2, cb));
        f.code.push(mov64_reg(R3, R10).into());
        f.code.push(alu64_imm(Alu::Add, R3, -16).into());
        f.code.push(mov64_imm(R4, 0).into());
        f.code.push(call(181).into());
        f.defined &= !0b11_1110;
        f.defined |= 1;
        let dst = self.rng.pick(&[2u8, 3, 4, 5]);
        f.code.push(ldx(Size::DW, dst, R10, -16).into());
        f.defined |= 1 << dst;
    }

    /// A counted loop (3 iterations at most) around a nested body, using
    /// r8 as the counter; or a may_goto loop around it.
    fn loop_(&mut self, f: &mut Frame, depth: u32) {
        let counted = self.rng.below(2) == 0;
        let saved_defined = f.defined;
        let saved_written = f.written;
        // A call in the body clobbers r1..r5 for the next iteration.
        let mut body = Frame { code: Vec::new(), defined: f.defined & !0b11_1110, written: f.written, me: f.me, budget: f.budget / 2 };
        self.stmts(&mut body, depth + 1, 3);
        let len = body.code.iter().map(|i| if matches!(i, I::LdFunc(..)) { 2 } else { 1 }).sum::<usize>() as i16;
        if counted {
            f.code.push(mov64_imm(R8, 1 + self.rng.below(3) as i32).into());
            f.code.extend(body.code);
            f.code.push(alu64_imm(Alu::Sub, R8, 1).into());
            f.code.push(jmp_imm(Jmp::Jne, R8, 0, -len - 2).into());
        } else {
            // L: may_goto exit; body; goto L; exit:
            f.code.push(may_goto(len + 1).into());
            f.code.extend(body.code);
            f.code.push(ja(-len - 2).into());
        }
        // Only what held before the loop is certain afterwards (a call in the
        // body clobbers r1..r5 whether or not it runs).
        f.defined = saved_defined & !if body_has_call(&f.code) { 0b11_1110 } else { 0 };
        f.written = saved_written;
    }

    fn diamond(&mut self, f: &mut Frame, depth: u32) {
        let regs = Self::regs(f.defined);
        let (a, b) = (self.rng.pick(&regs), self.rng.pick(&regs));
        let mk = |g: &mut Gen, f: &Frame| {
            let mut x = Frame { code: Vec::new(), defined: f.defined, written: f.written, me: f.me, budget: f.budget / 2 };
            g.stmts(&mut x, depth + 1, 3);
            x
        };
        let t = mk(self, f);
        let e = mk(self, f);
        let size = |c: &Vec<I>| c.iter().map(|i| if matches!(i, I::LdFunc(..)) { 2 } else { 1 }).sum::<usize>() as i16;
        let conds = [Jmp::Jeq, Jmp::Jne, Jmp::Jgt, Jmp::Jlt, Jmp::Jsgt, Jmp::Jset];
        let c = self.rng.pick(&conds);
        f.code.push(if self.rng.below(2) == 0 { jmp_reg(c, a, b, size(&t.code) + 1) } else { jmp_imm(c, a, self.rng.imm(), size(&t.code) + 1) }.into());
        let (tc, ec) = (t.code, e.code);
        let (td, ed, tw, ew) = (t.defined, e.defined, t.written, e.written);
        f.code.extend(tc);
        f.code.push(ja(size(&ec)).into());
        f.code.extend(ec);
        f.defined = td & ed;
        f.written = tw & ew;
    }

    fn stmts(&mut self, f: &mut Frame, depth: u32, n: u64) {
        for _ in 0..1 + self.rng.below(n) {
            let c = self.rng.below(16);
            match c {
                0..=4 => self.alu(f),
                5 | 6 => self.load_ctx(f),
                7 | 8 => self.stack(f),
                9..=11 => {
                    if let Some(to) = self.pick_callee(f) {
                        self.call(f, to);
                    } else {
                        self.alu(f);
                    }
                }
                12 if depth == 0 => self.loop_(f, depth),
                13 if depth < 2 => self.diamond(f, depth),
                14 => self.bpf_loop(f),
                _ => self.alu(f),
            }
        }
    }

    fn function(&mut self, k: usize) -> Vec<I> {
        let mut f = Frame { code: Vec::new(), defined: 0, written: 0, me: k, budget: 6 };
        f.code.push(mov64_reg(R9, R1).into());
        if self.callback[k] {
            // callback(i, ptr): *(u64 *)ptr += i; ptr[1] ^= i; return i > 2
            f.code.push(ldx(Size::DW, R3, R2, 0).into());
            f.code.push(alu64_reg(Alu::Add, R3, R1).into());
            f.code.push(stx(Size::DW, R2, R3, 0).into());
            f.code.push(ldx(Size::DW, R4, R2, 8).into());
            f.code.push(alu64_reg(Alu::Xor, R4, R1).into());
            f.code.push(stx(Size::DW, R2, R4, 8).into());
            f.code.push(mov64_imm(R0, 0).into());
            f.code.push(jmp_imm(Jmp::Jle, R1, 2, 1).into());
            f.code.push(mov64_imm(R0, 1).into());
            f.code.push(exit().into());
            return f.code;
        }
        // Defined at entry: the context pointer and the first nargs-1 arguments.
        f.defined = 1 << 6 | 1 << 7;
        f.code.push(ldx(Size::DW, R6, R9, 0).into());
        f.code.push(ldx(Size::DW, R7, R9, 8).into());
        // A wrapper: compute in registers its arguments do not use, then call
        // a function with r1..r(nargs) exactly as this function received
        // them (it never reads its own r2.. itself; clang emits this for a
        // wrapper whose own work needs no argument register).
        let n = self.nargs[k].min(5);
        let fwd: Vec<usize> = (k + 1..self.nfuncs).filter(|&j| !self.callback[j] && self.nargs[j] <= n).collect();
        if k > 0 && n >= 2 && !fwd.is_empty() && self.rng.below(3) == 0 {
            let to = self.rng.pick(&fwd);
            f.code.push(ldx(Size::DW, R0, R9, 16).into());
            f.code.push(ldx(Size::DW, R8, R9, 24).into());
            f.code.push(alu64_reg(Alu::Mul, R0, R8).into());
            for r in n + 1..=5 {
                f.code.push(ldx(Size::DW, r, R9, 32 + 8 * r as i16).into());
                f.code.push(alu64_reg(Alu::Add, R0, r).into());
            }
            f.code.push(stx(Size::DW, R9, R0, 40).into());
            f.code.push(mov64_reg(R1, R9).into());
            f.code.push(I::Call(to));
            f.code.push(alu64_reg(Alu::Xor, R0, R6).into());
            f.code.push(alu64_reg(Alu::Xor, R0, R7).into());
            f.code.push(exit().into());
            return f.code;
        }
        if k > 0 {
            for r in 2..=self.nargs[k].min(5) {
                f.defined |= 1 << r;
            }
        }
        self.stmts(&mut f, 0, 6);
        let regs = Self::regs(f.defined);
        if f.defined & 1 == 0 {
            f.code.push(mov64_imm(R0, 0).into());
        }
        for r in regs {
            if r != 0 {
                f.code.push(alu64_reg(Alu::Xor, R0, r).into());
            }
        }
        f.code.push(exit().into());
        f.code
    }

    fn program(seed: u64) -> Vec<u64> {
        let mut g = Gen { rng: Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1), nfuncs: 0, callback: Vec::new(), nargs: Vec::new() };
        g.nfuncs = 2 + g.rng.below(4) as usize;
        for k in 0..g.nfuncs {
            g.callback.push(k > 0 && g.rng.below(4) == 0);
            g.nargs.push(1 + g.rng.below(5) as u8);
        }
        let funcs: Vec<Vec<I>> = (0..g.nfuncs).map(|k| g.function(k)).collect();
        // Drop the functions nothing refers to (the verifier rejects them).
        let mut live = vec![false; funcs.len()];
        live[0] = true;
        let mut work = vec![0usize];
        while let Some(k) = work.pop() {
            for i in &funcs[k] {
                if let I::Call(t) | I::LdFunc(_, t) = i {
                    if !live[*t] {
                        live[*t] = true;
                        work.push(*t);
                    }
                }
            }
        }
        let mut new_index = vec![usize::MAX; funcs.len()];
        let mut n = 0;
        for (k, &l) in live.iter().enumerate() {
            if l {
                new_index[k] = n;
                n += 1;
            }
        }
        let funcs: Vec<Vec<I>> = funcs
            .into_iter()
            .enumerate()
            .filter(|(k, _)| live[*k])
            .map(|(_, f)| {
                f.into_iter()
                    .map(|i| match i {
                        I::Call(t) => I::Call(new_index[t]),
                        I::LdFunc(d, t) => I::LdFunc(d, new_index[t]),
                        r => r,
                    })
                    .collect()
            })
            .collect();
        assemble(&funcs)
    }
}

fn body_has_call(code: &[I]) -> bool {
    code.iter().any(|i| matches!(i, I::Call(_)) || matches!(i, I::Raw(r) if BpfInsn::from_u64(*r).code == 0x85))
}

fn random_ctx(rng: &mut Rng) -> Input {
    let mut ctx = vec![0u8; 256];
    for b in ctx.iter_mut() {
        *b = (rng.next() >> 11) as u8;
    }
    Input { ctx, max_steps: 200_000, may_goto_limit: 1 + rng.below(6), ..Input::default() }
}

#[test]
fn random_programs_with_subprograms() {
    let seeds: u64 = std::env::var("SUBPROG_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(if cfg!(debug_assertions) { 150 } else { 2_000 });
    let (mut compiled, mut fallback, mut with_calls) = (0u32, 0u32, 0u32);
    let mut reasons: std::collections::BTreeMap<String, u32> = Default::default();
    for seed in 1..=seeds {
        let p = Gen::program(seed);
        let (starts, _) = functions(&p);
        if starts.len() > 1 {
            with_calls += 1;
        }
        if !epass_interp::uninit_reads(&p).is_empty() {
            panic!("seed {seed}: generator produced an uninitialized read\n{}", disasm(&p));
        }
        let mut irng = Rng(seed ^ 0xfeed_beef_dead_cafe);
        let inputs = [random_ctx(&mut irng), random_ctx(&mut irng), random_ctx(&mut irng)];
        for (popt, colors) in [("!stack_promote", 10u8), ("!stack_promote", 6), ("!stack_promote", 4), ("", 10), ("", 6), ("", 4)] {
            let out = match drive_with(&p, gopt(colors), popt, &[]) {
                Ok(o) => o,
                Err(e) => {
                    assert!(
                        matches!(e.kind, ErrorKind::NoStack | ErrorKind::Unsupported),
                        "seed {seed} colors {colors}: {e}\n{}",
                        disasm(&p)
                    );
                    fallback += 1;
                    *reasons.entry(e.to_string().split(" (at").next().unwrap().to_string()).or_insert(0u32) += 1;
                    continue;
                }
            };
            compiled += 1;
            check_structure(&format!("seed {seed} colors {colors}"), &p, &out);
            let bad = epass_interp::uninit_reads(&out.insns);
            assert!(bad.is_empty(), "seed {seed} colors {colors}: uninitialized reads {bad:?}\n{}", disasm(&out.insns));
            for input in &inputs {
                let (a, b) = (run(&p, input), run(&out.insns, input));
                if let Err(m) = cmp_for(popt, &a, &b) {
                    panic!("seed {seed} colors {colors} popt {popt:?}: {m}\noriginal:\n{}rewritten:\n{}", disasm(&p), disasm(&out.insns));
                }
            }
        }
    }
    eprintln!("random subprograms: {seeds} programs ({with_calls} with calls), {compiled} compiles, {fallback} clean fallbacks {reasons:?}");
    assert!(compiled > fallback * 4, "too many fallbacks: {fallback} vs {compiled}");
}

/// `SEED=n COLORS=c cargo test --release -p epass-std --test subprog debug_seed -- --ignored --nocapture`
#[test]
#[ignore]
fn debug_seed() {
    let seed: u64 = std::env::var("SEED").unwrap().parse().unwrap();
    let colors: u8 = std::env::var("COLORS").map(|c| c.parse().unwrap()).unwrap_or(10);
    let p = Gen::program(seed);
    let out = drive(&p, colors).unwrap();
    let (os, _) = functions(&p);
    let mut irng = Rng(seed ^ 0xfeed_beef_dead_cafe);
    for n in 0..3 {
        let input = random_ctx(&mut irng);
        let (a, b) = (run(&p, &input), run(&out.insns, &input));
        eprintln!("input {n}: orig {:?} new {:?}", a.outcome, b.outcome);
        for k in 1..os.len() {
            let oend = if k + 1 < os.len() { os[k + 1] } else { p.len() };
            let nend = if k + 1 < out.starts.len() { out.starts[k + 1] as usize } else { out.insns.len() };
            let fa = run(&p[os[k]..oend], &input);
            let fb = run(&out.insns[out.starts[k] as usize..nend], &input);
            eprintln!("  function {k}: orig {:?} new {:?}", fa.outcome, fb.outcome);
        }
    }
}

/// Write the demo programs as epasstool dump files:
/// `DEMO_DIR=dir cargo test --release -p epass-std --test subprog write_demo_dumps -- --ignored`.
#[test]
#[ignore]
fn write_demo_dumps() {
    let dir = std::env::var("DEMO_DIR").unwrap();
    for (name, p) in [
        ("simple_call", simple_call()),
        ("bpf_loop_callback", bpf_loop_program(4, 2)),
        ("may_goto_loop", may_goto_loop()),
        ("call_chain8", chain(8, 64)),
    ] {
        let text: String = p.iter().map(|x| format!("{x}\n")).collect::<String>() + "\n";
        std::fs::write(format!("{dir}/{name}.txt"), text).unwrap();
    }
}

// ------------------------------------------------- registers a function forwards

/// `g` forwards r2 and r3 to `h` without reading them (clang emits exactly
/// that for a wrapper whose own work needs no argument register); `g`'s own
/// temporaries must not take r2/r3. Before the fix the output of `g` at four
/// registers computed its products in r2/r3, and `h` returned 44 instead of 23.
fn forwarding_program(ptr: bool) -> Vec<u64> {
    let main = if ptr {
        // r3 is a pointer to the caller's frame, r2 a scalar
        func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R2, R6, 8),
            st(Size::DW, R10, -8, 5),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, -8),
            I::Call(1),
            ldx(Size::DW, R1, R10, -8),
            alu64_reg(Alu::Add, R0, R1),
            exit(),
        ]
    } else {
        func![mov64_reg(R6, R1), ldx(Size::DW, R2, R6, 8), ldx(Size::DW, R3, R6, 16), I::Call(1), exit()]
    };
    let h = if ptr {
        func![ldx(Size::DW, R0, R3, 0), alu64_imm(Alu::Mul, R0, 7), alu64_reg(Alu::Add, R0, R2), stx(Size::DW, R3, R0, 0), exit()]
    } else {
        func![mov64_reg(R0, R3), alu64_imm(Alu::Mul, R0, 7), alu64_reg(Alu::Add, R0, R2), exit()]
    };
    assemble(&[
        main,
        func![
            ldx(Size::DW, R4, R1, 0),
            ldx(Size::DW, R5, R1, 24),
            ldx(Size::DW, R0, R1, 32),
            alu64_reg(Alu::Mul, R4, R5),
            alu64_reg(Alu::Add, R4, R0),
            stx(Size::DW, R1, R4, 40),
            I::Call(2),
            exit(),
        ],
        h,
    ])
}

#[test]
fn a_function_keeps_the_registers_it_forwards_to_a_callee() {
    check_equal("forwarding", &forwarding_program(false), &some_inputs());
    for colors in [10u8, 6, 4] {
        match drive(&forwarding_program(true), colors) {
            Ok(out) => {
                for input in some_inputs() {
                    compare(&run(&forwarding_program(true), &input), &run(&out.insns, &input)).unwrap();
                }
            }
            Err(e) => assert_eq!(e.kind, ErrorKind::NoStack, "{e}"),
        }
    }
}

/// `g` hands its incoming r2 to a kfunc without touching it. Without the
/// kfunc's prototype ePass cannot know that r2 is an argument: it refuses
/// rather than let `g`'s temporaries take r2. With the prototype (2
/// arguments, both checked by the verifier) r2 is a parameter of `g` and
/// arrives intact.
#[test]
fn a_register_forwarded_to_a_kfunc_is_kept_or_refused() {
    use epass_core::facts::{Facts, RetClass, Sig};
    struct Kf;
    impl Facts for Kf {
        fn kfunc(&self, btf_id: i32, _fd: i16) -> Option<Sig> {
            (btf_id == 7777).then_some(Sig { nargs: 2, optional_from: 2, ret: RetClass::Scalar })
        }
        fn allow_unknown_calls(&self) -> bool {
            true
        }
    }
    let p = assemble(&[
        func![mov64_reg(R6, R1), ldx(Size::DW, R2, R6, 8), I::Call(1), alu64_imm(Alu::Add, R0, 1), exit()],
        func![
            ldx(Size::DW, R4, R1, 0),
            ldx(Size::DW, R5, R1, 24),
            ldx(Size::DW, R0, R1, 32),
            alu64_reg(Alu::Mul, R4, R5),
            alu64_reg(Alu::Add, R4, R0),
            stx(Size::DW, R1, R4, 40),
            BpfInsn::new(0x85, 0, 2, 0, 7777).to_u64(),
            exit(),
        ],
    ]);
    let e = drive(&p, 4).err().expect("refused without the prototype");
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
    assert!(e.to_string().contains("unknown signature"), "{e}");
    let mut inputs = some_inputs();
    for i in &mut inputs {
        i.kfuncs.insert(7777, epass_interp::Kfunc::Args { n: 2 });
    }
    for colors in [10u8, 6, 4] {
        let host = StdHost::new();
        let heap = Heap::new(&host, 1 << 30);
        let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
        let policy = Policy::permissive(&heap);
        let pipeline = Pipeline::build(&policy, "", &heap).unwrap();
        let ins = insns(&p);
        let req = Request { input: DInput::Bytecode(&ins), gopt: gopt(colors), popt: "", requested: true, func_starts: &[] };
        let o = driver::compile(&ctx, &Kf, &policy, &pipeline, &req).unwrap_or_else(|e| panic!("colors {colors}: {e}"));
        let out: Vec<u64> = o.insns.iter().map(|i| i.to_u64()).collect();
        for input in &inputs {
            let (a, b) = (run(&p, input), run(&out, input));
            assert!(matches!(a.outcome, epass_interp::Outcome::Exit(_)), "{:?}", a.outcome);
            compare(&a, &b).unwrap_or_else(|m| panic!("colors {colors}: {m}\n{}", disasm(&out)));
        }
    }
}

/// The only call of `f` follows a libbpf poison call (a CO-RE relocation
/// that failed on this kernel, in code the verifier proves dead): the lifter
/// drops that code, and with it the last reference to `f`. The program
/// compiles and `f` is left out (falling back with "a subprogram lost its
/// last reference" lost two `memleak` programs on Linux 6.1; keeping a bare
/// function reference broke a global `f` and every kernel before 5.13).
#[test]
fn a_function_called_only_after_a_poison_call_is_left_out() {
    let p = assemble(&[
        func![
            mov64_imm(R0, 0),
            mov64_imm(R2, 0),
            jmp_imm(Jmp::Jeq, R2, 0, 2),
            call(0xbad2310),
            I::Call(1),
            exit(),
        ],
        func![mov64_imm(R0, 1), exit()],
    ]);
    let out = drive(&p, 10).unwrap_or_else(|e| panic!("{e}"));
    check_structure("poisoned_reference", &p, &out);
    assert_eq!(count(&out.insns, |i| i.code == 0x18 && i.src == 4) + count(&out.insns, |i| i.code == 0x85 && i.src == 1), 0, "{}", disasm(&out.insns));
    assert_eq!(out.starts, vec![0]);
    for input in some_inputs() {
        compare(&run(&p, &input), &run(&out.insns, &input)).unwrap();
    }
}

/// A callback whose only reference sits in a branch that folds: the
/// `bpf_loop` call and the `ld_imm64` of the callback vanish together, and
/// the callback is left out.
#[test]
fn a_callback_referenced_only_in_a_folded_branch_is_left_out() {
    let p = assemble(&[
        func![
            st(Size::DW, R10, -8, 7),
            mov64_imm(R1, 0),
            jmp_imm(Jmp::Jeq, R1, 0, 7),
            mov64_imm(R1, 3),
            I::LdFunc(R2, 1),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, -8),
            mov64_imm(R4, 0),
            call(181),
            ldx(Size::DW, R0, R10, -8),
            exit(),
        ],
        func![ldx(Size::DW, R3, R2, 0), alu64_reg(Alu::Add, R3, R1), stx(Size::DW, R2, R3, 0), mov64_imm(R0, 0), exit()],
    ]);
    check_equal("folded_callback", &p, &some_inputs());
    let out = drive(&p, 10).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.starts, vec![0], "{}", disasm(&out.insns));
    assert_eq!(count(&out.insns, |i| i.code == 0x18 && i.src == 4), 0);
    // Without constant folding the callback stays, referenced as before.
    let out = drive_with(&p, gopt(10), "!const_prop", &[]).unwrap();
    check_structure("kept_callback", &p, &out);
    assert_eq!(out.starts.len(), 2);
    assert_eq!(count(&out.insns, |i| i.code == 0x18 && i.src == 4), 1);
}

/// Two functions lose their last reference in the same branch, and a third
/// is called only by one of them: all three are left out; the function the
/// live code calls stays, and so do the offsets of its slots.
#[test]
fn every_function_that_loses_its_last_reference_is_left_out() {
    let p = assemble(&[
        func![
            mov64_reg(R6, R1),
            mov64_imm(R1, 0),
            jmp_imm(Jmp::Jeq, R1, 0, 2),
            I::Call(1),
            I::Call(3),
            ldx(Size::DW, R1, R6, 0),
            I::Call(4),
            exit(),
        ],
        func![I::Call(2), alu64_imm(Alu::Add, R0, 1), exit()],
        func![mov64_imm(R0, 7), exit()],
        func![mov64_imm(R0, 9), exit()],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Mul, R0, 3), exit()],
    ]);
    check_equal("two_lost", &p, &some_inputs());
    let out = drive(&p, 10).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.starts.len(), 2, "{}", disasm(&out.insns));
    let (os, _) = edges_of(&p);
    assert_eq!(out.offsets[os[4]], out.starts[1], "the live callee's start maps to its new start");
    for (k, &s) in os.iter().enumerate().take(4).skip(1) {
        assert_eq!(out.offsets[s] as usize, out.insns.len(), "function {k} is left out");
    }
    assert_eq!(count(&out.insns, |i| i.code == 0x18 && i.src == 4), 0);
    assert_eq!(count(&out.insns, |i| i.code == 0x85 && i.src == 1), 1);
}

/// `main` loses its call of `g`, but `f`, which `main` still calls, calls
/// `g` too: `g` stays, and nothing is added to `main` (a function reference
/// there would be a new edge, and one the kernel refuses for a global `g`).
#[test]
fn a_function_still_called_from_another_function_stays() {
    let p = assemble(&[
        func![
            mov64_reg(R6, R1),
            mov64_imm(R1, 0),
            jmp_imm(Jmp::Jeq, R1, 0, 1),
            I::Call(2),
            ldx(Size::DW, R1, R6, 0),
            I::Call(1),
            exit(),
        ],
        func![alu64_imm(Alu::Add, R1, 1), I::Call(2), alu64_imm(Alu::Mul, R0, 2), exit()],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Add, R0, 10), exit()],
    ]);
    check_equal("still_called", &p, &some_inputs());
    let out = drive(&p, 10).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.starts.len(), 3, "{}", disasm(&out.insns));
    let (_, ne) = edges_of(&out.insns);
    assert_eq!(ne, vec![(0, 1, false), (1, 2, false)], "{}", disasm(&out.insns));
}

/// The kernel's view of the linkage: ePass does not know which functions
/// are global, so whatever it emits must load for both. The poisoned and
/// the folded call of `f`, with `f` static and global, on kernels with and
/// without function references: the original's structure is accepted in
/// all four cases, and so must the output's be.
#[test]
fn a_lost_reference_loads_for_a_static_and_a_global_callee_on_every_kernel() {
    let poisoned = assemble(&[
        func![mov64_imm(R0, 0), mov64_imm(R2, 0), jmp_imm(Jmp::Jeq, R2, 0, 2), call(0xbad2310), I::Call(1), exit()],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Mul, R0, 3), exit()],
    ]);
    let folded = assemble(&[
        func![mov64_imm(R1, 0), jmp_imm(Jmp::Jne, R1, 0, 2), mov64_imm(R0, 3), exit(), I::Call(1), exit()],
        func![mov64_reg(R0, R1), alu64_imm(Alu::Mul, R0, 3), exit()],
    ]);
    for (name, p) in [("poisoned", &poisoned), ("folded", &folded)] {
        for popt in ["", "!stack_promote"] {
            let out = drive_with(p, gopt(10), popt, &[]).unwrap_or_else(|e| panic!("{name}: {e}"));
            let (os, _) = edges_of(p);
            for global in [false, true] {
                let recs: Vec<FuncRec> = os.iter().enumerate().map(|(k, &off)| FuncRec { off, global: k > 0 && global, root: false }).collect();
                let out_recs = remap_records(&recs, &out.offsets, out.insns.len());
                for knows in [true, false] {
                    kernel_structure(p, &recs, knows).unwrap_or_else(|e| panic!("{name}: the original: {e}"));
                    kernel_structure(&out.insns, &out_recs, knows).unwrap_or_else(|e| {
                        panic!("{name} (popt {popt:?}, global {global}, function references known {knows}): {e}\n{}", disasm(&out.insns))
                    });
                }
            }
            for input in some_inputs() {
                compare(&run(p, &input), &run(&out.insns, &input)).unwrap();
            }
        }
    }
}

/// `g(ctx, a, b)` prints `b` with `bpf_printk("%d", ...)`: r3 is already in
/// place, so clang passes it untouched as the first optional argument of
/// `trace_printk`. That read is not checked by the verifier, so r3 is not a
/// parameter of `g`; rather than let `g`'s temporaries take r3 (the printed
/// value would change), the program is refused.
#[test]
fn a_register_forwarded_to_an_optional_helper_argument_is_refused() {
    let p = assemble(&[
        func![mov64_reg(R6, R1), ldx(Size::DW, R3, R6, 8), I::Call(1), exit()],
        func![
            ldx(Size::DW, R4, R1, 0),
            alu64_imm(Alu::Mul, R4, 3),
            stx(Size::DW, R1, R4, 40),
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            st(Size::DW, R10, -8, 0x6425),
            mov64_imm(R2, 8),
            call(6),
            exit(),
        ],
    ]);
    let e = drive(&p, 4).err().expect("refused");
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
    assert!(e.to_string().contains("optional argument"), "{e}");
}

/// A libbpf poison call (`call 0xbad2310`: a CO-RE relocation that failed,
/// in code the verifier proves dead) in a subprogram passes nothing: the
/// incoming registers that reach it are not forwarded anywhere, and the
/// program compiles (bcc `runqlat` and 23 other 6.12 programs were refused
/// for this by a first version of the forwarding rule).
#[test]
fn a_poison_call_forwards_nothing() {
    let p = assemble(&[
        func![mov64_reg(R6, R1), ldx(Size::DW, R2, R6, 8), I::Call(1), exit()],
        func![
            mov64_imm(R0, 0),
            mov64_imm(R3, 0),
            jmp_imm(Jmp::Jeq, R3, 0, 1),
            call(0xbad2310),
            alu64_reg(Alu::Add, R0, R1),
            exit(),
        ],
    ]);
    let out = drive(&p, 10).unwrap_or_else(|e| panic!("{e}"));
    for input in some_inputs() {
        compare(&run(&p, &input), &run(&out.insns, &input)).unwrap();
    }
}

// ------------------------------------------------- calls to functions that return nothing

/// Reads of r0 in the main function of `out` where r0 may be the result of a
/// call to output function `void_fn` (which never sets r0): the verifier says
/// `R0 !read_ok` there.
fn r0_reads_after_a_call_to(out: &Out, void_fn: usize) -> Vec<usize> {
    let p: Vec<BpfInsn> = out.insns.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let end = out.starts.get(1).map_or(p.len(), |&e| e as usize);
    let target = out.starts[void_fn] as i64;
    let mut unset = vec![false; end + 1];
    let mut bad = Vec::new();
    let mut work: Vec<(usize, bool)> = vec![(0, false)];
    let mut seen = std::collections::HashSet::new();
    while let Some((pc, u)) = work.pop() {
        if pc >= end || !seen.insert((pc, u)) {
            continue;
        }
        unset[pc] |= u;
        let i = p[pc];
        let (class, op, x) = (i.code & 7, i.code & 0xf0, i.code & 8 != 0);
        let reads0 = match class {
            4 | 7 => (i.dst == 0 && op != 0xb0) || (x && i.src == 0),
            1 => i.src == 0,
            2 => i.dst == 0,
            3 => i.dst == 0 || i.src == 0,
            5 | 6 => match op {
                // `exit` with r0 unset is what a program that returns
                // nothing does: the original did the same there.
                0x90 => false,
                0x80 | 0x00 => false,               // call, ja
                _ => i.dst == 0 || (x && i.src == 0),
            },
            _ => false,
        };
        if u && reads0 {
            bad.push(pc);
        }
        let writes0 = (matches!(class, 0 | 1 | 4 | 7) && i.dst == 0) || (class == 5 && op == 0x80);
        let after = if class == 5 && op == 0x80 && i.src == 1 {
            pc as i64 + 1 + i.imm as i64 == target
        } else if writes0 {
            false
        } else {
            u
        };
        let next = if class == 0 { pc + 2 } else { pc + 1 };
        match (class, op) {
            (5, 0x90) => {}
            (5, 0x00) => work.push(((pc as i64 + 1 + i.off as i64) as usize, after)),
            (6, 0x00) => work.push(((pc as i64 + 1 + i.imm as i64) as usize, after)),
            (5 | 6, 0x80) => work.push((next, after)),
            (5 | 6, _) => {
                work.push((next, after));
                work.push(((pc as i64 + 1 + i.off as i64) as usize, after));
            }
            _ => work.push((next, after)),
        }
    }
    bad
}

/// A static function that returns nothing leaves r0 not initialised in its
/// caller (the verifier hands back the callee's r0). A program that returns
/// nothing itself (a void struct_ops hook) may then exit with r0 unset; the
/// output must not read r0 on that path either (a phi copy at a shared exit
/// whose register the allocator gives to other values in between).
#[test]
fn r0_after_a_call_to_a_function_that_returns_nothing_is_not_read() {
    let p = assemble(&[
        func![
            ldx(Size::DW, R6, R1, 0),
            ldx(Size::DW, R7, R1, 8),
            ldx(Size::DW, R8, R1, 16),
            jmp_imm(Jmp::Jeq, R6, 0, 2),
            I::Call(1),
            ja(1),
            mov64_imm(R0, 5),
            // join: r0 is the void call's (unset) or 5, returned below
            mov64_reg(R1, R7),
            alu64_reg(Alu::Mul, R1, R8),
            alu64_reg(Alu::Add, R1, R6),
            mov64_reg(R2, R1),
            alu64_imm(Alu::Rsh, R2, 3),
            alu64_reg(Alu::Xor, R2, R7),
            stx(Size::DW, R10, R2, -8),
            stx(Size::DW, R10, R1, -16),
            jmp_imm(Jmp::Jeq, R7, 0, 1),
            exit(),
            ldx(Size::DW, R3, R10, -8),
            stx(Size::DW, R10, R3, -24),
            exit(),
        ],
        func![mov64_imm(R2, 3), exit()],
    ]);
    for colors in [10u8, 6, 4] {
        for popt in ["!stack_promote", ""] {
            let out = drive_with(&p, gopt(colors), popt, &[]).unwrap_or_else(|e| panic!("{e}"));
            let bad = r0_reads_after_a_call_to(&out, 1);
            assert!(bad.is_empty(), "colors {colors} popt {popt:?}: r0 read at {bad:?} after the call\n{}", disasm(&out.insns));
            // r0 is only defined (5) on the path that does not call the function
            for w in [[0u64, 7, 9], [0, 0, 3]] {
                let input = ctx_input(&w);
                let (a, b) = (run(&p, &input), run(&out.insns, &input));
                assert_eq!(a.r0(), b.r0(), "colors {colors} popt {popt:?}");
            }
        }
    }
}
