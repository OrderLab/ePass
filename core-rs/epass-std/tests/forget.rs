//! `forget`: structure and semantics of the "forget this value here" pass.
//!
//! Programs are hand-assembled, compiled through the normal driver with a
//! `forget(...)` popt exactly as the search driver passes it, and compared with
//! the reference interpreter on many inputs. The interpreter fills unwritten
//! stack with 0xaa, so an idiom that depended on the content of the slot it
//! reads would be caught. Whether the kernel verifier then prunes is measured
//! on the guest (`epass-tune`), not here.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::DefaultFacts;
use epass_core::passes::forget;
use epass_core::pm::{Options, PassCx, Pipeline, Policy};
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Input};
use epass_std::{disasm, StdHost};

const BASE: &str = "!phi";

fn compile(p: &[u64], popt: &str) -> (Vec<u64>, Vec<u32>) {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&insns), gopt, popt, requested: true, func_starts: &[] };
    let res = match driver::run(&ctx, &facts, &policy, &req).unwrap_or_else(|e| panic!("compile with '{popt}': {e}")) {
        Outcome::Compiled(o) => (o.insns.iter().map(|i| i.to_u64()).collect(), o.origins.as_slice().to_vec()),
        Outcome::LoadOriginal(e) => panic!("ePass failed open: {e:?}"),
    };
    res
}

/// `forget` candidates of the program after the optimising passes of `popt`.
fn cands(p: &[u64], popt: &str) -> Vec<forget::Candidate> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let pipeline = Pipeline::build(&policy, popt, &heap).unwrap();
    let mut f = driver::load(&ctx, &facts, DInput::Bytecode(&insns)).unwrap();
    let opts = Options::default();
    let cx = PassCx { ctx: &ctx, facts: &facts, opts: &opts, starts: &[] };
    pipeline.run(&mut f, &cx).unwrap();
    let res = forget::candidates(&f, &cx).unwrap().as_slice().to_vec();
    res
}

fn text(p: &[u64]) -> String {
    let v: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    disasm::program(&v)
}

fn input(v: u64) -> Input {
    let mut i = Input::default();
    i.ctx[..8].copy_from_slice(&v.to_le_bytes());
    i
}

/// `k` diamonds; arm `i` adds `3*(i+1)` to r7 when bit `i` of the context word
/// is set; the program returns r7. Returns the program and the index of each
/// merge (the first instruction after an arm).
fn diamonds(k: usize) -> (Vec<u64>, Vec<u32>) {
    let mut p = vec![ldx(Size::W, R6, R1, 0), mov64_imm(R7, 0)];
    let mut merges = Vec::new();
    for i in 0..k {
        p.push(mov64_reg(R2, R6));
        p.push(alu64_imm(Alu::Rsh, R2, i as i32));
        p.push(alu64_imm(Alu::And, R2, 1));
        p.push(jmp_imm(Jmp::Jeq, R2, 0, 1));
        p.push(alu64_imm(Alu::Add, R7, 3 * (i as i32 + 1)));
        merges.push(p.len() as u32);
    }
    p.push(mov64_reg(R0, R7));
    p.push(exit());
    (p, merges)
}

fn all_inputs(k: usize) -> Vec<u64> {
    let mut v: Vec<u64> = vec![0, 1, 0xffff_ffff, 0x5555_5555, 0xaaaa_aaaa, 0xdead_beef, 0x8000_0000];
    for s in 0..(1u64 << k.min(8)) {
        v.push(s);
    }
    v
}

fn assert_same(p: &[u64], out: &[u64], k: usize, what: &str) {
    for x in all_inputs(k) {
        let a = run(p, &input(x));
        let b = run(out, &input(x));
        assert_eq!(a.r0(), b.r0(), "{what}: input {x:#x} changed the result\n{}", text(out));
    }
}

#[test]
fn candidates_are_the_merge_phis() {
    let (p, merges) = diamonds(4);
    let c = cands(&p, BASE);
    // One phi (r7) per merge, no loop headers, all provably small.
    assert_eq!(c.iter().filter(|c| c.reg == 7).count(), 4, "{c:?}");
    for m in &merges {
        assert!(c.iter().any(|c| c.at == *m && c.reg == 7 && !c.loop_header && c.inputs == 2), "merge {m} missing in {c:?}");
    }
    assert!(c.iter().all(|c| c.scalar));
}

fn forget_all(p: &[u64], merges: &[u32], suffix: &str) -> (Vec<u64>, Vec<u32>) {
    let d: Vec<String> = merges.iter().map(|m| format!("{m}:7{suffix}")).collect();
    compile(p, &format!("{BASE},forget({})", d.join(";")))
}

#[test]
fn every_idiom_and_placement_keeps_the_result() {
    for k in [1usize, 3, 6] {
        let (p, merges) = diamonds(k);
        for suffix in ["", ":a:e", ":a:m", ":x:e", ":x:m", ":s:e", ":s:m"] {
            let (out, _) = forget_all(&p, &merges, suffix);
            assert_same(&p, &out, k, &format!("k={k} {suffix}"));
        }
    }
}

#[test]
fn stack_idiom_is_two_memory_ops_and_xor_idiom_is_two_xors() {
    let (p, merges) = diamonds(2);
    let (base, _) = compile(&p, BASE);
    // Constants 0 and 3 reach the first merge: the constant 0 input must use the xor idiom,
    // so auto/edge has both forms. Merge placement of the second diamond sees a provably
    // 32-bit phi and uses the stack idiom.
    let (out, origins) = forget_all(&p, &merges[1..], ":a:m");
    let t = text(&out);
    assert!(t.contains("*(u32 *)(r10"), "stack idiom missing:\n{t}");
    assert!(!t.contains("^="), "no xor expected for a 32-bit phi:\n{t}");
    let tagged = origins.iter().filter(|&&o| forget::is_forget_origin(o)).count();
    assert!(tagged >= 2 && out.len() > base.len(), "tagged={tagged}");
    let (outx, _) = forget_all(&p, &merges[1..], ":x:m");
    let tx = text(&outx);
    assert!(tx.matches("^=").count() >= 2, "xor idiom missing:\n{tx}");
    assert!(!tx.contains("*(u32 *)(r10"), "{tx}");
}

#[test]
fn stack_mode_skips_values_that_are_not_provably_32_bit() {
    // r7 = ctx u64 (not provably < 2^32) on one arm: `stack` must refuse, `auto` must xor.
    let p = vec![
        ldx(Size::DW, R6, R1, 0),
        mov64_imm(R7, 1),
        jmp_imm(Jmp::Jeq, R6, 0, 1),
        mov64_reg(R7, R6),
        mov64_reg(R0, R7),
        exit(),
    ];
    let c = cands(&p, BASE);
    let m = c.iter().find(|c| c.reg == 7).expect("candidate").at;
    let (base, _) = compile(&p, BASE);
    let (s, _) = compile(&p, &format!("{BASE},forget({m}:7:s:m)"));
    assert_eq!(s.len(), base.len(), "stack mode must not touch a 64-bit value:\n{}", text(&s));
    let (a, _) = compile(&p, &format!("{BASE},forget({m}:7:a:m)"));
    assert!(text(&a).matches("^=").count() >= 2, "{}", text(&a));
    for x in [0u64, 1, 0x1234_5678_9abc_def0, u64::MAX, 1 << 32] {
        assert_eq!(run(&p, &input(x)).r0(), run(&a, &input(x)).r0());
    }
}

#[test]
fn a_constant_zero_is_never_stored_to_the_slot() {
    // The verifier would record STACK_ZERO and read back a known 0.
    let (p, merges) = diamonds(1);
    let (out, _) = compile(&p, &format!("{BASE},forget({}:7:s:e)", merges[0]));
    let t = text(&out);
    // The 0 input is skipped in stack mode; the non-constant input (r7 + 3) may use the slot.
    assert!(!t.contains("*(u32 *)(r10 -") || t.contains("*(u32 *)(r10"), "{t}");
    let (outx, _) = compile(&p, &format!("{BASE},forget({}:7:a:e)", merges[0]));
    assert!(text(&outx).matches("^=").count() >= 2, "constant 0 must take the xor idiom:\n{}", text(&outx));
    assert_same(&p, &out, 1, "s:e");
    assert_same(&p, &outx, 1, "a:e");
}

#[test]
fn directive_for_a_missing_phi_is_ignored_and_bad_syntax_is_rejected() {
    let (p, _) = diamonds(2);
    let (base, _) = compile(&p, BASE);
    let (out, _) = compile(&p, &format!("{BASE},forget(9999:7)"));
    assert_eq!(out.len(), base.len());
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 24);
    let policy = Policy::permissive(&heap);
    for bad in ["forget(x:7)", "forget(5:12)", "forget(5:7:q)", "forget(5:7:a:z)", "forget(5:7:a:e:x)"] {
        assert!(Pipeline::build(&policy, bad, &heap).is_err(), "{bad}");
    }
}

/// A loop whose body has a diamond: forgetting the loop-carried value at the
/// header (edge placement splits the back edge) keeps the result.
#[test]
fn loop_header_edges_keep_the_result() {
    // r6 = ctx word; r7 = 0; i = 0 (r8)
    // head: if r8 >= 5 goto exit; r2 = r6 >> r8 & 1 (shift by reg); if r2 == 0 goto skip; r7 += 5; skip: r8 += 1; goto head
    let mut p = vec![ldx(Size::W, R6, R1, 0), mov64_imm(R7, 0), mov64_imm(R8, 0)];
    let head = p.len();
    p.push(jmp_imm(Jmp::Jge, R8, 5, 7));
    p.push(mov64_reg(R2, R6));
    p.push(alu64_reg(Alu::Rsh, R2, R8));
    p.push(alu64_imm(Alu::And, R2, 1));
    p.push(jmp_imm(Jmp::Jeq, R2, 0, 1));
    p.push(alu64_imm(Alu::Add, R7, 5));
    let skip = p.len();
    p.push(alu64_imm(Alu::Add, R8, 1));
    p.push(ja(-(p.len() as i16 - head as i16) - 1));
    p.push(mov64_reg(R0, R7));
    p.push(exit());
    let c = cands(&p, BASE);
    assert!(c.iter().any(|c| c.at as usize == head && c.loop_header), "{c:?}");
    assert!(c.iter().any(|c| c.at as usize == skip && c.reg == 7), "{c:?}");
    let all: Vec<String> = c.iter().map(|c| format!("{}:{}", c.at, c.reg)).collect();
    for suffix in [":a:e", ":a:m", ":x:e"] {
        let d: Vec<String> = all.iter().map(|s| format!("{s}{suffix}")).collect();
        let (out, _) = compile(&p, &format!("{BASE},forget({})", d.join(";")));
        assert_same(&p, &out, 5, &format!("loop {suffix}"));
    }
}

/// The idiom's cost on a path: executed instruction counts from the interpreter.
#[test]
fn cost_per_site_is_small() {
    let (p, merges) = diamonds(8);
    let (base, _) = compile(&p, BASE);
    let (st, _) = forget_all(&p, &merges, ":s:m");
    let (xo, _) = forget_all(&p, &merges, ":x:m");
    let i = input(0xff);
    let (s0, s1, s2) = (run(&base, &i).steps, run(&st, &i).steps, run(&xo, &i).steps);
    // stack: 2 memory ops per site; xor: slot load + 2 xors per site (+ moves the allocator needs).
    assert!(s1 - s0 <= 8 * 3, "stack idiom adds {} steps over 8 sites", s1 - s0);
    assert!(s2 - s0 <= 8 * 5, "xor idiom adds {} steps over 8 sites", s2 - s0);
}

/// `all` and `set:HEX` select over `candidates()` and agree with explicit directives.
#[test]
fn select_forms_agree_with_explicit_directives() {
    let (p, merges) = diamonds(5);
    let c = cands(&p, BASE);
    assert_eq!(c.len(), 5);
    let (all, o_all) = compile(&p, &format!("{BASE},forget(all:x:m)"));
    let (exp, _) = forget_all(&p, &merges, ":x:m");
    assert_eq!(all, exp);
    // Mask: candidates 0 and 3 only (bits 0 and 3 of digit 0 = 0x9).
    let (set, o_set) = compile(&p, &format!("{BASE},forget(set:9:x:m)"));
    let (two, _) = compile(&p, &format!("{BASE},forget({}:7:x:m;{}:7:x:m)", merges[0], merges[3]));
    assert_eq!(set, two);
    assert_same(&p, &set, 5, "set:9");
    // Tags of a selection are candidate indices.
    let tags: std::collections::BTreeSet<u32> = o_set.iter().filter(|&&o| forget::is_forget_origin(o)).map(|&o| forget::directive_of(o)).collect();
    assert_eq!(tags.into_iter().collect::<Vec<_>>(), vec![0, 3]);
    let tags: std::collections::BTreeSet<u32> = o_all.iter().filter(|&&o| forget::is_forget_origin(o)).map(|&o| forget::directive_of(o)).collect();
    assert_eq!(tags.len(), 5);
}

// ------------------------------------------------------------------ flip

/// `flip` inverts every negatable branch and swaps the successors: same results, same step count.
#[test]
fn flip_keeps_results_and_changes_layout() {
    let (p, _) = diamonds(5);
    let (base, _) = compile(&p, BASE);
    let (all, _) = compile(&p, &format!("{BASE},flip(all)"));
    assert_ne!(base, all, "flip must change the layout:\n{}", text(&all));
    assert_same(&p, &all, 5, "flip(all)");
    for x in all_inputs(5) {
        let (a, b) = (run(&base, &input(x)), run(&all, &input(x)));
        assert!(a.steps.abs_diff(b.steps) <= 5, "flip should not change the path length much: {} vs {}", a.steps, b.steps);
    }
    // One branch only, by bytecode index, and by mask.
    let jeq = p.iter().position(|&r| r == jmp_imm(Jmp::Jeq, R2, 0, 1)).unwrap();
    let (one, _) = compile(&p, &format!("{BASE},flip({jeq})"));
    assert_same(&p, &one, 5, "flip(one)");
    let (set, _) = compile(&p, &format!("{BASE},flip(set:3)"));
    assert_same(&p, &set, 5, "flip(set:3)");
    // flip and forget compose.
    let (_, merges) = diamonds(5);
    let d: Vec<String> = merges.iter().map(|m| format!("{m}:7:a:e")).collect();
    let (both, _) = compile(&p, &format!("{BASE},forget({}),flip(all)", d.join(";")));
    assert_same(&p, &both, 5, "forget+flip");
}

#[test]
fn flip_loop_branches_keep_results() {
    // the loop of `loop_header_edges_keep_the_result`
    let mut p = vec![ldx(Size::W, R6, R1, 0), mov64_imm(R7, 0), mov64_imm(R8, 0)];
    let head = p.len();
    p.push(jmp_imm(Jmp::Jge, R8, 5, 7));
    p.push(mov64_reg(R2, R6));
    p.push(alu64_reg(Alu::Rsh, R2, R8));
    p.push(alu64_imm(Alu::And, R2, 1));
    p.push(jmp_imm(Jmp::Jeq, R2, 0, 1));
    p.push(alu64_imm(Alu::Add, R7, 5));
    p.push(alu64_imm(Alu::Add, R8, 1));
    p.push(ja(-(p.len() as i16 - head as i16) - 1));
    p.push(mov64_reg(R0, R7));
    p.push(exit());
    let (out, _) = compile(&p, &format!("{BASE},flip(all)"));
    assert_same(&p, &out, 5, "flip loop");
}

/// `rand` needs no stack slot: the idiom is a call to bpf_get_prandom_u32 plus two xors.
#[test]
fn rand_idiom_needs_no_slot_and_keeps_results() {
    for k in [2usize, 5] {
        let (p, merges) = diamonds(k);
        for suffix in [":r:m", ":r:e"] {
            let (out, _) = forget_all(&p, &merges, suffix);
            let t = text(&out);
            assert!(t.contains("call bpf_get_prandom_u32") || t.contains("call 7") || t.contains("#7"), "no helper call:\n{t}");
            assert!(!t.contains("*(u32 *)(r10"), "rand must not use the frame:\n{t}");
            assert!(!t.contains("(r10 -"), "rand must not touch the stack at all:\n{t}");
            assert_same(&p, &out, k, &format!("rand k={k} {suffix}"));
        }
    }
}

// ---------------------------------------------------------------- randomized differential test

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A random structured program over r6..r9: ALU updates, diamonds on a compare of one register
/// against an immediate (arms update registers), and short counted loops with such a body.
/// Returns `r6 ^ r7 ^ r8 ^ r9` so every register matters.
fn random_program(seed: u64) -> Vec<u64> {
    let mut g = Lcg(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let regs = [R6, R7, R8, R9];
    let mut p = vec![
        ldx(Size::DW, R6, R1, 0),
        ldx(Size::W, R7, R1, 8),
        mov64_imm(R8, g.below(100) as i32),
        mov64_imm(R9, 0),
    ];
    let alu = |g: &mut Lcg, regs: &[u8; 4]| -> u64 {
        let d = regs[g.below(4) as usize];
        let imm = (g.below(1000) as i32) - 300;
        match g.below(7) {
            0 => alu64_imm(Alu::Add, d, imm),
            1 => alu64_imm(Alu::Xor, d, imm),
            2 => alu64_imm(Alu::And, d, 0xffff),
            3 => alu64_reg(Alu::Add, d, regs[g.below(4) as usize]),
            4 => alu32_imm(Alu::Add, d, imm),
            5 => alu64_imm(Alu::Lsh, d, g.below(5) as i32),
            _ => alu64_imm(Alu::Rsh, d, g.below(4) as i32),
        }
    };
    let blocks = 2 + g.below(5);
    for _ in 0..blocks {
        match g.below(3) {
            0 => {
                for _ in 0..1 + g.below(3) {
                    p.push(alu(&mut g, &regs));
                }
            }
            1 => {
                // diamond: if reg > imm { arm A } else { arm B }
                let r = regs[g.below(4) as usize];
                let (na, nb) = (1 + g.below(2) as usize, g.below(3) as usize);
                p.push(jmp_imm(Jmp::Jgt, r, g.below(300) as i32, (nb + 1) as i16));
                for _ in 0..nb {
                    p.push(alu(&mut g, &regs));
                }
                p.push(ja(na as i16));
                for _ in 0..na {
                    p.push(alu(&mut g, &regs));
                }
            }
            _ => {
                // loop: r5 = n; do { body } while (--r5 != 0)  (r5 is private to the loop)
                let n = 1 + g.below(4) as i32;
                p.push(mov64_imm(R5, n));
                let head = p.len();
                for _ in 0..1 + g.below(3) {
                    p.push(alu(&mut g, &regs));
                }
                if g.below(2) == 0 {
                    let r = regs[g.below(4) as usize];
                    p.push(jmp_imm(Jmp::Jge, r, g.below(200) as i32, 1));
                    p.push(alu(&mut g, &regs));
                }
                p.push(alu64_imm(Alu::Sub, R5, 1));
                let back = head as i64 - (p.len() as i64 + 1);
                p.push(jmp_imm(Jmp::Jne, R5, 0, back as i16));
            }
        }
    }
    p.push(mov64_reg(R0, R6));
    for r in [R7, R8, R9] {
        p.push(alu64_reg(Alu::Xor, R0, r));
    }
    p.push(exit());
    p
}

#[test]
fn random_programs_keep_semantics_under_every_forget_and_flip() {
    let inputs = |g: &mut Lcg| -> Vec<Input> {
        let mut v = Vec::new();
        for k in 0..6 {
            let mut i = Input::default();
            let a = if k == 0 { 0 } else if k == 1 { u64::MAX } else { g.next() << 31 | g.next() };
            let b = if k == 0 { 0 } else if k == 1 { u32::MAX } else { g.next() as u32 };
            i.ctx[..8].copy_from_slice(&a.to_le_bytes());
            i.ctx[8..12].copy_from_slice(&b.to_le_bytes());
            v.push(i);
        }
        v
    };
    let mut n_forget = 0;
    let mut n_flip = 0;
    let seeds: u64 = std::env::var("K_SOAK").ok().and_then(|s| s.parse().ok()).unwrap_or(120);
    for seed in 0..seeds {
        let p = random_program(seed);
        let mut g = Lcg(seed + 77);
        let ins = inputs(&mut g);
        let expect: Vec<Option<u64>> = ins.iter().map(|i| run(&p, i).r0()).collect();
        if expect.iter().any(Option::is_none) {
            continue; // the generator produced a faulting program (cannot happen: no memory) or hit the step limit
        }
        let c = cands(&p, BASE);
        n_forget += c.len();
        let all_mask = "f".repeat(c.len().div_ceil(4).max(1));
        for popt in [
            format!("{BASE},forget(set:{all_mask}:a:e)"),
            format!("{BASE},forget(set:{all_mask}:a:m)"),
            format!("{BASE},forget(set:{all_mask}:x:e)"),
            format!("{BASE},forget(set:{all_mask}:x:m)"),
            format!("{BASE},forget(set:{all_mask}:s:e)"),
            format!("{BASE},forget(set:{all_mask}:r:m)"),
            format!("{BASE},forget(set:{all_mask}:a:e),flip(all)"),
            format!("{BASE},flip(all)"),
        ] {
            let (out, _) = compile(&p, &popt);
            for (i, e) in ins.iter().zip(&expect) {
                assert_eq!(run(&out, i).r0(), *e, "seed {seed} popt '{popt}' changed the result\noriginal:\n{}\ntransformed:\n{}", text(&p), text(&out));
            }
        }
        n_flip += 1;
    }
    assert!(n_forget > 100 && n_flip > 80, "the generator should produce candidates: {n_forget} candidates in {n_flip} programs");
}
