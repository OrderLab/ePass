//! `lower_throw` releases what a function holds where it throws (open-coded
//! iterators, ringbuf dynptrs, the spin lock, RCU sections) and refuses what
//! it cannot release (socket references, `KF_ACQUIRE` references).
//!
//! The `.epir` tests check the shape of the throw path; the bytecode tests
//! compile a `bpf_for`-style loop with a counted inner loop under
//! `loop_counter` and run original and output in the reference interpreter,
//! whose `bpf_iter_num_*` models report the iterators still open at exit
//! (what the verifier rejects as "Unreleased reference"). What the
//! interpreter cannot model: the verifier's own view of the throw path (its
//! iterator states, the lock and section checks); that is checked by loading
//! the output in a kernel.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Request};
use epass_core::facts::{DefaultFacts, Facts, Isa, KfuncId, KfuncRole, RetClass, Sig};
use epass_core::ir::parse::parse;
use epass_core::ir::print::print;
use epass_core::ir::verify::verify;
use epass_core::mem::FVec;
use epass_core::pm::{Options, PassCx, Pipeline, Policy};
use epass_core::{Ctx, ErrorKind, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{compare, run, Event, Input, Kfunc};
use epass_std::StdHost;

const NEW: i32 = 100;
const NEXT: i32 = 101;
const DESTROY: i32 = 102;
const RCU_LOCK: i32 = 110;
const RCU_UNLOCK: i32 = 111;
const ACQUIRE: i32 = 120;
const RELEASE: i32 = 121;

/// Prototypes of the test kfuncs, and (when `roles`) their roles, as the
/// loader's hook gives them.
struct IterFacts {
    roles: bool,
}

impl Facts for IterFacts {
    fn helper(&self, id: i32) -> Option<Sig> {
        DefaultFacts::default().helper(id)
    }
    fn kfunc(&self, btf_id: i32, _fd: i16) -> Option<Sig> {
        let (nargs, ret) = match btf_id {
            NEW => (3, RetClass::Scalar),
            NEXT => (1, RetClass::Ptr),
            DESTROY | RELEASE => (1, RetClass::Void),
            RCU_LOCK | RCU_UNLOCK => (0, RetClass::Void),
            ACQUIRE => (1, RetClass::Ptr),
            _ => return None,
        };
        Some(Sig { nargs, optional_from: nargs, ret })
    }
    fn kfunc_role(&self, btf_id: i32, fd_idx: i16) -> Option<Option<KfuncRole>> {
        if !self.roles {
            return None;
        }
        let id = |btf_id| KfuncId { btf_id, fd_idx };
        Some(match btf_id {
            NEW => Some(KfuncRole::IterNew { destroy: id(DESTROY) }),
            NEXT => Some(KfuncRole::IterNext),
            DESTROY => Some(KfuncRole::IterDestroy),
            RCU_LOCK => Some(KfuncRole::SectionBegin { end: id(RCU_UNLOCK) }),
            RCU_UNLOCK => Some(KfuncRole::SectionEnd),
            ACQUIRE => Some(KfuncRole::Acquire),
            RELEASE => Some(KfuncRole::Release),
            _ => None,
        })
    }
    fn allow_unknown_calls(&self) -> bool {
        true
    }
    fn isa(&self) -> Isa {
        Isa::V4
    }
}

const FACTS: IterFacts = IterFacts { roles: true };

/// Parse, run `lower_throw` with `facts`, verify, print (or the pass's error).
fn lower(src: &str, facts: &dyn Facts) -> Result<String, epass_core::Error> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 26);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 14, ..Limits::USERSPACE }, Level::Debug).unwrap();
    let mut f = parse(src, &heap, &ctx).unwrap();
    verify(&f, &ctx, false).unwrap();
    let opts = Options { throw_ret: 77, ..Options::default() };
    let cx = PassCx { ctx: &ctx, facts, opts: &opts, starts: &[] };
    (epass_core::pm::find("lower_throw").unwrap().run)(&mut f, &cx, None)?;
    verify(&f, &ctx, false).unwrap_or_else(|e| panic!("lower_throw produced invalid IR: {e}"));
    let mut s = String::new();
    print(&mut s, &f).unwrap();
    Ok(s)
}

/// The instructions of block `b` in printed IR, up to the next label.
fn block<'a>(text: &'a str, b: &str) -> Vec<&'a str> {
    let label = |l: &str| !l.starts_with(' ') && l.contains(':');
    let mut lines = text.lines().skip_while(|l| !(label(l) && l.split(':').next() == Some(b)));
    lines.next();
    lines.take_while(|l| !label(l) && *l != "}").map(str::trim).collect()
}

/// `bpf_for(i, 0, %arg2)` over the iterator at fp-8, with a throw in its body.
const LOOP: &str = "func main {
bb0:
  %0 = add.64 %fp, -8
  %1 = call kfunc#100:0(%0, 0, %arg2)
  br bb1
bb1:
  %2 = add.64 %fp, -8
  %3 = call kfunc#101:0(%2)
  condbr.64.eq %3, 0, bb4, bb2
bb2:
  %4 = load.u32 [%3+0]
  condbr.64.ugt %4, 5, bb3, bb1
bb3:
  throw
bb4:
  %5 = add.64 %fp, -8
  %6 = call kfunc#102:0(%5)
  ret 0
}";

#[test]
fn a_throw_in_an_iterator_loop_destroys_the_iterator() {
    let t = lower(LOOP, &FACTS).unwrap();
    let b3 = block(&t, "bb3");
    assert_eq!(b3.len(), 3, "{t}");
    assert!(b3[0].ends_with("add.64 %fp, -8") && b3[1].contains("call kfunc#102:0(") && b3[2] == "ret 77", "{t}");
    // Without the role fact ePass cannot know: the old lowering, unchanged.
    let plain = lower(LOOP, &IterFacts { roles: false }).unwrap();
    assert_eq!(block(&plain, "bb3"), ["ret 77"], "{plain}");
    assert_eq!(plain, lower(LOOP, &DefaultFacts::default()).unwrap());
}

#[test]
fn nested_iterators_are_destroyed_innermost_first() {
    let src = "func main {
bb0:
  %0 = add.64 %fp, -8
  %1 = call kfunc#100:0(%0, 0, %arg2)
  %2 = add.64 %fp, -16
  %3 = call kfunc#100:0(%2, 0, 2)
  condbr.64.ugt %arg2, 5, bb1, bb2
bb1:
  throw
bb2:
  %4 = add.64 %fp, -16
  %5 = call kfunc#102:0(%4)
  %6 = add.64 %fp, -8
  %7 = call kfunc#102:0(%6)
  ret 0
}";
    let t = lower(src, &FACTS).unwrap();
    let b1 = block(&t, "bb1");
    assert_eq!(b1.len(), 5, "{t}");
    assert!(b1[0].ends_with("%fp, -16") && b1[2].ends_with("%fp, -8") && b1[4] == "ret 77", "{t}");
}

#[test]
fn a_shared_trap_gets_the_releases_of_each_incoming_edge() {
    // Two loops one after the other (the second reuses the slot), both
    // jumping to the one trap, as `loop_counter` builds it.
    let src = "func main {
bb0:
  %0 = add.64 %fp, -8
  %1 = call kfunc#100:0(%0, 0, %arg2)
  br bb1
bb1:
  %2 = call kfunc#101:0(%0)
  condbr.64.eq %2, 0, bb2, bb5
bb5:
  condbr.64.ugt %arg3, 5, bb9, bb1
bb2:
  %3 = call kfunc#102:0(%0)
  %4 = add.64 %fp, -8
  %5 = call kfunc#100:0(%4, 0, %arg2)
  br bb3
bb3:
  %6 = call kfunc#101:0(%4)
  condbr.64.eq %6, 0, bb4, bb6
bb6:
  condbr.64.ugt %arg3, 6, bb9, bb3
bb4:
  %7 = call kfunc#102:0(%4)
  condbr.64.ugt %arg3, 7, bb9, bb8
bb8:
  ret 0
bb9:
  throw
}";
    let t = lower(src, &FACTS).unwrap();
    // (The printer numbers blocks in order: the trap is bb8 now.) The trap
    // keeps its edge from bb6 (after both loops: nothing held); each loop's
    // latch gets a trap of its own that destroys that loop's iterator.
    assert_eq!(block(&t, "bb8"), ["ret 77"], "{t}");
    assert!(t.contains("bb8: ; preds bb6\n"), "{t}");
    for (b, from) in [("bb9", "bb2"), ("bb10", "bb5")] {
        let e = block(&t, b);
        assert!(e.len() == 3 && e[0].ends_with("add.64 %fp, -8") && e[1].contains("call kfunc#102:0(") && e[2] == "ret 77", "{b}\n{t}");
        assert!(t.contains(&format!("{b}: ; preds {from}\n")), "{b}\n{t}");
    }
    assert_eq!(t.matches("call kfunc#102:0(").count(), 4, "{t}");
}

#[test]
fn an_iterator_the_caller_passed_in_is_not_destroyed() {
    let src = "func main {
bb0:
  %0 = add.64 %arg1, 0
  %1 = call kfunc#101:0(%0)
  condbr.64.eq %1, 0, bb1, bb2
bb1:
  ret 0
bb2:
  throw
}";
    let t = lower(src, &FACTS).unwrap();
    assert_eq!(block(&t, "bb2"), ["ret 77"], "{t}");
}

#[test]
fn dynptr_spin_lock_and_rcu_section_are_released() {
    let src = "func main {
bb0:
  %0 = ldsym.map_fd 3
  %1 = add.64 %fp, -16
  %2 = call helper#198(%0, 8, 0, %1)
  %3 = call kfunc#110:0()
  %4 = ldsym.map_value_fd 4
  %5 = call helper#93(%4)
  condbr.64.ugt %arg2, 5, bb1, bb2
bb1:
  throw
bb2:
  %6 = call helper#94(%4)
  %7 = call kfunc#111:0()
  %8 = call helper#200(%1, 0)
  ret 0
}";
    let t = lower(src, &FACTS).unwrap();
    let b1 = block(&t, "bb1");
    assert_eq!(b1.len(), 5, "{t}");
    assert!(b1[0].contains("call helper#94(%4)"), "{t}");
    assert!(b1[1].contains("call kfunc#111:0()"), "{t}");
    assert!(b1[2].ends_with("add.64 %fp, -16") && b1[3].contains("call helper#200(") && b1[3].ends_with(", 0)"), "{t}");
    assert_eq!(b1[4], "ret 77", "{t}");
}

#[test]
fn a_throw_holding_a_reference_is_refused_except_on_its_null_edge() {
    let held = "func main {
bb0:
  %0 = call helper#84(%arg1, %arg2, 12, 0, 0)
  condbr.64.eq %0, 0, bb1, bb2
bb1:
  ret 0
bb2:
  condbr.64.ugt %arg3, 5, bb3, bb4
bb3:
  throw
bb4:
  %1 = call helper#86(%0)
  ret 0
}";
    let e = lower(held, &FACTS).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert!(e.msg.contains("socket reference"), "{e}");
    // The null edge of the lookup does not hold it; after the release nothing is held.
    let null = "func main {
bb0:
  %0 = call helper#84(%arg1, %arg2, 12, 0, 0)
  condbr.64.eq %0, 0, bb1, bb2
bb1:
  throw
bb2:
  %1 = call helper#86(%0)
  condbr.64.ugt %arg3, 5, bb3, bb4
bb3:
  throw
bb4:
  ret 0
}";
    let t = lower(null, &FACTS).unwrap();
    assert_eq!(block(&t, "bb1"), ["ret 77"], "{t}");
    assert_eq!(block(&t, "bb3"), ["ret 77"], "{t}");
    // A kfunc reference (KF_ACQUIRE) likewise; passing it to any call ends it.
    let kf = "func main {
bb0:
  %0 = call kfunc#120:0(%arg1)
  condbr.64.ugt %arg3, 5, bb1, bb2
bb1:
  throw
bb2:
  %1 = call kfunc#121:0(%0)
  ret 0
}";
    let e = lower(kf, &FACTS).unwrap_err();
    assert!(e.msg.contains("KF_ACQUIRE"), "{e}");
}

#[test]
fn an_iterator_open_on_some_paths_only_is_refused() {
    let src = "func main {
bb0:
  %0 = add.64 %fp, -8
  condbr.64.eq %arg2, 0, bb1, bb2
bb1:
  %1 = call kfunc#100:0(%0, 0, 4)
  br bb2
bb2:
  condbr.64.ugt %arg3, 5, bb3, bb4
bb3:
  throw
bb4:
  ret 0
}";
    let e = lower(src, &FACTS).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert!(e.msg.contains("some paths only"), "{e}");
}

// ------------------------------------------------------- bytecode + interpreter

fn kcall(id: i32) -> u64 {
    BpfInsn { code: 0x85, dst: 0, src: 2, off: 0, imm: id }.to_u64()
}

/// `sum = 1; bpf_for(i, 0, ctx.u32[0]) { for (j = 0; j < ctx.u32[1]; j++) sum = sum * 31 + j; } return sum & 0xffff`
/// over the iterator at fp-8; `twice` repeats the loop on the same slot.
fn iter_loop(twice: bool) -> Vec<u64> {
    let mut v = vec![ldx(Size::W, R6, R1, 0), ldx(Size::W, R7, R1, 4), mov64_imm(R8, 1)];
    for _ in 0..if twice { 2 } else { 1 } {
        v.extend([
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            mov64_imm(R2, 0),
            mov64_reg(R3, R6),
            kcall(NEW),
            // head
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            kcall(NEXT),
            jmp_imm(Jmp::Jeq, R0, 0, 7),
            mov64_imm(R9, 0),
            jmp_reg(Jmp::Jge, R9, R7, 4),
            alu64_imm(Alu::Mul, R8, 31),
            alu64_reg(Alu::Add, R8, R9),
            alu64_imm(Alu::Add, R9, 1),
            ja(-5),
            ja(-11),
            // done
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            kcall(DESTROY),
        ]);
    }
    v.extend([mov64_reg(R0, R8), alu64_imm(Alu::And, R0, 0xffff), exit()]);
    v
}

fn compile(p: &[u64], popt: &str, facts: &dyn Facts) -> Vec<u64> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
    let policy = Policy::permissive(&heap);
    let pipeline = Pipeline::build(&policy, popt, &heap).unwrap();
    let ins: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let gopt = Gopt { throw_ret: 77, check: true, verify_each: true, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&ins), gopt, popt, requested: true, func_starts: &[] };
    let o = driver::compile(&ctx, facts, &policy, &pipeline, &req).unwrap_or_else(|e| panic!("compile '{popt}': {e}"));
    o.insns.iter().map(|i| i.to_u64()).collect()
}

fn input(outer: u32, inner: u32) -> Input {
    let mut i = Input::default();
    i.ctx[..4].copy_from_slice(&outer.to_le_bytes());
    i.ctx[4..8].copy_from_slice(&inner.to_le_bytes());
    for (id, k) in [(NEW, Kfunc::IterNumNew), (NEXT, Kfunc::IterNumNext), (DESTROY, Kfunc::IterNumDestroy)] {
        i.kfuncs.insert(id, k);
    }
    i
}

#[test]
fn loop_counter_in_an_iterator_loop_ends_with_the_iterator_destroyed() {
    for twice in [false, true] {
        let p = iter_loop(twice);
        for popt in ["loop_counter(40)", "loop_counter(40),!phi,!const_prop"] {
            let out = compile(&p, popt, &FACTS);
            let base = compile(&p, popt, &IterFacts { roles: false });
            for (outer, inner) in [(0, 0), (1, 1), (2, 3), (3, 1), (1, 9)] {
                let i = input(outer, inner);
                let (a, b) = (run(&p, &i), run(&out, &i));
                assert!(a.open_iters.is_empty() && b.open_iters.is_empty());
                compare(&a, &b).unwrap_or_else(|m| panic!("twice={twice} {popt} ({outer},{inner}) within the budget: {m}"));
            }
            for (outer, inner) in [(1, 50), (8, 8), (100, 1)] {
                let i = input(outer, inner);
                let b = run(&out, &i);
                assert_eq!(b.r0(), Some(77), "twice={twice} {popt} ({outer},{inner}) exceeds the budget");
                assert!(b.open_iters.is_empty(), "twice={twice} {popt} ({outer},{inner}): the throw path leaves {:x?} open", b.open_iters);
                // Without the role fact the iterator leaks on the throw path:
                // the program the verifier rejects with "Unreleased reference".
                let c = run(&base, &i);
                assert_eq!(c.r0(), Some(77));
                assert_eq!(c.open_iters.len(), 1, "twice={twice} {popt} ({outer},{inner})");
            }
        }
    }
}

#[test]
fn programs_without_a_held_resource_compile_as_before() {
    // The same loop without the iterator: the role facts change nothing.
    let mut p = vec![ldx(Size::W, R7, R1, 4), mov64_imm(R8, 1), mov64_imm(R9, 0)];
    p.extend([jmp_reg(Jmp::Jge, R9, R7, 4), alu64_imm(Alu::Mul, R8, 31), alu64_reg(Alu::Add, R8, R9), alu64_imm(Alu::Add, R9, 1), ja(-5)]);
    p.extend([mov64_reg(R0, R8), exit()]);
    for popt in ["", "loop_counter(5)"] {
        assert_eq!(compile(&p, popt, &FACTS), compile(&p, popt, &IterFacts { roles: false }), "{popt}");
        assert_eq!(compile(&p, popt, &FACTS), compile(&p, popt, &DefaultFacts::default()), "{popt}");
    }
}

#[test]
fn a_trap_shared_with_the_null_edge_of_a_reservation_keeps_that_edge_unreleased() {
    // `res = reserve(); if (!res) throw; bpf_for(...) { if (..) throw; } destroy; submit(res)`
    let src = "func main {
bb0:
  %0 = ldsym.map_fd 3
  %1 = call helper#131(%0, 16, 0)
  condbr.64.eq %1, 0, bb9, bb1
bb1:
  %2 = add.64 %fp, -8
  %3 = call kfunc#100:0(%2, 0, %arg2)
  br bb2
bb2:
  %4 = call kfunc#101:0(%2)
  condbr.64.eq %4, 0, bb4, bb3
bb3:
  condbr.64.ugt %arg3, 5, bb9, bb2
bb4:
  %5 = call kfunc#102:0(%2)
  %6 = call helper#132(%1, 0)
  ret 0
bb9:
  throw
}";
    let t = lower(src, &FACTS).unwrap();
    // the null edge: nothing to release (the reservation failed, no iterator yet)
    assert_eq!(block(&t, "bb5"), ["ret 77"], "{t}");
    assert!(t.contains("bb5: ; preds bb0\n"), "{t}");
    // the loop's edge: the iterator, then the reservation
    let e = block(&t, "bb6");
    assert!(t.contains("bb6: ; preds bb3\n"), "{t}");
    assert!(e.len() == 4 && e[1].contains("call kfunc#102:0(") && e[2].contains("call helper#133(%1, 0)") && e[3] == "ret 77", "{t}");
}

// ---------------------------------------------- ringbuf reservations and their NULL test

/// One reservation and a division on the path where it failed: `div_by_zero`
/// puts a throw there, which held nothing, but `lower_throw` discarded the
/// NULL record (`bpf_ringbuf_discard(0, 0)`, which the verifier rejects).
const NULL_DISCARD: &str = "; epir v2
func main {
bb0:
  %0 = ldsym.map_fd 3
  %1 = call helper#131(%0, 8, 0)
  condbr.64.eq %1, 0, bb1, bb2
bb1:
  %2 = load.u32 [%arg1+0]
  %3 = udiv.32 7, %2
  ret %3
bb2:
  %4 = call helper#132(%1, 0)
  ret 0
}";

/// Two reservations; with `div_by_zero(mod=1)` one trap is reached from the
/// path where the second failed and from the path where both are live.
const NULL_DISCARD_SHARED: &str = "; epir v2
func main {
bb0:
  %0 = ldsym.map_fd 3
  %1 = call helper#131(%0, 16, 0)
  condbr.64.eq %1, 0, bb1, bb2
bb1:
  ret 0
bb2:
  %5 = call helper#131(%0, 8, 0)
  condbr.64.eq %5, 0, bb3, bb4
bb3:
  %6 = load.u32 [%arg1+4]
  %7 = umod.32 7, %6
  %8 = call helper#133(%1, 0)
  ret %7
bb4:
  %2 = load.u32 [%arg1+0]
  %3 = udiv.64 100, %2
  store.u64 [%1+0], %3
  %4 = call helper#132(%1, 0)
  %9 = call helper#132(%5, 0)
  ret 0
}";

/// A division before the reservation and one while it is live: `div_by_zero`
/// gives both one trap, which held nothing from the first and the record
/// from the second (and lost it on that path).
const RESERVED_ON_ONE_EDGE: &str = "; epir v2
func main {
bb0:
  %5 = load.u32 [%arg1+8]
  %6 = udiv.32 9, %5
  %0 = ldsym.map_fd 3
  %1 = call helper#131(%0, 16, 0)
  condbr.64.eq %1, 0, bb1, bb2
bb1:
  ret %6
bb2:
  %2 = load.u32 [%arg1+0]
  %3 = udiv.32 100, %2
  store.u64 [%1+0], %3
  %4 = call helper#132(%1, 0)
  ret 0
}";

/// Run the pipeline of `popt` on `.epir` text, as `epasstool read -P`
/// (throw_ret 77), verify, print.
fn passes(src: &str, popt: &str) -> Result<String, epass_core::Error> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 26);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 14, ..Limits::USERSPACE }, Level::Debug).unwrap();
    let mut f = parse(src, &heap, &ctx).unwrap();
    verify(&f, &ctx, false).unwrap();
    let policy = Policy::permissive(&heap);
    let pipeline = Pipeline::build(&policy, popt, &heap).unwrap();
    let opts = Options { throw_ret: 77, verify_each: true, ..Options::default() };
    pipeline.run(&mut f, &PassCx { ctx: &ctx, facts: &FACTS, opts: &opts, starts: &[] })?;
    verify(&f, &ctx, false).unwrap_or_else(|e| panic!("'{popt}' produced invalid IR: {e}"));
    let mut s = String::new();
    print(&mut s, &f).unwrap();
    Ok(s)
}

/// Compile `.epir` text with `popt` (throw_ret 77) to bytecode.
fn compile_epir(src: &str, popt: &str) -> Vec<u64> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
    let f = parse(src, &heap, &ctx).unwrap();
    let mut blob = FVec::new(&heap);
    epass_core::bin::encode(&f, &mut blob).unwrap();
    let policy = Policy::permissive(&heap);
    let pipeline = Pipeline::build(&policy, popt, &heap).unwrap();
    let gopt = Gopt { throw_ret: 77, check: true, verify_each: true, ..Gopt::default() };
    let req = Request { input: DInput::Ir(blob.as_slice()), gopt, popt, requested: true, func_starts: &[] };
    let o = driver::compile(&ctx, &FACTS, &policy, &pipeline, &req).unwrap_or_else(|e| panic!("compile '{popt}': {e}"));
    o.insns.iter().map(|i| i.to_u64()).collect()
}

#[test]
fn a_throw_where_the_reservation_failed_discards_nothing() {
    let t = passes(NULL_DISCARD, "div_by_zero").unwrap();
    // The division's trap (bb3, on the NULL side of the test) only returns.
    assert!(t.contains("bb3: ; preds bb1\n"), "{t}");
    assert_eq!(block(&t, "bb3"), ["ret 77"], "{t}");
    assert!(!t.contains("helper#133"), "{t}");
}

#[test]
fn a_trap_where_a_failed_and_a_live_reservation_meet_discards_under_a_null_test() {
    let t = passes(NULL_DISCARD_SHARED, "div_by_zero(mod=1)").unwrap();
    // The trap bb5 is reached from bb4 (both records live) and from bb3 (the
    // second reservation failed): the first record is discarded, the second
    // only when it is not NULL.
    assert!(t.contains("bb5: ; preds bb4 bb3\n"), "{t}");
    let trap = block(&t, "bb5");
    assert!(trap.len() == 2 && trap[0].ends_with("call helper#133(%1, 0)") && trap[1] == "condbr.64.eq %2, 0, bb9, bb8", "{t}");
    let rel = block(&t, "bb8");
    assert!(rel.len() == 2 && rel[0].ends_with("call helper#133(%2, 0)") && rel[1] == "br bb9", "{t}");
    assert_eq!(block(&t, "bb9"), ["ret 77"], "{t}");
    // With bb7's own discard of the first record: three discards in all.
    assert_eq!(t.matches("call helper#133(").count(), 3, "{t}");
}

#[test]
fn a_trap_shared_with_a_path_before_the_reservation_gets_a_copy_for_the_other() {
    let t = passes(RESERVED_ON_ONE_EDGE, "div_by_zero").unwrap();
    // The trap keeps the edge from before the reservation; the edge from the
    // live record's division gets a trap of its own that discards it.
    assert!(t.contains("bb3: ; preds bb0\n"), "{t}");
    assert_eq!(block(&t, "bb3"), ["ret 77"], "{t}");
    assert!(t.contains("bb6: ; preds bb2\n"), "{t}");
    let e = block(&t, "bb6");
    assert!(e.len() == 2 && e[0].ends_with("call helper#133(%4, 0)") && e[1] == "ret 77", "{t}");
}

#[test]
fn a_reservation_not_yet_tested_or_tested_on_some_paths_is_discarded_under_a_null_test() {
    // Throws before the NULL test (bb1), on the non-NULL side of a `!=` test
    // (bb5, printed as bb4) and on its NULL side (bb7).
    let src = "func main {
bb0:
  %0 = ldsym.map_fd 3
  %1 = call helper#131(%0, 8, 0)
  condbr.64.ugt %arg2, 5, bb1, bb2
bb1:
  throw
bb2:
  condbr.64.ne %1, 0, bb3, bb4
bb3:
  condbr.64.ugt %arg3, 5, bb5, bb6
bb5:
  throw
bb6:
  %2 = call helper#132(%1, 0)
  ret 0
bb4:
  condbr.64.ugt %arg3, 6, bb7, bb8
bb7:
  throw
bb8:
  ret 1
}";
    let t = lower(src, &FACTS).unwrap();
    let b1 = block(&t, "bb1");
    assert_eq!(b1, ["condbr.64.eq %1, 0, bb10, bb9"], "{t}");
    let rel = block(&t, "bb9");
    assert!(rel.len() == 2 && rel[0].ends_with("call helper#133(%1, 0)") && rel[1] == "br bb10", "{t}");
    assert_eq!(block(&t, "bb10"), ["ret 77"], "{t}");
    assert!(t.contains("bb4: ; preds bb3\n"), "{t}");
    let b4 = block(&t, "bb4");
    assert!(b4.len() == 2 && b4[0].ends_with("call helper#133(%1, 0)") && b4[1] == "ret 77", "{t}");
    assert!(t.contains("bb7: ; preds bb6\n"), "{t}");
    assert_eq!(block(&t, "bb7"), ["ret 77"], "{t}");
    // The NULL and the non-NULL outcome merge before the throw.
    let merged = "func main {
bb0:
  %0 = ldsym.map_fd 3
  %1 = call helper#131(%0, 8, 0)
  condbr.64.eq %1, 0, bb2, bb1
bb1:
  store.u64 [%1+0], 1
  br bb2
bb2:
  condbr.64.ugt %arg2, 5, bb3, bb4
bb3:
  throw
bb4:
  condbr.64.eq %1, 0, bb5, bb6
bb5:
  ret 0
bb6:
  %2 = call helper#132(%1, 0)
  ret 0
}";
    let t = lower(merged, &FACTS).unwrap();
    assert_eq!(block(&t, "bb3"), ["condbr.64.eq %1, 0, bb8, bb7"], "{t}");
    assert!(block(&t, "bb7")[0].ends_with("call helper#133(%1, 0)"), "{t}");
    assert_eq!(block(&t, "bb8"), ["ret 77"], "{t}");
}

#[test]
fn a_throw_where_a_reservation_is_given_back_on_some_paths_only_is_refused() {
    // Submitted on the path through bb3, still live through bb4: no one
    // release is right at the throw, whose block is reached only from bb5.
    let src = "func main {
bb0:
  %0 = ldsym.map_fd 3
  %1 = call helper#131(%0, 8, 0)
  condbr.64.eq %1, 0, bb1, bb2
bb1:
  ret 0
bb2:
  condbr.64.eq %arg2, 0, bb3, bb4
bb3:
  %2 = call helper#132(%1, 0)
  br bb5
bb4:
  br bb5
bb5:
  condbr.64.ugt %arg3, 5, bb6, bb7
bb6:
  throw
bb7:
  condbr.64.eq %arg2, 0, bb8, bb9
bb8:
  ret 0
bb9:
  %3 = call helper#133(%1, 0)
  ret 0
}";
    let e = lower(src, &FACTS).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert!(e.msg.contains("ringbuf reservation is held on some paths only"), "{e}");
}

#[test]
fn a_reference_is_not_held_where_its_null_edge_dominates() {
    // A throw further down the NULL path of a socket lookup holds nothing.
    let null = "func main {
bb0:
  %0 = call helper#84(%arg1, %arg2, 12, 0, 0)
  condbr.64.eq %0, 0, bb1, bb2
bb1:
  condbr.64.ugt %arg3, 5, bb3, bb4
bb3:
  throw
bb4:
  ret 0
bb2:
  %1 = call helper#86(%0)
  ret 0
}";
    let t = lower(null, &FACTS).unwrap();
    assert!(t.contains("bb2: ; preds bb1\n"), "{t}");
    assert_eq!(block(&t, "bb2"), ["ret 77"], "{t}");
    // Where the NULL and the non-NULL outcome merge, the socket may be held:
    // still refused.
    let merged = "func main {
bb0:
  %0 = call helper#84(%arg1, %arg2, 12, 0, 0)
  condbr.64.eq %0, 0, bb2, bb1
bb1:
  %1 = load.u32 [%0+0]
  br bb2
bb2:
  condbr.64.ugt %arg3, 5, bb3, bb4
bb3:
  throw
bb4:
  condbr.64.eq %0, 0, bb5, bb6
bb5:
  ret 0
bb6:
  %2 = call helper#86(%0)
  ret 0
}";
    let e = lower(merged, &FACTS).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
    assert!(e.msg.contains("socket reference"), "{e}");
}

/// The runs of `out` never discard a NULL record and end with every record
/// given back.
fn no_null_discard_no_leak(out: &[u64], i: &Input, what: &str) -> epass_interp::RunResult {
    let r = run(out, i);
    for ev in &r.events {
        if let Event::Call { id: 133, args } = ev {
            assert_ne!(args[0], 0, "{what}: bpf_ringbuf_discard of a NULL record");
        }
    }
    assert!(r.open_records.is_empty(), "{what}: records {:x?} still reserved at exit", r.open_records);
    r
}

fn ring_input(ring: Option<u64>, ctx: [u32; 3]) -> Input {
    let mut i = Input { ringbuf_size: ring, ..Input::default() };
    for (k, v) in ctx.iter().enumerate() {
        i.ctx[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
    }
    i
}

fn discards(r: &epass_interp::RunResult) -> usize {
    r.events.iter().filter(|e| matches!(e, Event::Call { id: 133, .. })).count()
}

#[test]
fn the_reservation_reproducers_release_exactly_the_live_records_on_every_path() {
    // One record: a ring of 8 bytes cannot hold it (NULL path), no limit can.
    let orig = compile_epir(NULL_DISCARD, "");
    let out = compile_epir(NULL_DISCARD, "div_by_zero");
    for ring in [None, Some(8)] {
        for d in [0u32, 3] {
            let i = ring_input(ring, [d, 0, 0]);
            let (a, b) = (run(&orig, &i), no_null_discard_no_leak(&out, &i, &format!("one record, ring {ring:?}, d={d}")));
            if ring.is_some() && d == 0 {
                // The division on the NULL path stops the program.
                assert_eq!(b.r0(), Some(77));
                assert_eq!(discards(&b), 0);
            } else {
                compare(&a, &b).unwrap_or_else(|m| panic!("one record, ring {ring:?}, d={d}: {m}"));
            }
        }
    }
    // Two records of 24 and 16 bytes: a 40-byte ring holds the first only
    // (24 + 16 > 39), a 16-byte one neither.
    let orig = compile_epir(NULL_DISCARD_SHARED, "");
    let out = compile_epir(NULL_DISCARD_SHARED, "div_by_zero(mod=1)");
    for ring in [None, Some(40), Some(16)] {
        for (div, m) in [(0u32, 0u32), (0, 5), (4, 0), (4, 5)] {
            let i = ring_input(ring, [div, m, 0]);
            let what = format!("two records, ring {ring:?}, div={div} mod={m}");
            let (a, b) = (run(&orig, &i), no_null_discard_no_leak(&out, &i, &what));
            let live = match ring {
                None => 2,
                Some(40) => 1,
                _ => 0,
            };
            let stops = (live == 2 && div == 0) || (live == 1 && m == 0);
            if stops {
                assert_eq!(b.r0(), Some(77), "{what}");
                assert_eq!(discards(&b), live, "{what}");
            } else {
                compare(&a, &b).unwrap_or_else(|e| panic!("{what}: {e}"));
            }
        }
    }
    // A trap reached before the reservation and while it is live.
    let orig = compile_epir(RESERVED_ON_ONE_EDGE, "");
    let out = compile_epir(RESERVED_ON_ONE_EDGE, "div_by_zero");
    for ring in [None, Some(8)] {
        for (first, second) in [(0u32, 0u32), (0, 2), (3, 0), (3, 2)] {
            let i = ring_input(ring, [second, 0, first]);
            let what = format!("before and while, ring {ring:?}, first={first} second={second}");
            let (a, b) = (run(&orig, &i), no_null_discard_no_leak(&out, &i, &what));
            let live = ring.is_none() && first != 0;
            if first == 0 || (live && second == 0) {
                assert_eq!(b.r0(), Some(77), "{what}");
                assert_eq!(discards(&b), usize::from(live), "{what}");
            } else {
                compare(&a, &b).unwrap_or_else(|e| panic!("{what}: {e}"));
            }
        }
    }
}
