//! `pointer_check`: NULL checks of nullable pointers and bounds of stack and
//! map value accesses, by fixed facts (frame size, map value size).
//!
//! Each test compiles a hand-assembled program through the driver and runs
//! the original and the checked program in the reference interpreter:
//! inputs the original handles give the same result; inputs on which the
//! original faults (NULL, out of bounds) end in the guard (`throw_ret` = 0,
//! the cooperative and the independent guard) or stay inside the object
//! (`form=mask`).

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Fault, Input, MapDef, Outcome as RunOutcome};
use epass_std::{disasm, StdHost};

fn compile(p: &[u64], popt: &str) -> (Vec<u64>, String) {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Info).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&insns), gopt, popt, requested: true, func_starts: &[] };
    let out = driver::run(&ctx, &facts, &policy, &req).unwrap_or_else(|e| panic!("compile with '{popt}': {e}"));
    let code = match out {
        Outcome::Compiled(o) => o.insns.iter().map(|i| i.to_u64()).collect(),
        Outcome::LoadOriginal(e) => panic!("ePass failed open: {e:?}"),
    };
    let log = ctx.log.borrow();
    let (a, b) = log.parts();
    let text = format!("{}{}", String::from_utf8_lossy(a), String::from_utf8_lossy(b));
    (code, text)
}

fn text(p: &[u64]) -> String {
    let v: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    disasm::program(&v)
}

fn input(v: u32, creates: bool) -> Input {
    let mut i = Input::default();
    i.ctx[..4].copy_from_slice(&v.to_le_bytes());
    i.maps.insert(0, MapDef { key_size: 4, value_size: 64 });
    i.lookup_creates = creates;
    i
}

fn faults(p: &[u64], i: &Input) -> bool {
    matches!(run(p, i).outcome, RunOutcome::Fault(Fault::OutOfBounds { .. }))
}

/// `p = lookup(map0, &0); [no NULL check] p += ctx.u32[0] (when CHECK, after `if p == 0`); return *(u8 *)p`
fn lookup_then(check: bool, index: bool) -> Vec<u64> {
    let mut v = vec![mov64_reg(R6, R1), st(Size::W, R10, -4, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4)];
    v.extend(ld_map_fd(R1, 0));
    v.push(call(1));
    if check {
        v.push(jmp_imm(Jmp::Jne, R0, 0, 2));
        v.push(mov64_imm(R0, 7));
        v.push(exit());
    }
    if index {
        v.push(ldx(Size::W, R3, R6, 0));
        v.push(alu64_reg(Alu::Add, R0, R3));
    } else {
        v.push(alu64_imm(Alu::Add, R0, 4));
    }
    v.push(ldx(Size::B, R0, R0, 0));
    v.push(alu64_imm(Alu::Add, R0, 1));
    v.push(exit());
    v
}

#[test]
fn null_pointer_arithmetic_is_stopped() {
    let p = lookup_then(false, false);
    let (out, log) = compile(&p, "pointer_check(null)");
    assert!(log.contains("pointer_check: 1 NULL checks inserted (cooperative), 0 discharged"), "{log}");
    // present entry: unchanged
    assert_eq!(run(&p, &input(0, true)).r0(), Some(1));
    assert_eq!(run(&out, &input(0, true)).r0(), Some(1), "{}", text(&out));
    // missing entry: the original computes NULL + 4 and faults, the checked one throws
    assert!(faults(&p, &input(0, false)));
    assert_eq!(run(&out, &input(0, false)).r0(), Some(0), "{}", text(&out));
}

#[test]
fn a_dominating_null_check_discharges_the_check() {
    let p = lookup_then(true, false);
    let (base, _) = compile(&p, "");
    let (out, log) = compile(&p, "pointer_check(null)");
    assert!(log.contains("0 NULL checks inserted (cooperative), 1 discharged"), "{log}");
    assert_eq!(base, out);
}

#[test]
fn map_value_bounds_mask_keeps_the_access_inside_the_value() {
    let p = lookup_then(true, true);
    let (out, log) = compile(&p, "pointer_check(map;map=0:64;form=mask)");
    assert!(log.contains("1 bounds checks inserted (independent mask)"), "{log}");
    let t = text(&out);
    assert!(t.contains("s>>= 63"), "branch-free mask expected:\n{t}");
    for idx in [0u32, 5, 63] {
        assert_eq!(run(&p, &input(idx, true)).r0(), run(&out, &input(idx, true)).r0(), "in range {idx}\n{t}");
    }
    for idx in [64u32, 65, 1000, 0x7fff_ffff, 0xffff_ffff] {
        assert!(faults(&p, &input(idx, true)), "original faults at {idx}");
        let r = run(&out, &input(idx, true));
        // redirected to offset 0 of the value (zero-filled): 0 + 1
        assert_eq!(r.r0(), Some(1), "idx {idx}: {:?}\n{t}", r.outcome);
    }
}

#[test]
fn map_value_bounds_guards_throw() {
    let p = lookup_then(true, true);
    let (out, log) = compile(&p, "pointer_check(map;map=0:64)");
    assert!(log.contains("1 bounds checks inserted (cooperative)"), "{log}");
    let t = text(&out);
    for idx in [0u32, 63] {
        assert_eq!(run(&p, &input(idx, true)).r0(), run(&out, &input(idx, true)).r0(), "{t}");
    }
    for idx in [64u32, 1000, 0xffff_ffff] {
        assert_eq!(run(&out, &input(idx, true)).r0(), Some(0), "idx {idx}\n{t}");
    }
    // indep=1: the guard is on a copy the verifier forgot (the stack idiom of `forget`)
    let (out, log) = compile(&p, "pointer_check(map;map=0:64;indep=1)");
    assert!(log.contains("1 bounds checks inserted (independent)"), "{log}");
    for idx in [0u32, 63] {
        assert_eq!(run(&p, &input(idx, true)).r0(), run(&out, &input(idx, true)).r0());
    }
    for idx in [64u32, 1000, 0xffff_ffff] {
        assert_eq!(run(&out, &input(idx, true)).r0(), Some(0), "idx {idx}");
    }
    // unknown value size: no check
    let (_, log) = compile(&p, "pointer_check(map)");
    assert!(log.contains("1 map accesses of unknown value size"), "{log}");
}

#[test]
fn constant_map_offsets_are_decided_statically() {
    let mut p = lookup_then(true, false);
    let (_, log) = compile(&p, "pointer_check(map;map=0:64)");
    assert!(log.contains("0 bounds checks inserted (cooperative), 1 discharged"), "{log}");
    // byte 64 of a 64-byte value
    let k = p.iter().position(|&r| r == alu64_imm(Alu::Add, R0, 4)).unwrap();
    p[k] = alu64_imm(Alu::Add, R0, 64);
    let (out, log) = compile(&p, "pointer_check(map;map=0:64)");
    assert!(log.contains("1 always out of bounds"), "{log}");
    assert!(faults(&p, &input(0, true)));
    assert_eq!(run(&out, &input(0, true)).r0(), Some(0));
}

/// `r3 = r10 - 64 + ctx.u32[0] * 8; *(u64 *)r3 = 5; return *(u64 *)r3`
fn stack_index() -> Vec<u64> {
    vec![
        ldx(Size::W, R2, R1, 0),
        alu64_imm(Alu::Lsh, R2, 3),
        mov64_reg(R3, R10),
        alu64_imm(Alu::Add, R3, -64),
        alu64_reg(Alu::Add, R3, R2),
        st(Size::DW, R3, 0, 5),
        ldx(Size::DW, R0, R3, 0),
        exit(),
    ]
}

#[test]
fn stack_bounds_are_the_frame() {
    let p = stack_index();
    for (popt, throws) in [("pointer_check(stack;form=mask)", false), ("pointer_check(stack)", true), ("pointer_check(stack;indep=1)", true)] {
        let (out, log) = compile(&p, popt);
        assert!(log.contains("2 bounds checks inserted"), "{popt}: {log}");
        let t = text(&out);
        for idx in [0u32, 3, 7] {
            assert_eq!(run(&out, &input(idx, true)).r0(), Some(5), "{popt} in range {idx}\n{t}");
        }
        // r10 - 64 + 8 * 8 = r10: above the frame; 100 * 8: far above
        for idx in [8u32, 100, 0x1000_0000] {
            assert!(faults(&p, &input(idx, true)), "original faults at {idx}");
            let r = run(&out, &input(idx, true));
            if throws {
                assert_eq!(r.r0(), Some(0), "{popt} idx {idx}\n{t}");
            } else {
                // redirected to the lowest address of the program's frame (r10 - 64)
                assert_eq!(r.r0(), Some(5), "{popt} idx {idx}: {:?}\n{t}", r.outcome);
            }
        }
    }
    // constant offsets inside the frame are discharged
    // (two stores of different offsets: `stack_promote` keeps the slot in memory)
    let q = vec![st(Size::W, R10, -8, 1), st(Size::W, R10, -4, 2), ldx(Size::DW, R0, R10, -8), exit()];
    let (_, log) = compile(&q, "pointer_check(stack)");
    assert!(log.contains("0 bounds checks inserted (cooperative), 3 discharged"), "{log}");
}

#[test]
fn options_are_validated() {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 24);
    let policy = Policy::permissive(&heap);
    for bad in ["pointer_check(x)", "pointer_check(map=1)", "pointer_check(map=a:3)", "pointer_check(map=1:0)", "pointer_check(form=diff)", "pointer_check(indep=2)"] {
        assert!(epass_core::pm::Pipeline::build(&policy, bad, &heap).is_err(), "{bad}");
    }
    for good in ["pointer_check", "pointer_check(null)", "pointer_check(stack;map;map=3:64;indep=1)", "pointer_check(form=mask)", "pointer_check(indep=0)"] {
        assert!(epass_core::pm::Pipeline::build(&policy, good, &heap).is_ok(), "{good}");
    }
}

// ------------------------------------------------------- random differential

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
}

/// Stores of the whole area r10-64..r10-1, then variable-offset accesses
/// `r10 + c + (ctx byte & m) * 8` that may leave the frame (above r10) and
/// map value accesses `p + (ctx byte & m)` on a 64-byte value that may leave
/// it; every loaded value goes into the result.
fn gen_program(rng: &mut Rng) -> Vec<u64> {
    let mut p = vec![mov64_reg(R6, R1), mov64_imm(R7, 1)];
    for k in 1..=8 {
        p.push(st(Size::DW, R10, -8 * k, k as i32));
    }
    p.extend([st(Size::W, R10, -68, 0), mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -68)]);
    p.extend(ld_map_fd(R1, 0));
    p.extend([call(1), mov64_reg(R8, R0), jmp_imm(Jmp::Jne, R8, 0, 2), mov64_imm(R0, 9), exit()]);
    for _ in 0..1 + rng.below(6) {
        let b = rng.below(32) as i16;
        let m = [7, 15, 63, 127][rng.below(4) as usize];
        if rng.below(2) == 0 {
            let c = -8 * (1 + rng.below(8) as i32);
            p.extend([ldx(Size::B, R2, R6, b), alu64_imm(Alu::And, R2, m), alu64_imm(Alu::Lsh, R2, 3), mov64_reg(R3, R10), alu64_imm(Alu::Add, R3, c), alu64_reg(Alu::Add, R3, R2)]);
        } else {
            p.extend([ldx(Size::B, R2, R6, b), alu64_imm(Alu::And, R2, m), mov64_reg(R3, R8), alu64_reg(Alu::Add, R3, R2)]);
        }
        if rng.below(3) == 0 {
            p.push(st(Size::B, R3, 0, 5));
        } else {
            p.extend([ldx(Size::B, R2, R3, 0), alu64_imm(Alu::Mul, R7, 31), alu64_reg(Alu::Add, R7, R2)]);
        }
    }
    p.extend([mov64_reg(R0, R7), alu64_imm(Alu::Or, R0, 1), exit()]);
    p
}

/// The original faults exactly when an access leaves its object; the guards
/// (cooperative and independent) must then throw (0), the mask must not
/// fault; otherwise all three leave the result unchanged.
#[test]
fn random_programs_agree_with_the_fault_oracle() {
    let mut seen = (0u32, 0u32);
    for seed in 1..=2000u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let p = gen_program(&mut rng);
        for form in ["form=mask", "indep=0", "indep=1"] {
            let (out, _) = compile(&p, &format!("pointer_check(stack;map;map=0:64;{form})"));
            for _ in 0..3 {
                let mut i = input(0, true);
                for b in i.ctx.iter_mut().take(32) {
                    *b = rng.next() as u8;
                }
                let a = run(&p, &i);
                let c = run(&out, &i);
                if faults(&p, &i) {
                    seen.1 += 1;
                    match form {
                        "form=mask" => assert!(matches!(c.outcome, RunOutcome::Exit(_)), "seed {seed} mask: {:?}\n{}", c.outcome, text(&out)),
                        _ => assert_eq!(c.r0(), Some(0), "seed {seed} {form}: must throw\n{}\n{}", text(&p), text(&out)),
                    }
                } else {
                    seen.0 += 1;
                    assert_eq!(c.r0(), a.r0(), "seed {seed} {form}: in bounds, must be unchanged\n{}\n{}", text(&p), text(&out));
                }
            }
        }
    }
    eprintln!("pointer_check differential: {} in-bounds runs unchanged, {} out-of-bounds runs stopped", seen.0, seen.1);
    assert!(seen.0 > 1000 && seen.1 > 1000, "{seen:?}");
}

// ------------------------------------------------------------------- .epir

fn run_one(src: &str, args: Option<&str>) -> String {
    use epass_core::ir::{parse::parse, print::print, verify::verify};
    use epass_core::pm::{Options, PassCx};
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 28);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Info).unwrap();
    let mut f = parse(src, &heap, &ctx).unwrap();
    verify(&f, &ctx, false).unwrap();
    let info = epass_core::pm::find("pointer_check").unwrap();
    let facts = DefaultFacts::default();
    let opts = Options::default();
    (info.run)(&mut f, &PassCx { ctx: &ctx, facts: &facts, opts: &opts, starts: &[] }, args).unwrap();
    let mut s = String::new();
    print(&mut s as &mut dyn std::fmt::Write, &f).unwrap();
    verify(&f, &ctx, false).unwrap_or_else(|e| panic!("pointer_check produced invalid IR: {e}\n{s}"));
    s
}

const STACK_EPIR: &str = "; epir v2
func main {
bb0:
  %0 = load.u32 [%arg1+0]
  %1 = shl.64 %0, 3
  %2 = add.64 %fp, -64
  %3 = add.64 %2, %1
  store.u64 [%3+0], 5
  %4 = load.u64 [%3+0]
  ret %4
}
";

#[test]
fn epir_forms() {
    let coop = run_one(STACK_EPIR, Some("stack"));
    assert_eq!(coop.matches("throw").count(), 2, "one private throw block per check:\n{coop}");
    assert!(coop.contains("condbr.64.ugt"), "{coop}");
    let ind = run_one(STACK_EPIR, Some("stack;indep=1"));
    assert!(ind.contains("store.u32") || ind.contains("helper#7"), "forgotten copy:\n{ind}");
    let mask = run_one(STACK_EPIR, Some("stack;form=mask"));
    assert!(mask.contains("ashr.64") && !mask.contains("throw"), "{mask}");
}
