//! Run-time validation passes (off by default): `helper_check` (helper arguments and return values
//! against the helper's prototype), `ret_range` (the program's return value against the range of its
//! program type), `assert` (user-given constraints). Each test runs the original and the compiled
//! program in the reference interpreter: a program that satisfies the property is unchanged, one that
//! violates it stops at the violation (returns `throw_ret`, 0 here).

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::{DefaultFacts, Facts, Isa, Sig};
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Input, Outcome as RunOutcome};
use epass_std::{disasm, StdHost};

/// Facts with a program type and attach type (the built-in helper table otherwise).
struct ProgFacts(u32, Option<u32>);

impl Facts for ProgFacts {
    fn helper(&self, id: i32) -> Option<Sig> {
        DefaultFacts::default().helper(id)
    }
    fn allow_unknown_calls(&self) -> bool {
        true
    }
    fn isa(&self) -> Isa {
        Isa::V4
    }
    fn prog_type(&self) -> Option<u32> {
        Some(self.0)
    }
    fn attach_type(&self) -> Option<u32> {
        self.1
    }
}

fn compile_with(p: &[u64], popt: &str, facts: &dyn Facts) -> (Vec<u64>, String) {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 14, ..Limits::USERSPACE }, Level::Info).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&insns), gopt, popt, requested: true, func_starts: &[] };
    let out = driver::run(&ctx, facts, &policy, &req).unwrap_or_else(|e| panic!("compile: {e}"));
    let res = match out {
        Outcome::Compiled(o) => o.insns.iter().map(|i| i.to_u64()).collect(),
        Outcome::LoadOriginal(e) => panic!("ePass failed open: {e:?}"),
    };
    let log = {
        let l = ctx.log.borrow();
        let (a, b) = l.parts();
        format!("{}{}", String::from_utf8_lossy(a), String::from_utf8_lossy(b))
    };
    (res, log)
}

fn compile(p: &[u64], popt: &str) -> (Vec<u64>, String) {
    compile_with(p, popt, &DefaultFacts::default())
}

fn text(p: &[u64]) -> String {
    disasm::program(&p.iter().map(|&r| BpfInsn::from_u64(r)).collect::<Vec<_>>())
}

fn ctx_input(a: u64) -> Input {
    let mut i = Input::default();
    i.ctx[..8].copy_from_slice(&a.to_le_bytes());
    i
}

fn r0(p: &[u64], x: u64) -> Option<u64> {
    run(p, &ctx_input(x)).r0()
}

/// Number of conditional jumps (a coarse count of the inserted checks).
fn cond_jumps(p: &[u64]) -> usize {
    p.iter()
        .map(|&r| BpfInsn::from_u64(r))
        .filter(|i| matches!(i.code & 7, 5 | 6) && !matches!(i.code & 0xf0, 0x00 | 0x80 | 0x90 | 0xe0))
        .count()
}

fn prog(parts: &[&[u64]]) -> Vec<u64> {
    parts.iter().flat_map(|s| s.iter().copied()).collect()
}

/// `n = bpf_probe_read_kernel_str(fp-16, 16, ctx[0]); return n` (the length is at most the size).
fn read_str() -> Vec<u64> {
    vec![
        ldx(Size::DW, R3, R1, 0),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -16),
        mov64_imm(R2, 16),
        call(115),
        exit(),
    ]
}

#[test]
fn helper_check_leaves_a_conforming_program_alone_and_discharges_what_it_knows() {
    let p = read_str();
    let (base, _) = compile(&p, "");
    let (out, log) = compile(&p, "helper_check");
    // the frame address and the constant size are discharged; the return value gets two checks
    assert!(log.contains("helper_check: 2 checks (2 cooperative, 0 independent), 2 discharged"), "{log}\n{}", text(&out));
    assert_eq!(cond_jumps(&out), cond_jumps(&base) + 2, "{}", text(&out));
    for x in [0u64, 1, 7, 15, 16, 1000, u64::MAX] {
        assert_eq!(r0(&p, x), r0(&out, x), "x={x}\n{}", text(&out));
    }
    // args only: nothing to emit
    let (out, log) = compile(&p, "helper_check(args)");
    assert!(log.contains("helper_check: 0 checks (0 cooperative, 0 independent), 2 discharged"), "{log}");
    assert_eq!(out, base);
    // without static discharge every argument is checked
    let (_, log) = compile(&p, "helper_check(args,noelide)");
    assert!(log.contains("helper_check: 2 checks (2 cooperative, 0 independent), 0 discharged"), "{log}");
    // ids selects helpers
    let (out, _) = compile(&p, "helper_check(ids=16+130)");
    assert_eq!(out, base);
}

#[test]
fn helper_check_stops_a_return_value_outside_the_helper_contract() {
    // bpf_l3_csum_replace (10) returns 0 or a negative errno; the interpreter does not model it and
    // returns a large positive value, as a helper with a bug would.
    let p = vec![mov64_imm(R2, 0), mov64_imm(R3, 0), mov64_imm(R4, 0), mov64_imm(R5, 2), call(10), alu64_imm(Alu::Add, R0, 1), exit()];
    let orig = r0(&p, 0).unwrap();
    assert!(orig > 1 << 32, "{orig:#x}");
    let (out, log) = compile(&p, "helper_check(ret)");
    assert!(log.contains("helper_check: 2 checks"), "{log}");
    assert_eq!(r0(&out, 0), Some(0), "{}", text(&out));
    // the same program with the check on a helper whose contract it does not violate: unchanged
    let (out, _) = compile(&p, "helper_check(ret,ids=16)");
    assert_eq!(r0(&out, 0), Some(orig));
}

#[test]
fn helper_check_stops_a_null_argument_the_prototype_forbids() {
    // r2 = ctx[0] is passed as the map key of bpf_map_lookup_elem (ARG_PTR_TO_MAP_KEY: not NULL).
    let p = prog(&[&ld_map_fd(R1, 0), &[ldx(Size::DW, R2, R1, 0)], &[]]);
    // ldx above reads through the map pointer; build it properly: key from the context
    let _ = p;
    let p = prog(&[&[mov64_reg(R6, R1)], &ld_map_fd(R1, 0), &[ldx(Size::DW, R2, R6, 0), call(1), mov64_imm(R0, 7), exit()]]);
    // the original faults on the NULL key; with the check the program stops first
    assert!(matches!(run(&p, &ctx_input(0)).outcome, RunOutcome::Fault(_)));
    let (out, log) = compile(&p, "helper_check(args)");
    assert!(log.contains("helper_check: 1 checks (1 cooperative, 0 independent), 1 discharged"), "{log}\n{}", text(&out));
    assert_eq!(r0(&out, 0), Some(0), "{}", text(&out));
    // independent: the compare is on `key + z` (z = 0 at run time, unknown to the verifier)
    let (out, log) = compile(&p, "helper_check(args,indep)");
    assert!(log.contains("1 checks (0 cooperative, 1 independent)"), "{log}\n{}", text(&out));
    assert!(text(&out).contains("*(u32 *)(r10"), "{}", text(&out));
    assert_eq!(r0(&out, 0), Some(0), "{}", text(&out));
    // noptr: no pointer checks
    let (_, log) = compile(&p, "helper_check(args,noptr)");
    assert!(log.contains("helper_check: 0 checks"), "{log}");
    // a key on the frame is never NULL: nothing is emitted
    let q = prog(&[&[st(Size::W, R10, -4, 0)], &ld_map_fd(R1, 0), &[mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4), call(1), mov64_imm(R0, 7), exit()]]);
    let (out, log) = compile(&q, "helper_check(args)");
    assert!(log.contains("helper_check: 0 checks (0 cooperative, 0 independent), 2 discharged"), "{log}");
    assert_eq!(r0(&out, 0), Some(7));
}

#[test]
fn helper_check_uses_a_dominating_null_test() {
    // v = lookup(); if v == 0 return 0; bpf_map_update_elem(map, key=v, value=v) : v is not NULL there
    let p = prog(&[
        &[st(Size::W, R10, -4, 0)],
        &ld_map_fd(R1, 0),
        &[mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -4), call(1), jmp_imm(Jmp::Jne, R0, 0, 2), mov64_imm(R0, 0), exit()],
        &ld_map_fd(R1, 0),
        &[mov64_reg(R2, R0), mov64_reg(R3, R0), mov64_imm(R4, 0), call(2), mov64_imm(R0, 1), exit()],
    ]);
    let (out, log) = compile(&p, "helper_check(args)");
    assert!(log.contains("helper_check: 0 checks (0 cooperative, 0 independent), 5 discharged"), "{log}\n{}", text(&out));
    assert_eq!(r0(&out, 0), r0(&p, 0));
}

#[test]
fn helper_check_independent_checks_a_copy_the_verifier_forgot() {
    let p = read_str();
    for mode in ["indep", "indep=1", "indep=xor", "indep=rand"] {
        let (out, log) = compile(&p, &format!("helper_check(ret,{mode})"));
        assert!(log.contains("helper_check: 2 checks (0 cooperative, 2 independent)"), "{mode}: {log}");
        let t = text(&out);
        match mode {
            // the result may be negative: the xor identity, with the uninitialised slot or a random value
            "indep=rand" => assert!(t.contains("call 7"), "{t}"),
            _ => assert!(t.contains("*(u64 *)(r10") && t.matches(" ^= ").count() >= 2, "{t}"),
        }
        for x in [0u64, 3, 15, 16, u64::MAX] {
            assert_eq!(r0(&p, x), r0(&out, x), "{mode} x={x}\n{t}");
        }
    }
    // the program returns the checked copy, not the call's result
    let (out, _) = compile(&p, "helper_check(ret,indep=rand)");
    let t = text(&out);
    let at = t.find("call 115").unwrap();
    assert!(t[at..].contains("call 7"), "{t}");
    // an out-of-contract result is still stopped
    let q = vec![mov64_imm(R2, 0), mov64_imm(R3, 0), mov64_imm(R4, 0), mov64_imm(R5, 2), call(10), alu64_imm(Alu::Add, R0, 1), exit()];
    let (out, _) = compile(&q, "helper_check(ret,indep)");
    assert_eq!(r0(&out, 0), Some(0), "{}", text(&out));
    // a size argument: the check is on a copy (stack round trip: it fits in 32 bits), the call keeps the value
    let (out, log) = compile(&p, "helper_check(args,noelide,indep)");
    assert!(log.contains("(0 cooperative, 2 independent)"), "{log}");
    assert!(text(&out).contains("*(u32 *)(r10"), "{}", text(&out));
    for x in [0u64, 3, 16] {
        assert_eq!(r0(&p, x), r0(&out, x));
    }
}

#[test]
fn ret_range_follows_the_program_type_and_attach_type() {
    // return ctx[0]
    let p = vec![ldx(Size::DW, R0, R1, 0), exit()];
    // cgroup_skb egress: [0, 3]
    let (out, log) = compile_with(&p, "ret_range", &ProgFacts(8, Some(1)));
    assert!(log.contains("ret_range: [Some(0), Some(3)]: 2 checks (cooperative)"), "{log}");
    for x in [0u64, 1, 2, 3] {
        assert_eq!(r0(&out, x), Some(x), "{}", text(&out));
    }
    for x in [4u64, 5, u64::MAX] {
        assert_eq!(r0(&out, x), Some(0), "x={x}: {}", text(&out));
    }
    // cgroup_skb ingress: [0, 1]
    let (out, _) = compile_with(&p, "ret_range", &ProgFacts(8, Some(0)));
    assert_eq!(r0(&out, 1), Some(1));
    assert_eq!(r0(&out, 2), Some(0));
    // without the attach type: the union over the attach types, [0, 3]
    let (out, _) = compile_with(&p, "ret_range", &ProgFacts(8, None));
    assert_eq!(r0(&out, 3), Some(3));
    // xdp: the verifier allows any value; nothing is emitted
    let (base, _) = compile_with(&p, "", &ProgFacts(6, None));
    let (out, log) = compile_with(&p, "ret_range", &ProgFacts(6, None));
    assert_eq!(out, base, "{log}");
    // ... unless a range is given: the XDP actions
    let (out, _) = compile_with(&p, "ret_range(min=0,max=4)", &ProgFacts(6, None));
    assert_eq!(r0(&out, 4), Some(4));
    assert_eq!(r0(&out, 7), Some(0));
    // a host without facts and no options: nothing
    let (out, _) = compile(&p, "ret_range");
    assert_eq!(out, compile(&p, "").0);
    // options supply the facts
    let (out, _) = compile(&p, "ret_range(type=26,attach=24)");
    assert_eq!(r0(&out, 0), Some(0));
    assert_eq!(r0(&out, 1), Some(0));
}

#[test]
fn ret_range_discharges_constant_returns_and_checks_only_the_main_function() {
    let p = vec![jmp_imm(Jmp::Jeq, R1, 0, 2), mov64_imm(R0, 1), exit(), mov64_imm(R0, 0), exit()];
    let (_, log) = compile_with(&p, "ret_range", &ProgFacts(9, None));
    assert!(log.contains("0 checks (cooperative), 4 discharged"), "{log}");
    let (out, log) = compile_with(&p, "ret_range(indep)", &ProgFacts(9, None));
    assert!(log.contains("0 checks (independent), 4 discharged"), "{log}\n{}", text(&out));
    // a value the program computes: the program returns the forgotten copy, checked
    let q = vec![ldx(Size::DW, R0, R1, 0), exit()];
    let (out, log) = compile_with(&q, "ret_range(indep)", &ProgFacts(9, None));
    assert!(log.contains("2 checks (independent)"), "{log}");
    assert_eq!(r0(&out, 1), Some(1));
    assert_eq!(r0(&out, 2), Some(0));
}

#[test]
fn assert_checks_user_constraints_at_calls_and_exits() {
    let p = read_str();
    // the argument r2 of the call (index 4) in [1, 16], the return value r0 at most 16
    let (out, log) = compile(&p, "assert(at=4,reg=2,umin=1,umax=16;at=4,reg=0,smax=16)");
    assert!(log.contains("assert: 1 checks (1 cooperative, 0 independent), 2 discharged"), "{log}\n{}", text(&out));
    for x in [0u64, 5, 15] {
        assert_eq!(r0(&p, x), r0(&out, x));
    }
    // r0 at the exit: at most 10 (stops a run that returns more)
    let q = [ldx(Size::DW, R0, R1, 0), exit()];
    let (out, _) = compile(&q, "assert(at=1,reg=0,umax=10)");
    assert_eq!(r0(&out, 10), Some(10));
    assert_eq!(r0(&out, 11), Some(0));
    // signed bounds and a constant
    let (out, _) = compile(&q, "assert(at=1,reg=r0,smin=-5,smax=5)");
    assert_eq!(r0(&out, (-5i64) as u64), Some((-5i64) as u64));
    assert_eq!(r0(&out, (-6i64) as u64), Some(0));
    let (out, _) = compile(&q, "assert(at=1,reg=0,eq=42)");
    assert_eq!(r0(&out, 42), Some(42));
    assert_eq!(r0(&out, 41), Some(0));
    // independent: same behaviour, on a forgotten copy that the exit then returns
    let (out, log) = compile(&q, "assert(at=1,reg=0,umax=10,indep)");
    assert!(log.contains("(0 cooperative, 1 independent)"), "{log}");
    assert_eq!(r0(&out, 10), Some(10));
    assert_eq!(r0(&out, 11), Some(0));
    // the register the lifter recorded for an operand: r3 at the call's first instruction (ldx reads r1)
    let (out, _) = compile(&q, "assert(at=0,reg=1,umin=1)");
    assert_eq!(r0(&out, 3), r0(&q, 3));
}

#[test]
fn assert_rejects_items_that_name_nothing() {
    let q = [ldx(Size::DW, R0, R1, 0), exit()];
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 26);
    let ctx = Ctx::new(&heap, Limits::USERSPACE, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = q.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let policy = Policy::permissive(&heap);
    for popt in ["assert(at=1,reg=3,umax=1)", "assert(at=9,reg=0,umax=1)"] {
        let req = Request { input: DInput::Bytecode(&insns), gopt: Gopt::default(), popt, requested: true, func_starts: &[] };
        let r = driver::run(&ctx, &DefaultFacts::default(), &policy, &req);
        assert!(r.is_err() || matches!(r, Ok(Outcome::LoadOriginal(_))), "{popt}");
    }
    // malformed items are refused when the pipeline is built
    for bad in ["assert(at=1)", "assert(reg=0,umax=1)", "assert(at=1,reg=11,umax=1)", "helper_check(foo)", "ret_range(min=3,max=1)"] {
        let req = Request { input: DInput::Bytecode(&insns), gopt: Gopt::default(), popt: bad, requested: true, func_starts: &[] };
        assert!(driver::run(&ctx, &DefaultFacts::default(), &policy, &req).is_err(), "{bad}");
    }
}

#[test]
fn an_administrator_can_force_the_passes_with_arguments() {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 22);
    // `=` inside a pass's arguments is not a policy key
    let p = Policy::parse("mode=always,+ret_range(min=0,max=4),+helper_check(ret,ids=45+114+115),+assert(at=1,reg=0,umax=9)", &heap).unwrap();
    assert!(p.has_forced());
    assert!(Policy::parse("mode=sometimes", &heap).is_err());
    assert!(Policy::parse("+ret_range(min=x)", &heap).is_ok(), "arguments are checked when the pipeline is built");
    let q = [ldx(Size::DW, R0, R1, 0), exit()];
    let ctx = Ctx::new(&heap, Limits::USERSPACE, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = q.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let req = Request { input: DInput::Bytecode(&insns), gopt: Gopt::default(), popt: "", requested: false, func_starts: &[] };
    let out = match driver::run(&ctx, &DefaultFacts::default(), &p, &req).unwrap() {
        Outcome::Compiled(o) => o.insns.iter().map(|i| i.to_u64()).collect::<Vec<_>>(),
        Outcome::LoadOriginal(e) => panic!("{e:?}"),
    };
    assert_eq!(r0(&out, 4), Some(4));
    assert_eq!(r0(&out, 5), Some(0));
}

/// Parse `.epir`, run one pass with `args`, validate, print.
fn run_epir(src: &str, pass: &str, args: Option<&str>) -> String {
    use epass_core::ir::{parse::parse, print::print, verify::verify};
    use epass_core::pm::{Options, PassCx};
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 26);
    let ctx = Ctx::new(&heap, Limits::USERSPACE, Level::Debug).unwrap();
    let mut f = parse(src, &heap, &ctx).unwrap();
    verify(&f, &ctx, false).unwrap();
    let facts = DefaultFacts::default();
    let opts = Options::default();
    let cx = PassCx { ctx: &ctx, facts: &facts, opts: &opts, starts: &[] };
    let info = epass_core::pm::find(pass).unwrap();
    (info.check_args)(args).unwrap();
    (info.run)(&mut f, &cx, args).unwrap();
    let mut s = String::new();
    print(&mut s as &mut dyn std::fmt::Write, &f).unwrap();
    verify(&f, &ctx, false).unwrap_or_else(|e| panic!("{pass} produced invalid IR: {e}\n{s}"));
    s
}

#[test]
fn helper_check_ir_shape() {
    // a key loaded from memory: not provably non-NULL; a map value pointer tested before use: discharged
    let src = "func main {\nbb0:\n  %0 = ldsym.map_fd 3\n  %1 = load.u64 [%arg1+0]\n  %2 = call helper#1(%0, %1)\n  condbr.64.eq %2, 0, bb1, bb2\nbb1:\n  ret 0\nbb2:\n  %3 = call helper#130(%0, %2, 8, 0)\n  ret %3\n}";
    let t = run_epir(src, "helper_check", None);
    // r2 of the lookup: one NULL check before the call
    assert_eq!(t.matches("condbr.64.eq %1, 0").count(), 1, "{t}");
    // bpf_ringbuf_output's data pointer is not NULL after the dominating test and its size is a constant:
    // the only `eq 0` compares are the program's own test and the key check; its result gets [-4095, 0]
    assert_eq!(t.matches("condbr.64.eq").count(), 2, "{t}");
    assert_eq!(t.matches("condbr.64.sgt").count(), 1, "{t}");
    assert!(t.contains(", -4095, bb"), "{t}");
    assert_eq!(t.matches("throw").count(), 1, "one shared throw block:\n{t}");
    // ret only
    let t = run_epir(src, "helper_check", Some("ret"));
    assert!(!t.contains("condbr.64.eq %1, 0"), "{t}");
    // a subprogram's parameter is not known to be non-NULL
    let sub = "func main {\nbb0:\n  %0 = ldsym.map_fd 3\n  %1 = call helper#1(%0, %arg2)\n  ret 0\n}";
    let t = run_epir(sub, "helper_check", Some("args"));
    assert!(t.contains("condbr.64.eq %arg2, 0"), "{t}");
}

#[test]
fn ret_range_and_assert_ir_shape() {
    let src = "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  condbr.64.eq %0, 7, bb1, bb2\nbb1:\n  ret 1\nbb2:\n  ret %0\n}";
    let t = run_epir(src, "ret_range", Some("min=0,max=1"));
    assert!(t.contains("condbr.64.slt %0, 0") && t.contains("condbr.64.sgt %0, 1"), "{t}");
    // `ret 1` is within the range: no check
    assert_eq!(t.matches("condbr.64.s").count(), 2, "{t}");
    let t = run_epir(src, "ret_range", Some("max=1,indep"));
    // the loaded value is not known to fit in 32 bits: the xor identity with the slot
    assert!(t.contains("slotload") && t.matches("xor.64").count() == 2, "{t}");
    assert!(t.contains("condbr.64.sgt"), "{t}");
}

#[test]
fn ret_range_leaves_a_return_of_no_value_unchecked() {
    // A function that never sets r0 (a void callback) returns `undef`: there is no value to check, and a
    // compare with `undef` is not valid IR (the compile used to fail on it).
    let void = "; epir v2\nfunc main {\nbb0:\n  ret undef\n}";
    for args in ["min=0,max=4", "min=0,max=4,indep"] {
        let t = run_epir(void, "ret_range", Some(args));
        assert!(!t.contains("condbr") && t.contains("ret undef"), "{args}: {t}");
    }
    // Only the return of a value is checked.
    let mixed = "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  condbr.64.eq %0, 7, bb1, bb2\nbb1:\n  ret undef\nbb2:\n  ret %0\n}";
    let t = run_epir(mixed, "ret_range", Some("min=0,max=4"));
    assert!(t.contains("ret undef"), "{t}");
    assert!(t.contains("condbr.64.slt %0, 0") && t.contains("condbr.64.sgt %0, 4"), "{t}");
    assert_eq!(t.matches("condbr.64.s").count(), 2, "{t}");
    // From bytecode: `exit` without r0 set lifts to `ret undef`; with the bounds of the facts too.
    let p = vec![exit()];
    let (out, log) = compile(&p, "ret_range(min=0,max=4)");
    assert_eq!(out, compile(&p, "").0, "{log}");
    let (out, log) = compile_with(&p, "ret_range", &ProgFacts(9, None));
    assert_eq!(out, compile(&p, "").0, "{log}");
}

#[test]
fn helper_check_leaves_subprograms_alone_unless_asked() {
    // main: r1 = ctx; call sub; return r0. sub(r1): lookup(map, key = r1) (r1 is a parameter: may be NULL)
    let p = prog(&[
        &[call_local(1), exit()],
        &[mov64_imm(R0, 0), mov64_reg(R2, R1)],
        &ld_map_fd(R1, 0),
        &[call(1), mov64_imm(R0, 3), exit()],
    ]);
    let (base, _) = compile(&p, "");
    let (out, log) = compile(&p, "helper_check(args)");
    assert_eq!(out, base, "{log}\n{}", text(&out));
    let (out, log) = compile(&p, "helper_check(args,sub)");
    assert!(log.contains("helper_check: 1 checks"), "{log}\n{}", text(&out));
    assert_eq!(cond_jumps(&out), cond_jumps(&base) + 1);
}

#[test]
fn helper_check_places_no_check_where_a_reference_may_be_held() {
    // s = bpf_sk_lookup_tcp(ctx, &tuple, 12, -1, 0); bpf_skb_store_bytes(...); if s: bpf_sk_release(s)
    let p = prog(&[
        &[mov64_reg(R6, R1), st(Size::DW, R10, -16, 0), st(Size::DW, R10, -8, 0)],
        &[mov64_reg(R2, R10), alu64_imm(Alu::Add, R2, -16), mov64_imm(R3, 12), mov64_imm(R4, -1), mov64_imm(R5, 0), call(84)],
        &[mov64_reg(R7, R0)],
        &[mov64_reg(R1, R6), mov64_imm(R2, 0), mov64_reg(R3, R10), alu64_imm(Alu::Add, R3, -16), mov64_imm(R4, 4), mov64_imm(R5, 0), call(9)],
        &[jmp_imm(Jmp::Jeq, R7, 0, 2), mov64_reg(R1, R7), call(86), mov64_imm(R0, 0), exit()],
    ]);
    let (_, log) = compile(&p, "helper_check");
    assert!(log.contains("helper_check: 0 checks") && log.contains("calls skipped (reference held)"), "{log}");
    // bpf_skb_store_bytes (its arguments and its result); bpf_sk_release has no check of its own
    assert!(log.contains("discharged, 1 calls skipped"), "{log}");
}

#[test]
fn an_independent_copy_of_a_small_value_never_stores_zero() {
    // r0 = *(u8 *)ctx: at most 8 bits, so the copy is the stack round trip of r0 + 1 (a stored 0 would come
    // back as a known 0 when the verifier knows the value is 0), minus 1
    let p = vec![ldx(Size::B, R0, R1, 0), exit()];
    let (out, log) = compile_with(&p, "ret_range(indep)", &ProgFacts(9, None));
    assert!(log.contains("2 checks (independent)"), "{log}");
    let t = text(&out);
    assert!(t.contains("*(u32 *)(r10") && t.contains("+= 1") && t.contains("-= 1"), "{t}");
    assert_eq!(r0(&out, 0), Some(0), "{t}");
    assert_eq!(r0(&out, 1), Some(1), "{t}");
    assert_eq!(r0(&out, 2), Some(0), "{t}");
    assert_eq!(r0(&out, 255), Some(0), "{t}");
}
