//! Planner tests on verbatim Linux 6.12.120 logs.

use epass_repair::plan::{plan, Directives, Plan, PlanState};
use epass_repair::vlog::parse;

fn fx(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn maskings1_full_on_6_12_gets_the_exact_bound_1023() {
    // R4 = map_value(vs=1024, off=1, var 0..1023) at `r4 = *(u8 *)(r4 +0)`: the fixed offset 1 is the
    // loop variable `i` (a known constant on the failing path), a scalar term of the pointer expression.
    // The legal inputs reach offset 1023 (`offset + i == 1023`): a guard `<= 1022` would fire on them.
    let p = parse(&fx("maskings1_612.log"));
    assert_eq!(p.regs.get(&4).map(|r| r.off), Some(1));
    let (mut ps, mut d) = (PlanState::default(), Directives::default());
    // first the zero-cost repair
    assert!(matches!(plan(&p, Some(38), 48, &mut ps, &mut d), Plan::Apply { narrowing: false, .. }));
    assert_eq!(d.popt(), "remat(38:0)");
    // then the guard with the room of the whole object
    assert!(matches!(plan(&p, Some(38), 48, &mut ps, &mut d), Plan::Apply { narrowing: false, .. }));
    assert_eq!(d.popt(), "remat(38:0),clamp(ptr:38:0:1023)");
    // if the verifier still rejects the site, the room after the fixed offset replaces the first guard
    assert!(matches!(plan(&p, Some(38), 48, &mut ps, &mut d), Plan::Apply { .. }));
    assert_eq!(d.popt(), "remat(38:0),clamp(ptr:38:0:1022)");
    assert!(matches!(plan(&p, Some(38), 48, &mut ps, &mut d), Plan::GiveUp(_)));
}

#[test]
fn a_site_without_a_fixed_offset_is_not_tried_twice() {
    // the 7.2.8 fixture of the same program: R4 has no fixed offset, one guard rung only
    let p = parse(&fx("maskings1_oob.log"));
    let (mut ps, mut d) = (PlanState::default(), Directives::default());
    let n = 48;
    for _ in 0..2 {
        assert!(matches!(plan(&p, Some(39), n, &mut ps, &mut d), Plan::Apply { .. }));
    }
    assert!(d.popt().contains("clamp(ptr:39:0:"), "{}", d.popt());
    assert!(matches!(plan(&p, Some(39), n, &mut ps, &mut d), Plan::GiveUp(_)));
}

#[test]
fn a_constant_in_the_pointer_chain_is_not_subtracted_twice() {
    // Verbatim Linux 6.6.163 log (level 2) of `map_val_accepted` (rejected by 6.6, accepted by 7.2.8):
    // R2 = map_value(off=4, vs=104) after `r2 += 4`, then `r2 += r3` with r3 in [1,100], store of 1 byte at +0.
    // The clamp pass subtracts the constants of the pointer chain (the 4 of `r2 += 4`) from the bound it is
    // given, so the planner must give it the room of the whole object (104 - 1 = 103; the guard emitted is
    // `if r > 99`). Subtracting the verifier's `off=4` as well (the 7.2.8 certificate showed it) gave
    // 99 and a guard `> 95` that fires on the valid indices 96..99; the second rung is that room, but it is
    // only tried when the first guard did not satisfy the verifier.
    let p = parse(&fx("map_val_accepted_66.log"));
    assert_eq!(p.fail_insn, Some(56));
    assert_eq!(p.regs.get(&2).map(|r| (r.off, r.value_size)), Some((4, Some(104))));
    let (mut ps, mut d) = (PlanState::default(), Directives::default());
    assert!(matches!(plan(&p, Some(56), 62, &mut ps, &mut d), Plan::Apply { narrowing: false, .. }));
    assert_eq!(d.popt(), "remat(56:0)");
    assert!(matches!(plan(&p, Some(56), 62, &mut ps, &mut d), Plan::Apply { narrowing: false, .. }));
    assert_eq!(d.popt(), "remat(56:0),clamp(ptr:56:0:103)");
    assert!(matches!(plan(&p, Some(56), 62, &mut ps, &mut d), Plan::Apply { .. }));
    assert_eq!(d.popt(), "remat(56:0),clamp(ptr:56:0:99)");
    assert!(matches!(plan(&p, Some(56), 62, &mut ps, &mut d), Plan::GiveUp(_)));
}

// ------------------------------------------------ guards in functions with several callers

use epass_core::bpf::BpfInsn;
use epass_repair::plan::{shared_function_narrows, CallGraph};

fn ins(code: u8, src: u8, imm: i32) -> BpfInsn {
    BpfInsn { code, dst: 0, src, off: 0, imm }
}

/// main: call f; call f; exit | f: call g; exit | g: exit | h (a callback): exit, referenced once by main.
fn two_callers() -> Vec<BpfInsn> {
    let call = |imm| ins(0x85, 1, imm);
    let exit = || ins(0x95, 0, 0);
    vec![
        call(4),           // 0: main -> f (5)
        call(3),           // 1: main -> f (5)
        ins(0x18, 4, 6),   // 2: ld_imm64 of h (9)
        ins(0, 0, 0),      // 3
        exit(),            // 4
        call(1),           // 5: f -> g (7)
        exit(),            // 6
        ins(0xb7, 0, 0),   // 7: g
        exit(),            // 8
        exit(),            // 9: h
    ]
}

#[test]
fn call_paths_count_every_call_site_along_the_chain() {
    let g = CallGraph::of(&two_callers());
    assert_eq!(g.starts, vec![0, 5, 7, 9]);
    assert_eq!(g.paths, vec![1, 2, 2, 1]);
    assert_eq!(g.paths_to(8), 2, "g is entered through both calls of f");
    assert_eq!(g.paths_to(9), 1);
    assert_eq!(g.function_of(6), 1);
    assert_eq!(CallGraph::of(&[ins(0x95, 0, 0)]).paths_to(0), 1);
}

#[test]
fn a_guard_in_a_function_with_two_call_paths_is_reported_as_narrowing() {
    let g = CallGraph::of(&two_callers());
    let guard = |at| Plan::Apply { what: "clamp size".into(), narrowing: false, bound_at: Some(at) };
    // in g (two paths through f): the bound of the failing caller can cut the other one
    assert!(matches!(shared_function_narrows(guard(7), &g), Plan::Apply { narrowing: true, .. }));
    // in main and in a callback with one reference: exact as before
    assert!(matches!(shared_function_narrows(guard(4), &g), Plan::Apply { narrowing: false, .. }));
    assert!(matches!(shared_function_narrows(guard(9), &g), Plan::Apply { narrowing: false, .. }));
    // repairs without a bound from one state (remat, nonnull) stay as they are
    let remat = Plan::Apply { what: "remat".into(), narrowing: false, bound_at: None };
    assert!(matches!(shared_function_narrows(remat, &g), Plan::Apply { narrowing: false, .. }));
}

/// The range table of the newer kernel has one register file per instruction:
/// in a subprogram it cannot tell which frame a register belongs to, so the
/// oracle rungs use it in the main function only.
#[test]
fn oracle_ranges_are_not_used_inside_subprograms() {
    use epass_repair::plan::{plan_ctx, PlanCtx, Ranges};
    let p = parse(&fx("map_null.log"));
    let jeq_r0_r7 = BpfInsn { code: 0x1d, dst: 0, src: 7, off: 0, imm: 0 };
    let exit = ins(0x95, 0, 0);
    for (prog, at, expect_oracle) in [
        // main: call f; exit | f: if r0 == r7 ...; exit
        (vec![ins(0x85, 1, 1), exit, jeq_r0_r7, exit], 2u32, false),
        // the same compare in main
        (vec![jeq_r0_r7, ins(0x85, 1, 1), exit, exit], 0u32, true),
    ] {
        let g = CallGraph::of(&prog);
        let r = Ranges::parse(&format!("{at} 7 0 0 0 0\n"));
        let cx = PlanCtx { orig: &prog, ranges: Some(&r), calls: &g };
        let (mut ps, mut d) = (PlanState::default(), Directives::default());
        let Plan::Apply { what, .. } = plan_ctx(&p, Some(at), prog.len(), &mut ps, &mut d, &cx) else { panic!("no plan") };
        assert_eq!(what.starts_with("oracle constant"), expect_oracle, "{what}");
    }
}
