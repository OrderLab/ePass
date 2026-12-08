//! The verifier's rules on both sides of ePass: the output of a program the
//! kernel accepts must stay acceptable (registers left unwritten on some
//! paths, immediates the verifier forbids), and the lifter must neither
//! refuse what the verifier accepts (reads on paths it proves dead,
//! instructions passed through verbatim, argument counts) nor accept what it
//! rejects (unreachable code, reserved fields). Also the magnitude of a
//! remainder, which the frame extent depends on.
//!
//! Every test here was written to fail before its fix. Where a test reduces
//! a real program, it names it.

use epass_core::bpf::BpfInsn;
use epass_core::cg::{self, CgOptions};
use epass_core::facts::DefaultFacts;
use epass_core::lift::lift;
use epass_core::pm::{Options, PassCx, Pipeline, Policy};
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{compare, compare_observable, prog, run, Input, Mismatch, RunResult};
use epass_std::StdHost;

fn limits() -> Limits {
    Limits {
        log_bytes: 1 << 12,
        ..Limits::USERSPACE
    }
}

/// `stack_promote` deletes dead stack traffic, so the strict "every stack
/// byte the original wrote is unchanged" comparison only holds when it is
/// off; with it on (the default pipeline) compare r0, ctx and helper events.
fn cmp_for(popt: &str, a: &RunResult, b: &RunResult) -> Result<(), Mismatch> {
    if popt.contains("!stack_promote") {
        compare(a, b)
    } else {
        compare_observable(a, b)
    }
}

/// Lift, run the pipeline selected by `popt`, compile with `colors`
/// allocatable registers. Always runs the post-allocation checker.
fn compile_opts(p: &[u64], popt: &str, colors: u8) -> Result<Vec<u64>, String> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, limits(), Level::Error).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let mut f = lift(&insns, &facts, &ctx).map_err(|e| format!("lift: {e}"))?;
    let policy = Policy::permissive(&heap);
    let pl = Pipeline::build(&policy, popt, &heap).map_err(|e| e.to_string())?;
    let o = Options::default();
    pl.run(
        &mut f,
        &PassCx {
            ctx: &ctx,
            facts: &facts,
            opts: &o,
            starts: &[],
        },
    )
    .map_err(|e| format!("passes: {e}"))?;
    let co = CgOptions {
        ra_colors: colors,
        check: true,
        ..CgOptions::default()
    };
    let out = cg::compile(&mut f, &ctx, &co).map_err(|e| format!("codegen: {e}"))?;
    Ok(out.insns.iter().map(|i| i.to_u64()).collect())
}

fn compile(p: &[u64]) -> Result<Vec<u64>, String> {
    compile_opts(p, "", 10)
}

fn disasm(p: &[u64]) -> String {
    let mut s = String::new();
    for (i, &r) in p.iter().enumerate() {
        let x = BpfInsn::from_u64(r);
        s.push_str(&format!(
            "  {i:4}: code={:#04x} dst=r{} src=r{} off={} imm={}\n",
            x.code, x.dst, x.src, x.off, x.imm
        ));
    }
    s
}

fn ctx_input(words: &[u64]) -> Input {
    let mut v: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    v.resize(256, 0);
    Input {
        ctx: v,
        ..Input::default()
    }
}

/// Compile `p` under every pass configuration and register budget and
/// require (1) no register read the verifier would reject as uninitialized
/// that the original did not have, and (2) equal behavior on `inputs`.
fn check_clean_and_equal(name: &str, p: &[u64], inputs: &[Input]) {
    assert!(
        epass_interp::uninit_reads(p).is_empty(),
        "{name}: the test program itself reads an uninitialized register"
    );
    for popt in ["", "!phi", "!const_prop,!phi,!zext_elim,!dce"] {
        for colors in [10u8, 6, 4] {
            let out = compile_opts(p, popt, colors)
                .unwrap_or_else(|e| panic!("{name} (popt={popt:?}, colors={colors}): {e}"));
            if std::env::var("COREFIX_DUMP").is_ok() {
                eprintln!("{name} popt={popt:?} colors={colors}:\n{}", disasm(&out));
            }
            let bad = epass_interp::uninit_reads(&out);
            assert!(
                bad.is_empty(),
                "{name} (popt={popt:?}, colors={colors}): output reads uninitialized registers {bad:?}\n{}",
                disasm(&out)
            );
            for input in inputs {
                let (a, b) = (run(p, input), run(&out, input));
                if let Err(m) = compare(&a, &b) {
                    panic!(
                        "{name} (popt={popt:?}, colors={colors}): {m}\noriginal:\n{}rewritten:\n{}",
                        disasm(p),
                        disasm(&out)
                    );
                }
            }
        }
    }
}

// ------------------------------------------------------------------------
// (a) undef-tainted phis
// ------------------------------------------------------------------------

/// Reduction of Calico's calico_tc_skb_accepted_entrypoint: r3 is set on one of
/// two paths only, a loop containing a helper call follows (which clobbers
/// r1-r5), then `bpf_trace_printk(fmt, 8)` runs. The verifier does not read
/// r3-r5 of trace_printk, so the program is valid; ePass reads r3 as an
/// optional call argument. Before the fix the output copied a callee-saved
/// register that was never written on the path that skips `r3 = ...`.
#[test]
fn optional_call_arg_undefined_on_one_path() {
    let p = prog![
        mov64_reg(R6, R1),                   // 0
        ldx(Size::W, R7, R6, 0),             // 1: path selector
        jmp_imm(Jmp::Jeq, R7, 0, 1),         // 2: -> 4
        ldx(Size::W, R3, R6, 4),             // 3: r3 defined on this path only
        mov64_imm(R8, 0),                    // 4
        jmp_imm(Jmp::Jge, R8, 3, 3),         // 5: loop head, exit -> 9
        call(7),                             // 6: clobbers r1-r5 (and the loop-carried r3)
        alu64_imm(Alu::Add, R8, 1),          // 7
        ja(-4),                              // 8: -> 5
        st(Size::DW, R10, -8, 0),            // 9
        mov64_reg(R1, R10),                  // 10
        alu64_imm(Alu::Add, R1, -8),         // 11
        mov64_imm(R2, 8),                    // 12
        call(6),                             // 13: bpf_trace_printk(fmt, 8, r3?, r4?, r5?)
        mov64_imm(R0, 0),                    // 14
        exit(),                              // 15
    ];
    check_clean_and_equal(
        "optional_call_arg_undefined_on_one_path",
        &p,
        &[ctx_input(&[0, 0]), ctx_input(&[1, 0x77])],
    );
}

// ------------------------------------------------------------------------
// (b) division and modulo by a register that is known to be zero
// ------------------------------------------------------------------------

/// BPF defines x / 0 = 0 and x % 0 = x for a *register* divisor at run time,
/// but the verifier rejects the *immediate* forms with imm 0 ("div by zero").
/// The lifter propagates `r2 = 0` into the operand, so the output must not
/// turn the register divisor into an immediate 0.
fn has_div_by_imm_zero(p: &[u64]) -> Vec<usize> {
    let mut v = Vec::new();
    for (pc, &r) in p.iter().enumerate() {
        let i = BpfInsn::from_u64(r);
        let class = i.code & 7;
        let op = i.code & 0xf0;
        let is_k = i.code & 0x08 == 0;
        if (class == 0x04 || class == 0x07) && (op == 0x30 || op == 0x90) && is_k && i.imm == 0 {
            v.push(pc);
        }
    }
    v
}

fn div_zero_programs() -> Vec<(&'static str, Vec<u64>)> {
    // r0 = *(u64 *)(r1 + 0); r2 = 0; r0 <op>= r2; exit
    let mk = |insn: u64| prog![ldx(Size::DW, R0, R1, 0), mov64_imm(R2, 0), insn, exit()];
    vec![
        ("udiv64", mk(alu64_reg(Alu::Div, R0, R2))),
        ("umod64", mk(alu64_reg(Alu::Mod, R0, R2))),
        ("udiv32", mk(alu32_reg(Alu::Div, R0, R2))),
        ("umod32", mk(alu32_reg(Alu::Mod, R0, R2))),
        ("sdiv64", mk(sdiv64_reg(R0, R2))),
        ("smod64", mk(smod64_reg(R0, R2))),
        ("sdiv32", mk(alu32_reg_off(Alu::Div, R0, R2, 1))),
        ("smod32", mk(alu32_reg_off(Alu::Mod, R0, R2, 1))),
    ]
}

/// 32-bit register-form ALU with an explicit offset field (1 = signed div/mod).
fn alu32_reg_off(op: Alu, dst: u8, src: u8, off: i16) -> u64 {
    let w = alu32_reg(op, dst, src);
    // clear the offset field (bits 16..32) and set `off`
    (w & !(0xffffu64 << 16)) | ((off as u16 as u64) << 16)
}

#[test]
fn division_by_known_zero_register_stays_legal() {
    let inputs = [
        ctx_input(&[0]),
        ctx_input(&[7]),
        ctx_input(&[0xffff_ffff_ffff_fff9]),
        ctx_input(&[0x1_8000_0001]),
    ];
    for (name, p) in div_zero_programs() {
        for popt in ["", "!const_prop", "!const_prop,!phi,!zext_elim,!dce"] {
            let out = compile_opts(&p, popt, 10).unwrap_or_else(|e| panic!("{name} ({popt}): {e}"));
            let bad = has_div_by_imm_zero(&out);
            assert!(bad.is_empty(), "{name} ({popt}): div/mod by immediate 0 at {bad:?}\n{}", disasm(&out));
            for input in &inputs {
                let (a, b) = (run(&p, input), run(&out, input));
                if let Err(m) = compare(&a, &b) {
                    panic!("{name} ({popt}): {m}\noriginal:\n{}rewritten:\n{}", disasm(&p), disasm(&out));
                }
            }
        }
    }
}

/// A divisor whose low 32 bits are zero but is not zero as a 64-bit value:
/// the 32-bit forms truncate it to the immediate 0.
#[test]
fn division_32bit_by_register_with_zero_low_half() {
    let mk = |insn: u64| {
        prog![
            ldx(Size::DW, R0, R1, 0),
            ld_imm64(R2, 0x1_0000_0000),
            insn,
            exit()
        ]
    };
    let cases = [
        ("udiv32", mk(alu32_reg(Alu::Div, R0, R2))),
        ("umod32", mk(alu32_reg(Alu::Mod, R0, R2))),
        ("sdiv32", mk(alu32_reg_off(Alu::Div, R0, R2, 1))),
        ("smod32", mk(alu32_reg_off(Alu::Mod, R0, R2, 1))),
    ];
    for (name, p) in cases {
        for popt in ["", "!const_prop"] {
            let out = compile_opts(&p, popt, 10).unwrap_or_else(|e| panic!("{name} ({popt}): {e}"));
            let bad = has_div_by_imm_zero(&out);
            assert!(bad.is_empty(), "{name} ({popt}): div/mod by immediate 0 at {bad:?}\n{}", disasm(&out));
            for w in [0u64, 7, 0xffff_ffff_ffff_fff9, 0x1_8000_0001] {
                let input = ctx_input(&[w]);
                if let Err(m) = compare(&run(&p, &input), &run(&out, &input)) {
                    panic!("{name} ({popt}): {m}");
                }
            }
        }
    }
}

/// Control (passes before and after): non-zero constant divisors keep the
/// efficient immediate form.
#[test]
fn division_by_nonzero_constant_is_still_an_immediate() {
    let p = prog![
        ldx(Size::DW, R0, R1, 0),
        mov64_imm(R2, 7),
        alu64_reg(Alu::Div, R0, R2),
        exit()
    ];
    let out = compile(&p).unwrap();
    assert!(
        out.iter().any(|&r| {
            let i = BpfInsn::from_u64(r);
            i.code == 0x37 && i.imm == 7
        }),
        "{}",
        disasm(&out)
    );
}

/// Same class: a register shift count is taken modulo the width, but the
/// verifier rejects an immediate shift count >= the width ("invalid shift").
#[test]
fn shift_by_known_register_out_of_range_stays_legal() {
    for (name, mk) in [
        ("lsh64", alu64_reg(Alu::Lsh, R0, R2)),
        ("rsh64", alu64_reg(Alu::Rsh, R0, R2)),
        ("arsh64", alu64_reg(Alu::Arsh, R0, R2)),
        ("lsh32", alu32_reg(Alu::Lsh, R0, R2)),
        ("rsh32", alu32_reg(Alu::Rsh, R0, R2)),
        ("arsh32", alu32_reg(Alu::Arsh, R0, R2)),
    ] {
        let width = if name.ends_with("32") { 32 } else { 64 };
        for count in [width, width + 5, 70, 255] {
            let p = prog![ldx(Size::DW, R0, R1, 0), mov64_imm(R2, count), mk, exit()];
            for popt in ["", "!const_prop"] {
                let out = compile_opts(&p, popt, 10).unwrap_or_else(|e| panic!("{name} {count} ({popt}): {e}"));
                for &pc in &[0usize, 1, 2, 3, 4] {
                    if let Some(&r) = out.get(pc) {
                        let i = BpfInsn::from_u64(r);
                        let (class, op, k) = (i.code & 7, i.code & 0xf0, i.code & 0x08 == 0);
                        if (class == 4 || class == 7) && matches!(op, 0x60 | 0x70 | 0xc0) && k {
                            assert!(
                                (i.imm as u32) < width as u32,
                                "{name} {count} ({popt}): shift by immediate {}\n{}",
                                i.imm,
                                disasm(&out)
                            );
                        }
                    }
                }
                for w in [1u64, 0x8000_0000_0000_0001, 0xffff_ffff_ffff_ffff] {
                    let input = ctx_input(&[w]);
                    if let Err(m) = compare(&run(&p, &input), &run(&out, &input)) {
                        panic!("{name} {count} ({popt}): {m}");
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------
// (d) exception callbacks: code that no path from pc 0 reaches
// ------------------------------------------------------------------------

/// A program the verifier accepts has no instruction unreachable from pc 0
/// except a subprogram entered another way, e.g. the exception callback
/// named by a BTF decl tag on the main function (st/exceptions*.bpf.o).
/// The lifter used to drop such code silently. The output then lacked the
/// callback, libbpf's func_info remap dropped its record, and the kernel
/// rejected the load ("exception callback type id not found in func_info").
/// ePass cannot compile subprograms yet, so the lifter must refuse the
/// program (fail open: the loader loads the original).
#[test]
fn code_unreachable_from_the_entry_is_refused() {
    use epass_core::ErrorKind;
    // main: `r1 = 25; call <bpf_throw>; w0 = 0; exit`, then the callback
    // (`r0 = r1; exit`) that only the BTF tag reaches.
    let p = prog![
        mov64_imm(R1, 25),
        call(7),
        mov32_imm(R0, 0),
        exit(),
        mov64_reg(R0, R1),
        exit(),
    ];
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 28);
    let ctx = Ctx::new(&heap, limits(), Level::Error).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let r = lift(&insns, &facts, &ctx);
    match r {
        Err(e) => assert_eq!(e.kind, ErrorKind::Unsupported, "{e}"),
        Ok(_) => panic!("unreachable code was dropped silently"),
    };
}

/// Control (passes before and after): fully reachable programs are unaffected.
#[test]
fn reachable_programs_still_lift() {
    let p = prog![
        ldx(Size::W, R0, R1, 0),
        jmp_imm(Jmp::Jeq, R0, 0, 1),
        mov64_imm(R0, 1),
        exit(),
    ];
    assert!(compile(&p).is_ok());
}

// ------------------------------------------------------------------------
// (e) lifter checks that are stricter than the kernel
// ------------------------------------------------------------------------

fn lift_error(p: &[u64]) -> Option<epass_core::Error> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 28);
    let ctx = Ctx::new(&heap, limits(), Level::Error).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let facts = DefaultFacts::default();
    let r = lift(&insns, &facts, &ctx);
    r.err()
}

fn calls_helper(p: &[u64], id: i32) -> bool {
    p.iter().any(|&r| {
        let i = BpfInsn::from_u64(r);
        i.code == 0x85 && i.src == 0 && i.imm == id
    })
}

/// `bpf_{sk,inode,task,cgrp}_storage_get` take four arguments and
/// `bpf_timer_set_callback` two (include/uapi/linux/bpf.h); the built-in
/// table said five and three, so the lifter demanded r5 (resp. r3) and
/// refused programs that never set it
/// (bpf_dctcp_init, bench_local_storage_create, cgrp_ls_recursion, ...).
#[test]
fn helper_table_argument_counts_match_the_uapi() {
    use epass_core::facts::default_helper;
    for (id, n) in [(107, 4), (145, 4), (156, 4), (210, 4), (170, 2)] {
        assert_eq!(default_helper(id).map(|s| s.nargs), Some(n), "helper {id}");
    }
    // `bpf_task_storage_get(map, task, NULL, flags)`: r5 is never set.
    let p = prog![
        ld_map_fd(R1, 1),
        ldx(Size::DW, R2, R1, 0),
        mov64_imm(R3, 0),
        mov64_imm(R4, 1),
        call(156),
        exit(),
    ];
    assert!(lift_error(&p).is_none(), "{:?}", lift_error(&p));
}

/// A struct_ops hook that returns void: `exit` without r0 set is accepted by
/// the verifier (bpf_cubic_state, bpf_dctcp_state, tcp_ca_*).
#[test]
fn exit_without_r0_is_passed_through() {
    let p = prog![
        ldx(Size::DW, R2, R1, 8),
        jmp_imm(Jmp::Jne, R2, 4, 1),
        st(Size::W, R1, 0, 0),
        exit(),
    ];
    for popt in ["", "!const_prop,!phi,!zext_elim,!dce"] {
        let out = compile_opts(&p, popt, 10).unwrap_or_else(|e| panic!("({popt}): {e}"));
        // Same register reads as the original: ePass adds none.
        assert_eq!(
            epass_interp::uninit_reads(&out).len(),
            epass_interp::uninit_reads(&p).len(),
            "({popt}) {}",
            disasm(&out)
        );
    }
}

/// The kernel prunes branches it can prove never taken, so an accepted
/// program may read an uninitialized register (or write r10) on such a path
/// (verifier_bounds_deduction_non_const, verifier_bounds, ...). The lifter
/// refused them. Such a read is lifted as a call to an invalid helper (the
/// libbpf poison): the verifier rejects it exactly when the path is
/// feasible, as it did for the original instruction.
#[test]
fn uninitialized_read_on_a_conditional_path_is_lifted() {
    // r0 >= 3 and r0 == 2 cannot both hold: the verifier never reaches
    // `r0 -= r1` (r1 was clobbered by the call).
    let p = prog![
        call(5),
        jmp_imm(Jmp::Jlt, R0, 3, 2),
        mov64_imm(R2, 2),
        jmp_reg(Jmp::Jeq, R0, R2, 2),
        mov64_imm(R0, 0),
        exit(),
        alu64_reg(Alu::Sub, R0, R1),
        exit(),
    ];
    for popt in ["", "!const_prop,!phi,!zext_elim,!dce"] {
        let out = compile_opts(&p, popt, 10).unwrap_or_else(|e| panic!("({popt}): {e}"));
        assert!(calls_helper(&out, 0xbad2310), "({popt}) no poison call\n{}", disasm(&out));
        assert!(epass_interp::uninit_reads(&out).is_empty(), "({popt}) {}", disasm(&out));
        for input in [ctx_input(&[0]), ctx_input(&[9])] {
            assert!(compare(&run(&p, &input), &run(&out, &input)).is_ok(), "({popt})");
        }
    }
}

#[test]
fn write_to_r10_on_a_conditional_path_is_lifted() {
    // verifier_bounds/bounds_deduct_positive_overlap: `r10 = 0` is dead.
    let p = prog![
        call(7),
        movsx64(R0, R0, 8),
        mov64_imm(R1, -256),
        jmp_reg(Jmp::Jgt, R0, R1, 2),
        jmp_imm(Jmp::Jlt, R0, 0x80, 1),
        mov64_imm(R10, 0),
        mov64_imm(R0, 0),
        exit(),
    ];
    for popt in ["", "!const_prop,!phi,!zext_elim,!dce"] {
        let out = compile_opts(&p, popt, 10).unwrap_or_else(|e| panic!("({popt}): {e}"));
        assert!(calls_helper(&out, 0xbad2310), "({popt}) no poison call\n{}", disasm(&out));
        // No ALU or load writes r10 (stores use it only as a base).
        let writes_r10 = out.iter().any(|&r| {
            let i = BpfInsn::from_u64(r);
            matches!(i.code & 7, 0x04 | 0x07 | 0x01) && i.dst == 10
        });
        assert!(!writes_r10, "({popt}) writes r10\n{}", disasm(&out));
    }
}

/// Control (passes before and after): a read that executes on every path (a
/// block that dominates every exit) is invalid for the verifier too: still refused early, so the loader
/// loads the original and the kernel reports its own error.
#[test]
fn unconditional_invalid_reads_and_writes_stay_refused() {
    use epass_core::ErrorKind;
    for (name, p) in [
        ("uninitialized read", prog![mov64_reg(R0, R6), exit()]),
        ("write to r10", prog![mov64_imm(R10, 0), mov64_imm(R0, 0), exit()]),
        ("helper argument", prog![call(5), call(1), exit()]),
    ] {
        let e = lift_error(&p).unwrap_or_else(|| panic!("{name}: lifted"));
        assert_eq!(e.kind, ErrorKind::InvalidInput, "{name}: {e}");
    }
}

/// `r1 = addr_space_cast(r2, 0, 1)` (BPF_ALU64|BPF_MOV|BPF_X, off = 1,
/// imm = 1 or 1 << 16) is accepted by check_alu_op in a program with an
/// arena (st/arena_*, verifier_arena*): it was refused as "reserved fields
/// in mov". It is passed through unchanged.
#[test]
fn addr_space_cast_is_passed_through() {
    let cast = |dst: u8, src: u8, imm: i32| BpfInsn::new(0xbf, dst, src, 1, imm).to_u64();
    for imm in [1, 1 << 16] {
        let p = prog![
            ldx(Size::DW, R2, R1, 0),
            cast(R3, R2, imm),
            ldx(Size::DW, R0, R3, 0),
            exit(),
        ];
        for popt in ["", "!const_prop,!phi,!zext_elim,!dce"] {
            let out = compile_opts(&p, popt, 10).unwrap_or_else(|e| panic!("imm={imm} ({popt}): {e}"));
            let casts: Vec<BpfInsn> = out
                .iter()
                .map(|&r| BpfInsn::from_u64(r))
                .filter(|i| i.code == 0xbf && i.off == 1)
                .collect();
            assert_eq!(casts.len(), 1, "imm={imm} ({popt})\n{}", disasm(&out));
            assert_eq!(casts[0].imm, imm);
        }
    }
}

/// `ld_imm64` of a map is not dead code even when its result is unused: it
/// puts the map in the program's used_maps, which the verifier uses to find
/// the arena that `addr_space_cast` requires ("addr_space_cast insn can only
/// be used in a program that has an associated arena"), and the kernel to
/// hold a reference to the map. dce dropped it, and the arena program
/// st/verifier_ldsx.bpf.o/arena_ldsx_exception was rejected after ePass.
#[test]
fn unused_map_reference_is_kept() {
    let cast = |dst: u8, src: u8| BpfInsn::new(0xbf, dst, src, 1, 1).to_u64();
    let p = prog![
        ld_map_fd(R1, 5), // the arena; its value is never used
        mov64_imm(R0, -559038737),
        cast(R0, R0),
        mov64_imm(R1, 1022),
        stx(Size::DW, R0, R1, 0),
        ldxs(Size::B, R0, R0, 0),
        exit(),
    ];
    for popt in ["", "!const_prop,!phi,!zext_elim,!dce"] {
        let out = compile_opts(&p, popt, 10).unwrap_or_else(|e| panic!("({popt}): {e}"));
        assert!(
            out.iter().any(|&r| {
                let i = BpfInsn::from_u64(r);
                i.code == 0x18 && i.src == 1
            }),
            "({popt}) the map reference was dropped\n{}",
            disasm(&out)
        );
    }
}

/// BPF_LOAD_ACQ (imm 0x100) and BPF_STORE_REL (imm 0x110) are STX|ATOMIC
/// instructions of every size (check_atomic_load/check_atomic_store in
/// kernel/bpf/verifier.c); they were "unsupported instruction". They are
/// passed through like the other atomics.
#[test]
fn load_acquire_and_store_release_are_passed_through() {
    for code in [0xd3u8, 0xcb, 0xc3, 0xdb] {
        let load = BpfInsn::new(code, 0, 6, 0, 0x100).to_u64(); // r0 = load_acquire(*(r6 + 0))
        let store = BpfInsn::new(code, 6, 2, 8, 0x110).to_u64(); // store_release(*(r6 + 8), r2)
        let p = prog![
            mov64_reg(R6, R1),
            ldx(Size::DW, R2, R6, 0),
            store,
            load,
            exit(),
        ];
        for popt in ["", "!const_prop,!phi,!zext_elim,!dce"] {
            let out = compile_opts(&p, popt, 10).unwrap_or_else(|e| panic!("code={code:#x} ({popt}): {e}"));
            let imms: Vec<i32> = out
                .iter()
                .map(|&r| BpfInsn::from_u64(r))
                .filter(|i| i.code == code)
                .map(|i| i.imm)
                .collect();
            assert_eq!(imms, vec![0x110, 0x100], "code={code:#x} ({popt})\n{}", disasm(&out));
            // dst/src registers of the load: r0 = load_acquire(*(r6 + 0)); the
            // pointer must still be the register that holds ctx.
            let l = out.iter().map(|&r| BpfInsn::from_u64(r)).find(|i| i.code == code && i.imm == 0x100).unwrap();
            assert_eq!((l.dst, l.src, l.off), (0, 6, 0), "code={code:#x} ({popt})\n{}", disasm(&out));
        }
    }
}

/// Control (passes before and after): a read of a register that is
/// uninitialized on one path, guarded by a correlated branch (the verifier prunes the unguarded path): behavior is
/// unchanged and the output reads no register the original did not read.
#[test]
fn correlated_branch_reads_a_conditionally_defined_register() {
    let p = prog![
        mov64_reg(R6, R1),                // 0
        ldx(Size::W, R7, R6, 0),          // 1
        jmp_imm(Jmp::Jeq, R7, 0, 1),      // 2 -> 4
        ldx(Size::W, R2, R6, 4),          // 3: r2 defined iff r7 != 0
        jmp_imm(Jmp::Jeq, R7, 0, 1),      // 4 -> 6
        stx(Size::DW, R10, R2, -8),       // 5: reads r2 only when r7 != 0
        mov64_imm(R0, 0),                 // 6
        exit(),                           // 7
    ];
    let inputs = [ctx_input(&[0, 0]), ctx_input(&[1 | (0x55 << 32)]), ctx_input(&[2])];
    let orig_bad = epass_interp::uninit_reads(&p).len();
    for popt in ["", "!stack_promote", "!phi", "!const_prop,!phi,!zext_elim,!dce"] {
        for colors in [10u8, 6, 4] {
            let out = compile_opts(&p, popt, colors).unwrap_or_else(|e| panic!("({popt},{colors}): {e}"));
            assert!(
                epass_interp::uninit_reads(&out).len() <= orig_bad,
                "({popt},{colors}) {}",
                disasm(&out)
            );
            for input in &inputs {
                assert!(cmp_for(popt, &run(&p, input), &run(&out, input)).is_ok(), "({popt},{colors})");
            }
        }
    }
}

// ------------------------------------------------------------------------
// differential fuzz of the undef handling
// ------------------------------------------------------------------------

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

/// Random programs in which r3-r5 and r7-r9 are defined on a random subset
/// of the arms of nested diamonds, then live across loops that contain helper
/// calls, and finally reach `bpf_trace_printk(fmt, 8)` as optional
/// arguments (the verifier does not read r3-r5 there). No original read is
/// of an undefined register, so the output must not read one either, for
/// every pass configuration and register budget, and behavior must agree.
#[test]
fn undef_handling_fuzz() {
    let mut checked = 0u32;
    for seed in 1..=1500u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut v: Vec<u64> = vec![mov64_reg(R6, R1)];
        let defs = [R3, R4, R5, R7, R8, R9];
        let ndiam = 1 + rng.below(3);
        for d in 0..ndiam {
            // if (ctx[d] == 0) {A} else {B}
            v.push(ldx(Size::W, R2, R6, (d * 4) as i16));
            let mut a: Vec<u64> = Vec::new();
            let mut b: Vec<u64> = Vec::new();
            for &r in &defs {
                if rng.below(3) == 0 {
                    a.push(ldx(Size::W, r, R6, (16 + 4 * rng.below(8)) as i16));
                }
                if rng.below(3) == 0 {
                    b.push(alu64_imm(Alu::Mov, r, rng.below(100) as i32));
                }
            }
            v.push(jmp_imm(Jmp::Jeq, R2, 0, (b.len() + 1) as i16));
            let blen = b.len();
            v.extend(b);
            v.push(ja(a.len() as i16));
            let _ = blen;
            v.extend(a);
        }
        // Optionally a loop with a helper call (clobbers r1-r5).
        if rng.below(2) == 0 {
            let c = R9;
            let _ = c;
            v.push(mov64_imm(R2, 0));
            // while (r2 < 3) { call 7; r2 += 1 } -- r2 is clobbered by the call,
            // so count in the stack instead.
            v.push(st(Size::DW, R10, -16, 0));
            v.push(ldx(Size::DW, R2, R10, -16)); // 2: head
            v.push(jmp_imm(Jmp::Jge, R2, 3, 5)); // -> exit
            v.push(call(7));
            v.push(ldx(Size::DW, R2, R10, -16));
            v.push(alu64_imm(Alu::Add, R2, 1));
            v.push(stx(Size::DW, R10, R2, -16));
            v.push(ja(-6));
        }
        v.extend(prog![
            st(Size::DW, R10, -8, 0),
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            mov64_imm(R2, 8),
            call(6),
            mov64_imm(R0, 0),
            exit(),
        ]);
        let orig_bad = epass_interp::uninit_reads(&v);
        if !orig_bad.is_empty() {
            continue; // generator slip (a register read before any definition)
        }
        let inputs: Vec<Input> = (0..4u64)
            .map(|k| ctx_input(&[k & 1 | ((k >> 1) << 32), (k * 3) | 1 << 32, 0x1234_5678_9abc]))
            .collect();
        for popt in ["", "!stack_promote", "!phi"] {
            for colors in [10u8, 5] {
                let out = compile_opts(&v, popt, colors)
                    .unwrap_or_else(|e| panic!("seed {seed} ({popt},{colors}): {e}\n{}", disasm(&v)));
                let bad = epass_interp::uninit_reads(&out);
                assert!(bad.is_empty(), "seed {seed} ({popt},{colors}): {bad:?}\n{}\n{}", disasm(&v), disasm(&out));
                for input in &inputs {
                    if let Err(m) = cmp_for(popt, &run(&v, input), &run(&out, input)) {
                        panic!("seed {seed} ({popt},{colors}): {m}\n{}\n{}", disasm(&v), disasm(&out));
                    }
                }
            }
        }
        checked += 1;
    }
    assert!(checked > 1000, "only {checked} programs were usable");
}

/// st/verifier_linked_scalars.bpf.o/spurious_precision_marks, verbatim (22
/// instructions): a loop whose kfunc call reads r2 (an unknown-arity call
/// passes all five registers). On the first iteration r2 is undefined; with
/// `r2 = r7` on the other path the loop-header phi is coalesced into r7,
/// which the output then copied into r2 before the first iteration.
#[test]
fn spurious_precision_marks_reduction() {
    let kf = |id: i32| BpfInsn::new(0x85, 0, 2, 0, id).to_u64();
    let p = prog![
        mov64_reg(R6, R10),
        alu64_imm(Alu::Add, R6, -8),
        mov64_reg(R1, R6),
        mov64_imm(R2, 0),
        mov64_imm(R3, 10),
        kf(82152),
        mov64_reg(R1, R6),
        kf(82153),
        jmp_imm(Jmp::Jeq, R0, 0, 9),
        ldx(Size::W, R7, R0, 0),
        ldx(Size::W, R8, R0, 0),
        jmp_reg(Jmp::Jgt, R7, R8, 2),
        mov64_reg(R2, R7),
        ja(1),
        call(7),
        jmp_imm(Jmp::Jle, R7, 42, 0),
        jmp_imm(Jmp::Jle, R7, 0xffff_ffffu32 as i32, 0),
        ja(-12),
        mov64_reg(R1, R6),
        kf(82150),
        mov32_imm(R0, 0),
        exit(),
    ];
    assert!(epass_interp::uninit_reads(&p).is_empty(), "{:?}", epass_interp::uninit_reads(&p));
    for popt in ["", "!phi", "!const_prop,!phi,!zext_elim,!dce"] {
        for colors in [10u8, 6, 4] {
            let out = compile_opts(&p, popt, colors).unwrap_or_else(|e| panic!("({popt},{colors}): {e}"));
            let bad = epass_interp::uninit_reads(&out);
            assert!(bad.is_empty(), "({popt},{colors}): {bad:?}\n{}", disasm(&out));
        }
    }
}

// ------------------------------------------------------------------------
// Magnitude: `x % y` is bounded by `y` only when `y` is a nonzero constant
// ------------------------------------------------------------------------

/// `x % 0 = x` (BPF ISA, RFC 9669). The magnitude analysis bounded `x % y` by
/// the bits of `y` even when `y` may be 0, so it called a value
/// non-negative that is the full 64-bit `x` when the divisor is 0. Stack
/// provenance then took `r10 - 32 + (x % y)` for a pointer at or above
/// `r10 - 32`, the frame extent missed the bytes the program writes below
/// it, and ePass placed its spill slots there. The program
/// is valid for the verifier (the signed checks bound the offset to
/// [-100, 16]).
fn umod_by_maybe_zero_offsets_the_frame() -> Vec<u64> {
    prog![
        mov64_reg(R6, R1),
        ldx(Size::DW, R2, R6, 0),
        ldx(Size::DW, R3, R6, 8),
        alu64_imm(Alu::And, R3, 15),
        alu64_reg(Alu::Mod, R2, R3), // x % (0..15): x itself when the divisor is 0
        jmp_imm(Jmp::Jsgt, R2, 16, 17),
        jmp_imm(Jmp::Jslt, R2, -100, 16),
        ldx(Size::DW, R7, R6, 16),
        ldx(Size::DW, R8, R6, 24),
        ldx(Size::DW, R9, R6, 32),
        ldx(Size::DW, R4, R6, 40),
        ldx(Size::DW, R5, R6, 48),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -32),
        alu64_reg(Alu::Add, R1, R2),
        st(Size::DW, R1, 0, 77), // r10 - 32 + [-100, 16]
        mov64_reg(R0, R7),
        alu64_reg(Alu::Add, R0, R8),
        alu64_reg(Alu::Add, R0, R9),
        alu64_reg(Alu::Add, R0, R4),
        alu64_reg(Alu::Add, R0, R5),
        alu64_reg(Alu::Add, R0, R2),
        exit(),
        mov64_imm(R0, 0),
        exit()
    ]
}

#[test]
fn magnitude_of_a_remainder_by_a_divisor_that_may_be_zero() {
    use epass_core::analysis::{Cfg, Magnitude};
    use epass_core::ir::{BinOp, Op, Value};
    let p = umod_by_maybe_zero_offsets_the_frame();
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, limits(), Level::Error).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let f = lift(&insns, &DefaultFacts::default(), &ctx).unwrap();
    let cfg = Cfg::compute(&f, &ctx).unwrap();
    let mag = Magnitude::compute(&f, &cfg, &ctx).unwrap();
    let mut seen = 0;
    for b in f.blocks() {
        for i in f.iter_block(b) {
            if let Op::Bin { op: BinOp::UMod, .. } = f.op(i).unwrap() {
                seen += 1;
                assert_eq!(mag.bits(Value::Insn(i)), 64, "x % y is x when y = 0");
            }
        }
    }
    assert_eq!(seen, 1);
}

#[test]
fn spill_slots_stay_clear_of_an_offset_that_a_remainder_computes() {
    let p = umod_by_maybe_zero_offsets_the_frame();
    assert!(epass_interp::uninit_reads(&p).is_empty());
    // divisor 0, offsets r10-48 .. r10-128 in steps of 8 (all inside [-100, 16] + -32)
    let inputs: Vec<Input> = (2..=12u64)
        .map(|k| ctx_input(&[(k * 8).wrapping_neg().wrapping_add(16), 0, 1, 2, 3, 4, 5]))
        .chain([ctx_input(&[5, 3, 1, 2, 3, 4, 5]), ctx_input(&[u64::MAX, 0, 1, 2, 3, 4, 5])])
        .collect();
    for colors in [10u8, 6, 4] {
        match compile_opts(&p, "", colors) {
            Ok(out) => {
                for input in &inputs {
                    if let Err(m) = compare(&run(&p, input), &run(&out, input)) {
                        panic!("colors={colors}: {m}\noriginal:\n{}rewritten:\n{}", disasm(&p), disasm(&out));
                    }
                }
            }
            // The extent is unknown now, so a function that needs spill
            // slots falls back: correct, if not ideal.
            Err(e) => assert!(e.contains("no stack space"), "colors={colors}: {e}"),
        }
    }
}

// ------------------------------------------------------------------------
// Reserved fields: an encoding the lifter does not fully understand is
// refused, never normalised
// ------------------------------------------------------------------------

/// Set the fields of a raw instruction.
fn with(raw: u64, f: impl Fn(&mut BpfInsn)) -> u64 {
    let mut i = BpfInsn::from_u64(raw);
    f(&mut i);
    i.to_u64()
}

/// Every encoding below is one the Linux 6.12 verifier rejects for its
/// reserved fields (or as an unknown opcode). Each is placed in a program
/// that is otherwise valid; the lifter must refuse it (the loader then loads
/// the original and the kernel rejects it as before), where it used to drop
/// the field and re-emit a clean instruction for many of them (a `BPF_JA |
/// BPF_X`, the indirect jump of newer kernels, came out as a direct jump).
/// The control column is the same instruction with the field cleared, which
/// must still lift.
#[test]
fn reserved_fields_are_refused_in_every_class() {
    let ld64 = |src: u8, off: i16| {
        let [a, b] = ld_imm64(R1, 5);
        vec![with(a, |i| {
            i.src = src;
            i.off = off
        }), b]
    };
    let mut cases: Vec<(&str, Vec<u64>, Vec<u64>)> = Vec::new();
    let mut one = |name: &'static str, bad: u64, good: u64| cases.push((name, vec![bad], vec![good]));
    // ALU / ALU64
    one("neg src", with(neg64(R0), |i| i.src = 1), neg64(R0));
    one("neg imm", with(neg64(R0), |i| i.imm = 3), neg64(R0));
    one("neg BPF_X", with(neg64(R0), |i| i.code |= 0x08), neg64(R0));
    one("neg off", with(neg64(R0), |i| i.off = 1), neg64(R0));
    one("bswap src", with(le(R0, 16), |i| i.src = 1), le(R0, 16));
    one("bswap off", with(le(R0, 16), |i| i.off = 2), le(R0, 16));
    one("bswap64 BPF_X", with(bswap(R0, 16), |i| i.code |= 0x08), bswap(R0, 16));
    one("add X imm", with(alu64_reg(Alu::Add, R0, R0), |i| i.imm = 5), alu64_reg(Alu::Add, R0, R0));
    one("add K src", with(alu64_imm(Alu::Add, R0, 5), |i| i.src = 1), alu64_imm(Alu::Add, R0, 5));
    one("add off 1", with(alu64_imm(Alu::Add, R0, 5), |i| i.off = 1), alu64_imm(Alu::Add, R0, 5));
    one("alu32 xor X imm", with(alu32_reg(Alu::Xor, R0, R0), |i| i.imm = 1), alu32_reg(Alu::Xor, R0, R0));
    one("alu op 0xe0", with(alu64_imm(Alu::Add, R0, 5), |i| i.code = 0xe7), alu64_imm(Alu::Add, R0, 5));
    one("alu op 0xf0", with(alu32_imm(Alu::Add, R0, 5), |i| i.code = 0xf4), alu32_imm(Alu::Add, R0, 5));
    one("mov K src", with(mov64_imm(R0, 5), |i| i.src = 1), mov64_imm(R0, 5));
    one("mov K off", with(mov64_imm(R0, 5), |i| i.off = 8), mov64_imm(R0, 5));
    one("mov X imm", with(mov64_reg(R0, R0), |i| i.imm = 2), mov64_reg(R0, R0));
    // LDX / ST / STX
    one("ldx imm", with(ldx(Size::DW, R0, R10, -8), |i| i.imm = 1), ldx(Size::DW, R0, R10, -8));
    one("ldx mode", with(ldx(Size::DW, R0, R10, -8), |i| i.code = 0x41 | 0x18), ldx(Size::DW, R0, R10, -8));
    one("st src", with(st(Size::DW, R10, -8, 1), |i| i.src = 2), st(Size::DW, R10, -8, 1));
    one("st mode", with(st(Size::DW, R10, -8, 1), |i| i.code = 0x02 | 0x18 | 0x80), st(Size::DW, R10, -8, 1));
    one("stx imm", with(stx(Size::DW, R10, R0, -8), |i| i.imm = 7), stx(Size::DW, R10, R0, -8));
    one("stx mode", with(stx(Size::DW, R10, R0, -8), |i| i.code = 0x03 | 0x18 | 0x80), stx(Size::DW, R10, R0, -8));
    // calls
    one("call dst", with(call(5), |i| i.dst = 1), call(5));
    one("helper call off", with(call(5), |i| i.off = 1), call(5));
    one("call BPF_X", with(call(5), |i| i.code |= 0x08), call(5));
    one("call JMP32", with(call(5), |i| i.code = 0x86), call(5));
    one("call src 3", with(call(5), |i| i.src = 3), call(5));
    // a single LD | IMM slot that is not the head of an ld_imm64
    one("ld imm word", 0, mov64_imm(R1, 0));
    let mut jumps: Vec<(&str, u64, u64)> = vec![
        ("ja BPF_X (gotox)", with(ja(0), |i| i.code |= 0x08), ja(0)),
        ("ja src", with(ja(0), |i| i.src = 1), ja(0)),
        ("ja dst", with(ja(0), |i| i.dst = 1), ja(0)),
        ("ja imm", with(ja(0), |i| i.imm = 5), ja(0)),
        ("gotol off", with(gotol(0), |i| i.off = 1), gotol(0)),
        ("jeq K src", with(jmp_imm(Jmp::Jeq, R0, 1, 0), |i| i.src = 1), jmp_imm(Jmp::Jeq, R0, 1, 0)),
        ("jeq X imm", with(jmp_reg(Jmp::Jeq, R0, R0, 0), |i| i.imm = 1), jmp_reg(Jmp::Jeq, R0, R0, 0)),
        ("jmp32 jgt K src", with(jmp32_imm(Jmp::Jgt, R0, 1, 0), |i| i.src = 2), jmp32_imm(Jmp::Jgt, R0, 1, 0)),
        ("jmp op 0xf0", with(jmp_imm(Jmp::Jeq, R0, 1, 0), |i| i.code = 0xf5), jmp_imm(Jmp::Jeq, R0, 1, 0)),
        ("may_goto BPF_X", with(may_goto(0), |i| i.code |= 0x08), may_goto(0)),
        ("may_goto JMP32", with(may_goto(0), |i| i.code = 0xe6), may_goto(0)),
    ];
    for (name, bad, good) in jumps.drain(..) {
        cases.push((name, vec![bad], vec![good]));
    }
    // exit variants replace the final exit
    let exits: Vec<(&str, u64)> = vec![
        ("exit imm", with(exit(), |i| i.imm = 1)),
        ("exit src", with(exit(), |i| i.src = 1)),
        ("exit dst", with(exit(), |i| i.dst = 1)),
        ("exit BPF_X", with(exit(), |i| i.code |= 0x08)),
        ("exit JMP32", with(exit(), |i| i.code = 0x96)),
    ];
    let lifts = |p: &[u64]| -> Result<(), String> {
        let host = StdHost::new();
        let heap = Heap::new(&host, 1 << 26);
        let ctx = Ctx::new(&heap, limits(), Level::Error).unwrap();
        let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
        lift(&insns, &DefaultFacts::default(), &ctx).map(|_| ()).map_err(|e| e.to_string())
    };
    let wrap = |body: &[u64]| -> Vec<u64> {
        let mut p = vec![mov64_imm(R0, 0), st(Size::DW, R10, -8, 0)];
        p.extend_from_slice(body);
        p.push(exit());
        p
    };
    let mut normalised = Vec::new();
    for (name, bad, good) in &cases {
        lifts(&wrap(good)).unwrap_or_else(|e| panic!("{name}: the control must lift: {e}"));
        if lifts(&wrap(bad)).is_ok() {
            normalised.push(*name);
        }
    }
    for (name, bad) in &exits {
        let mut p = wrap(&[]);
        *p.last_mut().unwrap() = *bad;
        if lifts(&p).is_ok() {
            normalised.push(*name);
        }
    }
    let mut p = vec![mov64_imm(R0, 0)];
    p.extend(ld64(0, 3));
    p.push(exit());
    if lifts(&p).is_ok() {
        normalised.push("ld_imm64 off");
    }
    let mut ok = vec![mov64_imm(R0, 0)];
    ok.extend(ld64(0, 0));
    ok.push(exit());
    lifts(&ok).expect("ld_imm64 control");
    assert!(normalised.is_empty(), "lifted although the verifier rejects them: {normalised:?}");
}
