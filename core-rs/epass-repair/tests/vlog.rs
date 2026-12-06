//! Parser tests. The `fixtures/*.log` files are verbatim verifier logs from
//! Linux 7.2.8 (and 6.12 / 6.6 where the name says so); the "legacy" cases are
//! synthetic: written from knowledge of the pre-6.x log printer (not measured
//! on an old kernel) to show how the dialect differences are absorbed.

use epass_repair::vlog::{parse, Dialect, ErrClass, RegType};

fn fx(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn map_value_range_error_with_register_state() {
    let p = parse(&fx("maskings1_oob.log"));
    assert_eq!(p.dialect, Dialect::Modern);
    assert_eq!(p.fail_insn, Some(39));
    assert_eq!(p.class, ErrClass::MaxOutside { reg: 4 });
    let m = p.mem_op().unwrap();
    assert_eq!((m.is_store, m.size, m.base, m.off), (false, 1, 4, 0));
    let r4 = p.regs.get(&4).unwrap();
    assert_eq!(r4.ty, RegType::MapValue);
    assert_eq!(r4.value_size, Some(1024));
    assert_eq!((r4.umin, r4.umax), (1, 1024));
    assert_eq!(r4.map.as_deref(), Some("data_store"));
    assert!(p.msgs.iter().any(|m| m.starts_with("invalid access to map value, value_size=1024 off=1024 size=1")));
    assert_eq!(p.stats.processed, Some(53));
    assert!(p.stats.verification_time_us.is_some());
}

#[test]
fn unbounded_pointer_offset_and_helper_size_classes() {
    let p = parse(&fx("p_mulbefore_unbounded.log"));
    assert_eq!(p.class, ErrClass::UnboundedPtrOffset { reg: 7 });
    let r7 = p.regs.get(&7).unwrap();
    assert_eq!(r7.ty, RegType::MapValue);
    assert_eq!(r7.umax, 0x7_ffff_fff8);
    assert_eq!(r7.var_off, Some((0, 0x7_ffff_fff8)));
    assert_eq!(p.fail_text.as_deref(), Some("r6 = *(u64 *)(r7 +0)"));

    let p = parse(&fx("masking2_range.log"));
    assert_eq!(p.class, ErrClass::MaxOutside { reg: 1 });
    assert_eq!(p.call_name(), Some("bpf_probe_read_user"));
    let p = parse(&fx("size_neg.log"));
    assert_eq!(p.class, ErrClass::MinNegative { reg: 2 });
    let p = parse(&fx("zero_sized.log"));
    assert!(matches!(p.class, ErrClass::ZeroSizedRead { reg: 2 }), "{:?}", p.class);
}

#[test]
fn null_deref_stack_and_pointer_arithmetic_classes() {
    let p = parse(&fx("map_null.log"));
    assert_eq!(p.class, ErrClass::NullDeref { reg: 0, kind: "map_value_or_null".into() });
    assert_eq!(p.regs.get(&0).unwrap().ty, RegType::MapValueOrNull);
    let p = parse(&fx("stack_read.log"));
    assert!(matches!(p.class, ErrClass::StackUninitRead { off: 0, size: 8, .. }), "{:?}", p.class);
    let p = parse(&fx("stack_varoff.log"));
    assert!(matches!(p.class, ErrClass::StackVarOffset { reg: 1, size: 4 }), "{:?}", p.class);
    let p = parse(&fx("pkt_math.log"));
    assert!(matches!(p.class, ErrClass::PtrArith { .. }), "{:?}", p.class);
}

#[test]
fn complexity_and_loop_classes_do_not_need_state() {
    let p = parse(&fx("too_large.log"));
    assert_eq!(p.class, ErrClass::TooLarge { processed: 1_000_001 });
    assert_eq!(p.stats.limit, Some(1_000_000));
    assert_eq!(p.stats.total_states, Some(9815));
    assert!(p.hottest_insn.is_some());
    let p = parse(&fx("infinite_loop.log"));
    assert_eq!(p.class, ErrClass::InfiniteLoop { at: 52 });
    assert_eq!(p.fail_insn, Some(52));
}

#[test]
fn level2_partial_state_lines_are_merged_and_from_lines_replace() {
    // 6.12 / 7.2.8 print only the registers touched since the last print before an instruction.
    let log = "0: R1=ctx() R10=fp0\n0: (b7) r2 = 5                       ; R2=5\n\
               1: (b7) r3 = 7                       ; R3=7\n\
               2: R2_w=5 R4=scalar(smin=0,smax=umax=100,var_off=(0x0; 0x7f))\n2: (0f) r1 += r4\n\
               math between ctx pointer and register with unbounded min value is not allowed\nprocessed 3 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n";
    let p = parse(log);
    assert_eq!(p.fail_insn, Some(2));
    assert_eq!(p.regs.get(&3).map(|r| r.umax), Some(7), "r3 survives the partial line");
    assert_eq!(p.regs.get(&4).map(|r| (r.umin, r.umax)), Some((0, 100)));
    assert!(p.regs.get(&1).unwrap().ty.is_pointer());
    // a `from A to B:` line is a full state and replaces everything
    let log2 = "0: R1=ctx() R10=fp0\n0: (b7) r2 = 5                       ; R2=5\n\
               from 0 to 4: R1=ctx() R5=scalar() R10=fp0\n4: (bf) r3 = r2\nR2 !read_ok\nprocessed 3 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n";
    let q = parse(log2);
    assert!(!q.regs.contains_key(&2), "from-lines replace the state");
    assert!(q.regs.contains_key(&5));
}

#[test]
fn level2_full_state_lines_are_exact() {
    let log = "0: R1=ctx() R10=fp0\n0: (b7) r2 = 5                       ; R2=5\n\
               1: R1=ctx() R2=5 R10=fp0\n1: (85) call bpf_ktime_get_ns#5\n\
               2: R0=scalar() R10=fp0\n2: (bf) r3 = r0\nR3 !read_ok\nprocessed 3 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n";
    let p = parse(log);
    assert!(p.full_state);
    assert_eq!(p.fail_insn, Some(2));
    assert_eq!(p.regs.get(&0).unwrap().ty, RegType::Scalar);
    assert!(!p.regs.contains_key(&2), "exact state replaces, not merges");
    assert_eq!(p.class, ErrClass::UninitReg { reg: 3 });
}

#[test]
fn legacy_dialect_is_normalised() {
    // Synthetic pre-6.x style: inv(...), umax_value, liveness suffixes, "unsigned index or mask".
    let log = "0: R1=ctx(id=0,off=0,imm=0) R10=fp0\n\
        0: (85) call bpf_map_lookup_elem#1\n\
        1: R0_w=map_value_or_null(id=1,off=0,ks=4,vs=64,imm=0)\n\
        1: (15) if r0 == 0x0 goto pc+3\n\
        2: R0_w=map_value(id=0,off=0,ks=4,vs=64,imm=0) R1_w=inv(id=0,smin_value=-1,umax_value=255,var_off=(0x0; 0xffffffff))\n\
        2: (0f) r0 += r1\n\
        3: R0_w=map_value(id=0,off=0,ks=4,vs=64,umax_value=255,var_off=(0x0; 0xff)) R1_w=inv(id=0,umax_value=255,var_off=(0x0; 0xff))\n\
        3: (71) r0 = *(u8 *)(r0 +0)\n\
        R0 min value is negative, either use unsigned index or mask\n\
        processed 3 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n";
    let p = parse(log);
    assert_eq!(p.dialect, Dialect::Legacy);
    assert_eq!(p.class, ErrClass::MinNegative { reg: 0 });
    let r0 = p.regs.get(&0).unwrap();
    assert_eq!(r0.ty, RegType::MapValue);
    assert_eq!((r0.value_size, r0.umax), (Some(64), 255));
    let r1 = p.regs.get(&1).unwrap();
    assert_eq!(r1.ty, RegType::Scalar);
    assert_eq!(r1.umax, 255);
}

#[test]
fn unknown_messages_never_panic() {
    let p = parse("garbage\n12: (zz) nonsense\nfrobnicate failed\n");
    assert_eq!(p.class, ErrClass::Other);
    let p = parse("");
    assert_eq!(p.fail_insn, None);
    let p = parse("5: R1=wat(x=1,y=2) R2=\n5: (95) exit\n");
    assert_eq!(p.regs.get(&1).map(|r| r.ty.clone()), Some(RegType::Other("wat".into())));
}

#[test]
fn verdict_on_the_same_line_as_a_branch() {
    let log = "64: (2d) if r5 > r1 goto pc+11 BPF program is too large. Processed 1000001 insn\nverification time 674409 usec\nprocessed 1000001 insns (limit 1000000) max_states_per_insn 34 total_states 9816 peak_states 287 mark_read 0\n";
    let p = parse(log);
    assert_eq!(p.class, ErrClass::TooLarge { processed: 1_000_001 });
    assert_eq!(p.fail_insn, Some(64));
    assert_eq!(p.fail_text.as_deref(), Some("if r5 > r1 goto pc+11"));
}

// ------------------------------------------------ Linux 6.12 logs
// `maskings1_612.log` and `ksnoop_frames_612.log` are verbatim 6.12.120 logs (level 2). On 6.x the
// state before an instruction that follows `mark_precise:` output is a partial line (`38: R2_w=1 R4_w=...`,
// only the registers the previous instruction changed); programs with subprograms print the state of
// the current frame with a `frameN:` prefix.

#[test]
fn linux_6_12_partial_state_lines_are_merged_into_the_last_full_state() {
    let p = parse(&fx("maskings1_612.log"));
    assert_eq!(p.dialect, Dialect::Modern);
    assert_eq!(p.fail_insn, Some(38));
    assert_eq!(p.class, ErrClass::MaxOutside { reg: 4 });
    assert!(p.full_state, "a full state was printed first and everything after it is merged");
    // R4 comes from the partial line printed right before insn 38 (`R4_w=map_value(..off=1,..)`)
    let r4 = p.regs.get(&4).expect("R4 before insn 38");
    assert_eq!(r4.ty, RegType::MapValue);
    assert_eq!((r4.off, r4.umax, r4.value_size), (1, 1023, Some(1024)));
    // R2 (=1) is in the same partial line; registers that were not printed again keep their older state
    assert_eq!(p.regs.get(&2).map(|r| r.imm), Some(Some(1)));
    assert_eq!(p.regs.get(&6).map(|r| r.ty.clone()), Some(RegType::Scalar));
    assert!(p.msgs.iter().all(|m| !m.starts_with("mark_precise")), "{:?}", p.msgs);
    assert_eq!(p.msgs.last().map(String::as_str), Some("R4 max value is outside of the allowed memory range"));
    assert_eq!(p.stats.processed, Some(52));
}

#[test]
fn linux_6_12_frames_keep_their_own_registers() {
    let p = parse(&fx("ksnoop_frames_612.log"));
    assert_eq!(p.fail_insn, Some(624));
    assert_eq!(p.class, ErrClass::NullDeref { reg: 0, kind: "map_value_or_null".into() });
    assert!(p.full_state);
    // the failing instruction runs in frame 1: its R0 is the lookup result, R8 is the zero it compares with
    assert_eq!(p.regs.get(&0).unwrap().ty, RegType::MapValueOrNull);
    assert_eq!(p.regs.get(&8).map(|r| r.imm), Some(Some(0)));
    // the caller's registers do not leak into the callee's state and the other way round: R2 of frame 0
    // was 0 at the call, the callee overwrote its own R2 (`r2 += -144`, a frame pointer)
    assert_eq!(p.regs.get(&2).map(|r| r.ty.clone()), Some(RegType::Fp));
}
