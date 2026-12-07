//! The repair driver's view of a directive that names no instruction. The passes report it as an error
//! (`clamp`/`remat`: `directive names no instruction`, position = the index); the loop treats exactly that error like
//! a directive that changed nothing (drop it, advance the ladder) and any other compile error as before (give up).

use epass_core::bpf::BpfInsn;
use epass_core::facts::DefaultFacts;
use epass_repair::drive::{compile, is_unresolved_directive};

// A few encoders (this crate does not depend on `epass-interp`).
const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R6: u8 = 6;
const R7: u8 = 7;
const R10: u8 = 10;
fn ins(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    BpfInsn::new(code, dst, src, off, imm).to_u64()
}
fn mov64_reg(d: u8, s: u8) -> u64 {
    ins(0xbf, d, s, 0, 0)
}
fn add64_imm(d: u8, imm: i32) -> u64 {
    ins(0x07, d, 0, 0, imm)
}
fn add64_reg(d: u8, s: u8) -> u64 {
    ins(0x0f, d, s, 0, 0)
}
fn or64_imm(d: u8, imm: i32) -> u64 {
    ins(0x47, d, 0, 0, imm)
}
fn st_w(d: u8, off: i16, imm: i32) -> u64 {
    ins(0x62, d, 0, off, imm)
}
fn ldx_w(d: u8, s: u8, off: i16) -> u64 {
    ins(0x61, d, s, off, 0)
}
fn ldx_b(d: u8, s: u8, off: i16) -> u64 {
    ins(0x71, d, s, off, 0)
}
fn ld_map_fd(d: u8, fd: i32) -> [u64; 2] {
    [ins(0x18, d, 1, 0, fd), ins(0, 0, 0, 0, 0)]
}
fn call(id: i32) -> u64 {
    ins(0x85, 0, 0, 0, id)
}
fn call_local(off: i32) -> u64 {
    ins(0x85, 0, 1, 0, off)
}
fn exit() -> u64 {
    ins(0x95, 0, 0, 0, 0)
}

/// main: `v = map0[ctx.u32[0]]; return sub(v)`; sub: `return map1[a] | 7` (same local layout, as in
/// `epass-std/tests/directive_scope.rs`).
fn twin() -> Vec<BpfInsn> {
    let body = |map: i32, from_ctx: bool| -> Vec<u64> {
        let mut v = vec![mov64_reg(R6, R1), st_w(R10, -4, 0), mov64_reg(R2, R10), add64_imm(R2, -4)];
        v.extend(ld_map_fd(R1, map));
        v.extend([
            call(1),
            mov64_reg(R7, R0),
            if from_ctx { ldx_w(R1, R6, 0) } else { mov64_reg(R1, R6) },
            add64_reg(R7, R1),
            ldx_b(R0, R7, 0),
        ]);
        v
    };
    let mut p = body(0, true);
    p.extend([mov64_reg(R1, R0), call_local(1), exit()]); // call at 12 -> 12 + 1 + 1 = 14, sub = 14..27
    p.extend(body(1, false));
    p.extend([or64_imm(R0, 7), exit()]);
    assert_eq!(p.len(), 27);
    p.into_iter().map(BpfInsn::from_u64).collect()
}

#[test]
fn an_unresolved_directive_is_recognised_and_other_errors_are_not() {
    let p = twin();
    // resolves: an index of main, one of sub
    let a = compile(&p, &DefaultFacts::default(), "", "clamp(size:9:1:63:0)").expect("main index");
    let b = compile(&p, &DefaultFacts::default(), "", "clamp(size:23:1:255:0)").expect("sub index (14 + 9 = 23 is the add)");
    let _ = (a, b);
    for popt in ["clamp(size:999:1:63:0)", "clamp(size:14:0:63:0)", "clamp(nonnull:26:0)", "remat(999:0)", "remat(5:0)"] {
        let e = compile(&p, &DefaultFacts::default(), "", popt).err().unwrap_or_else(|| panic!("{popt} must not compile"));
        assert!(is_unresolved_directive(&e), "{popt}: {e}");
    }
    // other failures are not mistaken for it
    assert!(!is_unresolved_directive("gopt: invalid input: unknown gopt option"));
    let e = compile(&p, &DefaultFacts::default(), "bogus", "clamp(size:9:1:63:0)").err().expect("bad gopt");
    assert!(!is_unresolved_directive(&e), "{e}");
    let e = compile(&p, &DefaultFacts::default(), "", "clamp(size:9:1)").err().expect("bad directive syntax");
    assert!(!is_unresolved_directive(&e), "{e}");
}

#[test]
fn the_same_index_in_main_does_not_change_the_subprogram() {
    let p = twin();
    let base = compile(&p, &DefaultFacts::default(), "", "").unwrap();
    let c = compile(&p, &DefaultFacts::default(), "", "clamp(size:9:1:63:0)").unwrap();
    // the subprogram is the tail after the last `call` target; compare it, masking nothing (it has no calls)
    let sub_start = |ins: &[BpfInsn]| -> usize {
        let k = ins.iter().position(|i| i.code == 0x85 && i.src == 1).unwrap();
        (k as i64 + 1 + i64::from(ins[k].imm)) as usize
    };
    let (sb, sc) = (sub_start(&base.insns), sub_start(&c.insns));
    assert_eq!(base.insns[sb..], c.insns[sc..], "the subprogram must be unchanged");
    assert_ne!(base.insns[..sb], c.insns[..sc], "main must have the guard");
    // origins of the subprogram are global indices of the original (14..27)
    assert!(c.origins[sc..].iter().all(|&o| o == u32::MAX || (14..27).contains(&o)), "{:?}", &c.origins[sc..]);
}
