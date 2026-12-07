//! A function that loses its last reference is not emitted: the loaders of this crate must give the kernel the
//! `func_info` types of the functions that are still there.

use epass_core::bpf::BpfInsn;
use epass_core::facts::DefaultFacts;
use epass_repair::drive::{compile, func_types_of, kept_functions, subprog_starts};

fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> BpfInsn {
    BpfInsn::new(code, dst, src, off, imm)
}

/// main (0): r6 = r1; r1 = 0; if r1 == 0 goto +1; call g; r1 = *(u64 *)(r6 + 0); call f; exit
/// f (7): r0 = r1 * 3; exit          g (10): r0 = r1 + 9; exit
fn program() -> Vec<BpfInsn> {
    vec![
        raw(0xbf, 6, 1, 0, 0),
        raw(0xb7, 1, 0, 0, 0),
        raw(0x15, 1, 0, 1, 0),
        raw(0x85, 0, 1, 0, 6),
        raw(0x79, 1, 6, 0, 0),
        raw(0x85, 0, 1, 0, 1),
        raw(0x95, 0, 0, 0, 0),
        raw(0xbf, 0, 1, 0, 0),
        raw(0x27, 0, 0, 0, 3),
        raw(0x95, 0, 0, 0, 0),
        raw(0xbf, 0, 1, 0, 0),
        raw(0x07, 0, 0, 0, 9),
        raw(0x95, 0, 0, 0, 0),
    ]
}

#[test]
fn the_func_info_types_follow_the_functions_left() {
    let p = program();
    assert_eq!(subprog_starts(&p), vec![0, 7, 10]);
    let c = compile(&p, &DefaultFacts::default(), "", "").unwrap();
    assert_eq!(c.kept, vec![true, true, false], "g lost its only call");
    assert_eq!(kept_functions(&p, &c.offsets), c.kept);
    assert_eq!(subprog_starts(&c.insns).len(), 2);
    assert_eq!(func_types_of(&[21, 22, 23], &p, &c.insns), vec![21, 22]);
    // Without constant folding the call stays and so does every type.
    let c2 = compile(&p, &DefaultFacts::default(), "", "!const_prop").unwrap();
    assert_eq!(c2.kept, vec![true, true, true]);
    assert_eq!(func_types_of(&[21, 22, 23], &p, &c2.insns), vec![21, 22, 23]);
    // The original program and an unrelated one keep their types.
    assert_eq!(func_types_of(&[21, 22, 23], &p, &p), vec![21, 22, 23]);
}
