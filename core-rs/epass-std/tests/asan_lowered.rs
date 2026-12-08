//! `heap_asan` on a lowered arena: the sanitizer's checks are ordinary arena
//! accesses, and `arena_lower` (Finalize) maps them onto the substitute array
//! map with everything else. The programs run on the interpreter's map model
//! (no arena): a clean run gives the original's result and no report, each
//! injected error is reported with the same kind as on the native arena.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{prog, run, ArenaDef, Input, Insn, MapDef, RunResult};
use epass_std::StdHost;
use std::collections::BTreeMap;

const FD: u32 = 7;
const SIZE: u64 = 0x20000;
const PAD: u64 = 4096;
const AHDR: u64 = SIZE + PAD;
const SH: u64 = 0x10000;
const HDR: u64 = 0x15000;
const LIM: u64 = SIZE;
const G_BUMP: u64 = 56;
const G_FREES: u64 = 48;
const GLOB: u64 = 64;
const THROW: u64 = -7i64 as u64;
/// A call of `free` in a body (no instruction encodes as all ones).
const FREE_CALL: u64 = u64::MAX;

fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    Insn { code, dst, src, off, imm }.encode()
}
fn cast_k(dst: u8, src: u8) -> u64 {
    raw(0xbf, dst, src, 1, 1)
}
fn ld_global(dst: u8, off: u64) -> [u64; 2] {
    ld_imm64_src(dst, 2, (off << 32) | u64::from(FD))
}

/// main, alloc(size) (a bump pointer in a global; the address is built from
/// a global's, so it is right in both forms), free(p) (counts).
fn program(body: Vec<u64>) -> (Vec<u64>, usize, usize) {
    let alloc = prog![
        ld_global(R2, G_BUMP),
        cast_k(R2, R2),
        ldx(Size::DW, R0, R2, 0),
        mov64_reg(R3, R0),
        alu64_reg(Alu::Add, R3, R1),
        stx(Size::DW, R2, R3, 0),
        ld_global(R4, 0),
        alu64_reg(Alu::Add, R0, R4),
        exit(),
    ];
    let free = prog![
        ld_global(R2, G_FREES),
        cast_k(R2, R2),
        ldx(Size::DW, R3, R2, 0),
        alu64_imm(Alu::Add, R3, 1),
        stx(Size::DW, R2, R3, 0),
        mov64_imm(R0, 0),
        exit(),
    ];
    // main: p = alloc(32); [p+8] = 0x1234; v = [p+8]; body; free(p); return v.
    let head = prog![mov64_imm(R1, 32)];
    let mid = prog![
        jmp_imm(Jmp::Jne, R0, 0, 2),
        mov64_imm(R0, 1),
        exit(),
        mov64_reg(R6, R0),
        cast_k(R7, R6),
        mov64_imm(R2, 0x1234),
        stx(Size::DW, R7, R2, 8),
        ldx(Size::DW, R8, R7, 8),
    ];
    let mut main: Vec<Option<u64>> = Vec::new();
    main.extend(head.iter().map(|&x| Some(x)));
    main.push(None); // call alloc
    main.extend(mid.iter().map(|&x| Some(x)));
    for x in body {
        main.push(if x == FREE_CALL { None } else { Some(x) });
    }
    main.push(Some(mov64_reg(R1, R6)));
    main.push(None);
    main.extend([Some(mov64_reg(R0, R8)), Some(exit())]);
    let a = main.len();
    let fr = a + alloc.len();
    let mut out = Vec::new();
    let mut first = true;
    for (pc, x) in main.iter().enumerate() {
        out.push(match x {
            Some(x) => *x,
            None => {
                let t = if first { a } else { fr };
                first = false;
                call_local((t as i64 - pc as i64 - 1) as i32)
            }
        });
    }
    out.extend(alloc);
    out.extend(free);
    (out, a, fr)
}

fn image() -> Vec<u8> {
    let mut img = vec![0u8; SIZE as usize];
    img[G_BUMP as usize..G_BUMP as usize + 8].copy_from_slice(&0x1000u64.to_le_bytes());
    for (k, b) in img[SH as usize..(SH + LIM / 8) as usize].iter_mut().enumerate() {
        let k = k as u64;
        *b = if k < GLOB / 8 { 0 } else if k >= SH / 8 { 0xf8 } else { 0xf1 };
    }
    img
}

fn native() -> Input {
    Input { arena: Some(ArenaDef { fd: FD, size: SIZE, user_base: (1 << 44) + 0x8000_0000, init: image(), first_page: 0x1000 }), ..Input::default() }
}

fn lowered() -> Input {
    let mut maps = BTreeMap::new();
    maps.insert(FD, MapDef { key_size: 4, value_size: (SIZE + PAD + 4096) as u32 });
    let mut v = image();
    v.resize((AHDR + 8) as usize, 0);
    v[AHDR as usize..].copy_from_slice(&0x1000u64.to_le_bytes());
    let mut map_init = BTreeMap::new();
    map_init.insert(FD, v);
    Input { maps, map_init, ..Input::default() }
}

fn compile(p: &[u64], popt: &str) -> Vec<u64> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, throw_ret: -7, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&insns), gopt, popt, requested: true, func_starts: &[] };
    let out: Vec<u64> = match driver::run(&ctx, &DefaultFacts::default(), &policy, &req) {
        Ok(Outcome::Compiled(o)) => o.insns.iter().map(|i| i.to_u64()).collect(),
        Ok(Outcome::LoadOriginal(e)) => panic!("failed open: {e:?}"),
        Err(e) => panic!("{e}"),
    };
    out
}

fn asan(a: usize, fr: usize, ulo: u64) -> String {
    format!("heap_asan(sh={SH:#x},hdr={HDR:#x},ulo={ulo:#x},lim={LIM:#x},alloc=@{a}:1,free=@{fr}:1,skip=@{a},@{fr})")
}

fn lower() -> String {
    format!("arena_lower(fd={FD},size={SIZE:#x},pad={PAD},hdr={AHDR:#x},alloc=0x7ffffff1,free=0x7ffffff2)")
}

fn hdr_native(r: &RunResult) -> [u64; 2] {
    let w = |k: usize| u64::from_le_bytes(r.arena[HDR as usize + 8 * k..HDR as usize + 8 * k + 8].try_into().unwrap());
    [w(0), w(1)]
}

fn hdr_lowered(r: &RunResult) -> [u64; 2] {
    let v = &r.direct[&FD];
    let w = |k: usize| u64::from_le_bytes(v[HDR as usize + 8 * k..HDR as usize + 8 * k + 8].try_into().unwrap());
    [w(0), w(1)]
}

/// Native with the sanitizer, lowered with it: same r0, same report.
fn both(body: Vec<u64>) -> (RunResult, RunResult) {
    let (p, a, fr) = program(body);
    let orig = run(&p, &native());
    let nat = run(&compile(&p, &asan(a, fr, 0x8000_0000)), &native());
    let low = run(&compile(&p, &format!("{},{}", asan(a, fr, 0), lower())), &lowered());
    assert!(orig.r0().is_some(), "{:?}", orig.outcome);
    assert_eq!(nat.r0(), low.r0());
    assert_eq!(hdr_native(&nat), hdr_lowered(&low));
    (nat, low)
}

#[test]
fn clean_run_lowered() {
    let (nat, low) = both(vec![]);
    assert_eq!(low.r0(), Some(0x1234));
    assert_eq!(hdr_lowered(&low), [0, 0]);
    assert_eq!(nat.r0(), Some(0x1234));
}

/// The first global is at offset 0, so its kernel form is 0 under lowering:
/// it is not NULL, with or without elision.
#[test]
fn a_global_at_offset_0_is_not_null_lowered() {
    let (p, a, fr) = program(prog![ld_global(R2, 0), cast_k(R2, R2), ldx(Size::DW, R3, R2, 0), alu64_reg(Alu::Add, R8, R3)]);
    for e in ["0", "1"] {
        let popt = format!("{},{}", asan(a, fr, 0).replace(")", &format!(",elide={e})")), lower());
        let low = run(&compile(&p, &popt), &lowered());
        assert_eq!(hdr_lowered(&low), [0, 0], "elide={e}");
        assert_eq!(low.r0(), run(&p, &native()).r0());
    }
}

#[test]
fn injected_errors_lowered() {
    let free_p = || vec![mov64_reg(R1, R6), FREE_CALL];
    let cases: Vec<(&str, Vec<u64>, u64)> = vec![
        ("uaf read", [free_p(), vec![ldx(Size::DW, R8, R7, 16)]].concat(), 0xfd),
        ("uaf write", [free_p(), vec![mov64_imm(R2, 1), stx(Size::DW, R7, R2, 8)]].concat(), 0x1fd),
        ("out of object", vec![ldx(Size::DW, R8, R7, 32)], 0xfa),
        ("double free", [free_p(), free_p()].concat(), 0x10),
        ("invalid free", vec![mov64_reg(R1, R6), alu64_imm(Alu::Add, R1, 8), FREE_CALL], 0x11),
        ("null", prog![mov64_imm(R2, 0), cast_k(R3, R2), ldx(Size::DW, R8, R3, 8)], 1),
        ("alias", prog![ld_imm64(R2, 1 << 32), alu64_reg(Alu::Add, R2, R7), ldx(Size::DW, R8, R2, 8)], 3),
    ];
    for (name, body, kind) in cases {
        let (p, a, fr) = program(body);
        let low = run(&compile(&p, &format!("{},{}", asan(a, fr, 0), lower())), &lowered());
        assert_eq!(low.r0(), Some(THROW), "{name}");
        assert_eq!(hdr_lowered(&low), [1, kind], "{name}");
        // Report mode (branch-free checks): the same first kind, and on.
        let rep = asan(a, fr, 0).replace(")", ",mode=report)");
        let low = run(&compile(&p, &format!("{rep},{}", lower())), &lowered());
        assert_ne!(low.r0(), Some(THROW), "{name} report");
        let h = hdr_lowered(&low);
        assert!(h[0] >= 1 && h[1] == kind, "{name} report: {h:?}");
    }
    // Wild pointers, as offsets: never allocated, past the arena.
    for (off, kind) in [(0xc000u64, 0xf1), (0x30000, 2)] {
        let (p, a, fr) = program(prog![ld_global(R2, off), cast_k(R3, R2), ldx(Size::DW, R8, R3, 0)]);
        let low = run(&compile(&p, &format!("{},{}", asan(a, fr, 0), lower())), &lowered());
        assert_eq!(hdr_lowered(&low), [1, kind], "wild {off:#x}");
    }
}
