//! `arena_lower`: an arena program on one array map.
//!
//! Shape tests run the pass on `.epir` text. Differential tests compile
//! assembled arena programs through the driver and run the original on the
//! interpreter's arena model and the output on a map with the substitute
//! layout (arena bytes, `pad` slack, allocator header): r0 and the arena's
//! bytes must agree. The interpreter cannot run the original against the
//! substitute map or the output against the arena, so the two halves meet
//! only in the values the program computes and the memory it leaves; what
//! depends on the kernel (the verifier's acceptance of the masked accesses
//! and of the inline allocator, concurrency) is tested in a guest.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::{Facts, RetClass, Sig};
use epass_core::ir::parse::parse;
use epass_core::ir::print::print;
use epass_core::ir::verify::verify;
use epass_core::ir::Function;
use epass_core::pm::{Options, PassCx, Pipeline, Policy};
use epass_core::{Ctx, ErrorKind, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::prog;
use epass_interp::{run, uninit_reads, ArenaDef, Input, Insn, Kfunc, MapDef, RunResult};
use epass_std::{disasm, StdHost};
use std::collections::BTreeMap;

const FD: u32 = 7;
const SIZE: u64 = 1 << 20;
const PAD: u64 = 4096;
const HDR: u64 = SIZE + PAD;
const ALLOC: i32 = 0x7fff_fff1;
const FREE: i32 = 0x7fff_fff2;

fn popt() -> String {
    format!("arena_lower(fd={FD},size={SIZE},pad={PAD},hdr={HDR},alloc={ALLOC:#x},free={FREE:#x})")
}

// ------------------------------------------------------------------ helpers

fn text_of(f: &Function<'_>) -> String {
    let mut s = String::new();
    print(&mut s as &mut dyn std::fmt::Write, f).unwrap();
    s
}

/// Facts with the prototypes of the two kfuncs (what the loader passes).
struct ArenaFacts;
impl Facts for ArenaFacts {
    fn kfunc(&self, id: i32, _fd: i16) -> Option<Sig> {
        match id {
            ALLOC => Some(Sig { nargs: 5, optional_from: 5, ret: RetClass::Scalar }),
            FREE => Some(Sig { nargs: 3, optional_from: 3, ret: RetClass::Void }),
            _ => None,
        }
    }
    fn allow_unknown_calls(&self) -> bool {
        true
    }
}

/// Parse, run `arena_lower` with `args`, validate, print.
fn lower_ir(src: &str, args: &str) -> String {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 28);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Debug).unwrap();
    let mut f = parse(src, &heap, &ctx).unwrap();
    verify(&f, &ctx, false).unwrap();
    let info = epass_core::pm::find("arena_lower").unwrap();
    let opts = Options::default();
    let cx = PassCx { ctx: &ctx, facts: &ArenaFacts, opts: &opts, starts: &[] };
    (info.run)(&mut f, &cx, Some(args)).unwrap();
    verify(&f, &ctx, false).unwrap_or_else(|e| panic!("invalid IR: {e}\n{}", text_of(&f)));
    text_of(&f)
}

/// Parse and run `arena_lower`; the pass's error.
fn lower_ir_err(src: &str, args: &str) -> epass_core::Error {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 28);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Debug).unwrap();
    let mut f = parse(src, &heap, &ctx).unwrap();
    verify(&f, &ctx, false).unwrap();
    let info = epass_core::pm::find("arena_lower").unwrap();
    let opts = Options::default();
    let cx = PassCx { ctx: &ctx, facts: &ArenaFacts, opts: &opts, starts: &[] };
    match (info.run)(&mut f, &cx, Some(args)) {
        Ok(()) => panic!("the pass accepted:\n{}", text_of(&f)),
        Err(e) => e,
    }
}

fn args() -> String {
    let p = popt();
    p["arena_lower(".len()..p.len() - 1].to_string()
}

fn compile(p: &[u64], facts: &dyn Facts, popt: &str, colors: u8) -> Result<Vec<u64>, String> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Warn).unwrap();
    let insns: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let policy = Policy::permissive(&heap);
    let gopt = Gopt { check: true, verify_each: true, ra_colors: colors, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&insns), gopt, popt, requested: true, func_starts: &[] };
    let res = match driver::run(&ctx, facts, &policy, &req) {
        Ok(Outcome::Compiled(o)) => Ok(o.insns.iter().map(|i| i.to_u64()).collect()),
        Ok(Outcome::LoadOriginal(e)) => Err(format!("failed open: {e:?}")),
        Err(e) => Err(format!("{e}")),
    };
    res
}

fn text(p: &[u64]) -> String {
    let v: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    disasm::program(&v)
}

fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    Insn { code, dst, src, off, imm }.encode()
}
/// `dst = addr_space_cast(src, 0, 1)`: to the kernel form.
fn cast_kern(dst: u8, src: u8) -> u64 {
    raw(0xbf, dst, src, 1, 1)
}
/// `dst = addr_space_cast(src, 1, 0)`: to the user form.
fn cast_user(dst: u8, src: u8) -> u64 {
    raw(0xbf, dst, src, 1, 1 << 16)
}
/// `dst = &arena_global` (user form), as libbpf relocates `.addr_space.1`.
fn global(dst: u8, off: u32) -> [u64; 2] {
    ld_imm64_src(dst, 2, u64::from(FD) | (u64::from(off) << 32))
}
fn kcall(id: i32) -> u64 {
    raw(0x85, 0, 2, 0, id)
}
/// `r0 = bpf_arena_alloc_pages(&arena, addr, cnt, -1, flags)`.
fn alloc(addr: i32, cnt: i32, flags: i32) -> Vec<u64> {
    prog![ld_map_fd(R1, FD), mov64_imm(R2, addr), mov64_imm(R3, cnt), mov64_imm(R4, -1), mov64_imm(R5, flags), kcall(ALLOC)]
}
/// `bpf_arena_free_pages(&arena, ptr, cnt)`.
fn free(ptr: u8, cnt: i32) -> Vec<u64> {
    prog![ld_map_fd(R1, FD), mov64_reg(R2, ptr), mov64_imm(R3, cnt), kcall(FREE)]
}

/// Globals of the tests: u64 5, 7, then zeros.
fn globals() -> Vec<u8> {
    let mut g = vec![0u8; 64];
    g[0..8].copy_from_slice(&5u64.to_le_bytes());
    g[8..16].copy_from_slice(&7u64.to_le_bytes());
    g
}

fn native_input(ctx: &[u8]) -> Input {
    let mut kfuncs = BTreeMap::new();
    kfuncs.insert(ALLOC, Kfunc::ArenaAlloc);
    kfuncs.insert(FREE, Kfunc::ArenaFree);
    let mut c = vec![0u8; 256];
    c[..ctx.len()].copy_from_slice(ctx);
    Input {
        ctx: c,
        arena: Some(ArenaDef { fd: FD, size: SIZE, init: globals(), first_page: 4096, ..ArenaDef::default() }),
        kfuncs,
        ..Input::default()
    }
}

/// The substitute map: arena bytes, slack, header with `bump` = 4096.
fn lowered_input(ctx: &[u8]) -> Input {
    let mut maps = BTreeMap::new();
    maps.insert(FD, MapDef { key_size: 4, value_size: (SIZE + PAD + 4096) as u32 });
    let mut v = vec![0u8; (HDR + 8) as usize];
    v[..64].copy_from_slice(&globals());
    v[HDR as usize..].copy_from_slice(&4096u64.to_le_bytes());
    let mut map_init = BTreeMap::new();
    map_init.insert(FD, v);
    let mut c = vec![0u8; 256];
    c[..ctx.len()].copy_from_slice(ctx);
    Input { ctx: c, maps, map_init, ..Input::default() }
}

fn header(r: &RunResult) -> [u64; 5] {
    let v = &r.direct[&FD];
    let w = |k: usize| u64::from_le_bytes(v[HDR as usize + 8 * k..HDR as usize + 8 * k + 8].try_into().unwrap());
    [w(0), w(1), w(2), w(3), w(4)]
}

/// Compile `p` with the pass (with and without kfunc prototypes, at two
/// register budgets), run both forms on each context, compare r0 and the
/// arena bytes. Returns the lowered run of the first context.
fn differential(name: &str, p: &[u64], ctxs: &[&[u8]]) -> RunResult {
    let mut first = None;
    let facts: [&dyn Facts; 2] = [&ArenaFacts, &epass_core::facts::DefaultFacts::default()];
    for facts in facts {
        for colors in [10u8, 5] {
            let out = compile(p, facts, &popt(), colors).unwrap_or_else(|e| panic!("{name}: {e}\n{}", text(p)));
            assert!(uninit_reads(&out).is_empty(), "{name}: uninitialized reads\n{}", text(&out));
            let s = text(&out);
            assert!(!out.iter().any(|&r| r as u8 == 0xbf && (r >> 16) as u16 == 1), "{name}: a cast is left\n{s}");
            assert!(!out.iter().any(|&r| r as u8 == 0x85 && (r >> 12) & 0xf == 2), "{name}: a kfunc call is left\n{s}");
            for c in ctxs {
                let a = run(p, &native_input(c));
                let b = run(&out, &lowered_input(c));
                assert!(a.r0().is_some(), "{name}: original faulted: {:?}", a.outcome);
                assert_eq!(a.r0(), b.r0(), "{name} (colors {colors}): r0 differs\n{s}");
                // The first word of a page on the free list holds its link
                // (zero in the arena, where a freed page is gone).
                let mut lowered = b.direct[&FD][..SIZE as usize].to_vec();
                let mut head = header(&b)[1] & 0xffff_ffff;
                for _ in 0..256 {
                    if head == 0 {
                        break;
                    }
                    let h = head as usize;
                    let next = u64::from_le_bytes(lowered[h..h + 8].try_into().unwrap());
                    lowered[h..h + 8].fill(0);
                    head = next;
                }
                let lowered = lowered.as_slice();
                if a.arena.as_slice() != lowered {
                    let k = a.arena.iter().zip(lowered).position(|(x, y)| x != y).unwrap();
                    panic!("{name}: arena differs at {k:#x}: {:#x} vs {:#x}\n{s}", a.arena[k], lowered[k]);
                }
                if first.is_none() {
                    first = Some(b);
                }
            }
        }
    }
    first.unwrap()
}

// ------------------------------------------------------------------ options

#[test]
fn options_are_checked() {
    let check = |s: &str| (epass_core::pm::find("arena_lower").unwrap().check_args)(Some(s)).map_err(|e| e.kind);
    assert!(check(&args()).is_ok());
    assert!(check("fd=3,size=4096").is_ok(), "pad and hdr have defaults; alloc and free are optional");
    assert!(check("size=4096").is_err(), "fd is required");
    assert!(check("fd=3").is_err(), "size is required");
    assert!(check("fd=3,size=12288").is_err(), "size is a power of 2");
    assert!(check("fd=3,size=1073741824").is_err(), "size is at most 2^29");
    assert!(check("fd=3,size=536870912").is_ok());
    assert!(check("fd=3,size=4096,pad=4").is_err());
    assert!(check("fd=3,size=4096,hdr=4096").is_err(), "the header is past the slack");
    assert!(check("fd=3,size=4096,hdr=8196").is_err(), "8-aligned");
    assert!(check("fd=3,size=4096,hdr=12256").is_err(), "the header fits the last page");
    assert!(check("fd=3,size=4096,hdr=12248").is_ok());
    assert!(check("fd=3,size=4096,fd=4").is_err());
    assert!(check("fd=3,size=4096,color=4").is_err());
    assert!(check("fd=3,size=4096,alloc=0x7ffffff1,free=2147483634").is_ok());
    assert!(check("fd=3,size=4096,alloc=0x80000000").is_err());
    assert!(check("fd=3,size=524288,pages=100").is_ok());
    assert!(check("fd=3,size=524288,pages=0").is_err());
    assert!(check("fd=3,size=524288,pages=129").is_err());
}

#[test]
fn the_pass_is_off_by_default_and_refused_in_the_kernel() {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 20);
    let popt: &'static str = Box::leak(popt().into_boxed_str());
    let p = Policy::permissive(&heap);
    assert!(!Pipeline::build(&p, "", &heap).unwrap().names().any(|n| n == "arena_lower"));
    let names: Vec<_> = Pipeline::build(&p, popt, &heap).unwrap().names().collect();
    let k = names.iter().position(|&n| n == "arena_lower").unwrap();
    assert_eq!(names[k + 1], "lower_throw", "{names:?}");
    // The kernel host: a loader request is denied, a disable is fine.
    let mut kp = Policy::permissive(&heap);
    kp.set_kernel_host().unwrap();
    assert_eq!(Pipeline::build(&kp, popt, &heap).unwrap_err().kind, ErrorKind::Denied);
    assert!(Pipeline::build(&kp, "!arena_lower", &heap).is_ok());
    assert!(Pipeline::build(&kp, "", &heap).is_ok());
    // A kernel policy cannot force or configure it; denying it is fine.
    let mut fp = Policy::parse("+arena_lower", &heap).unwrap();
    assert_eq!(fp.set_kernel_host().unwrap_err().kind, ErrorKind::InvalidInput);
    let mut dp = Policy::parse("-arena_lower", &heap).unwrap();
    assert!(dp.set_kernel_host().is_ok());
    assert!(epass_core::pm::is_loader_only("arena_lower") && !epass_core::pm::is_loader_only("clamp"));
}

// ------------------------------------------------------------- IR shapes

const A: &str = "fd=7,size=1048576,pad=4096,alloc=0x7ffffff1,free=0x7ffffff2";

#[test]
fn casts_become_zero_extensions_and_globals_constants() {
    // %0 = &global+16 (user form); %1 = cast to kernel; %2 = cast back
    let t = lower_ir(
        "func main {\nbb0:\n  %0 = ldsym.map_value_fd 0x1000000007\n  %1 = opaque 0x00010000000121bf(%0)\n  %2 = opaque 0x00000001000112bf(%1)\n  store.u64 [%fp-8], %2\n  ret 0\n}",
        A,
    );
    assert!(!t.contains("opaque") && !t.contains("ldsym.map_value_fd 0x1000000007"), "{t}");
    // the cast of the constant 16 folds away
    assert!(t.contains("store.u64 [%fp-8], 16"), "{t}");
    let t = lower_ir("func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = opaque 0x00010000000121bf(%0)\n  ret %1\n}", A);
    assert!(t.contains("zext.32.64 %0"), "{t}");
}

#[test]
fn loads_and_stores_become_masked_map_value_accesses() {
    let t = lower_ir(
        "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = opaque 0x00010000000121bf(%0)\n  %2 = load.u32 [%1+8]\n  store.u64 [%1+16], %2\n  ret %2\n}",
        A,
    );
    // one heap, one mask shared by both accesses, constant offsets kept
    assert_eq!(t.matches("ldsym.map_value_fd 7").count(), 1, "{t}");
    assert_eq!(t.matches("and.64").count(), 1, "{t}");
    assert!(t.contains("and.64 %1, 0xfffff"), "{t}");
    assert!(t.contains("+8]") && t.contains("+16]"), "{t}");
}

#[test]
fn large_and_negative_offsets_are_added_before_the_mask() {
    let t = lower_ir(
        "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = opaque 0x00010000000121bf(%0)\n  %2 = load.u64 [%1-8]\n  %3 = load.u64 [%1+4089]\n  %4 = load.u64 [%1+4088]\n  %5 = add.64 %2, %3\n  %6 = add.64 %5, %4\n  ret %6\n}",
        A,
    );
    assert!(t.contains("add.64 %1, -8"), "{t}");
    assert!(t.contains("add.64 %1, 4089"), "pad - size < 4089\n{t}");
    assert!(t.contains("+4088]"), "pad - size = 4088 stays a constant offset\n{t}");
    assert_eq!(t.matches("and.64").count(), 3, "{t}");
}

#[test]
fn atomics_get_an_aligned_mask_and_a_register_of_their_own() {
    // lock *(u64 *)(r1 + 8) += r2 on an arena pointer
    let t = lower_ir(
        "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = opaque 0x00010000000121bf(%0)\n  %2 = load.u64 [%arg1+8]\n  opaque 0x00000000000821db(%1, %2)\n  ret 0\n}",
        A,
    );
    assert!(t.contains("and.64 %1, 0xffff8"), "{t}");
    assert!(t.contains("opaque 0x00000000000821db"), "{t}");
    // offset 4 on an 8-byte atomic: misaligned, so it is added before the mask
    let t = lower_ir(
        "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = opaque 0x00010000000121bf(%0)\n  %2 = load.u64 [%arg1+8]\n  opaque 0x00000000000421db(%1, %2)\n  ret 0\n}",
        A,
    );
    assert!(t.contains("add.64 %1, 4") && t.contains("and.64 %4, 0xffff8") && t.contains("opaque 0x00000000000021db"), "{t}");
    // lock *(u64 *)(r1 + 0) += r1: base and value share r1; the base moves to another register
    let t = lower_ir(
        "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = opaque 0x00010000000111bf(%0)\n  opaque 0x00000000000011db(%1)\n  ret 0\n}",
        A,
    );
    assert!(t.contains("opaque 0x00000000000012db") || t.contains("opaque 0x00000000000013db") || t.contains("opaque 0x00000000000014db"), "{t}");
}

#[test]
fn phis_of_arena_pointers_are_arena_pointers() {
    let t = lower_ir(
        "func main {\nbb0:\n  %0 = ldsym.map_value_fd 0x7\n  %1 = ldsym.map_value_fd 0x800000007\n  %2 = load.u64 [%arg1+0]\n  condbr.64.eq %2, 0, bb1, bb2\nbb1:\n  %3 = opaque 0x00010000000121bf(%0)\n  br bb3\nbb2:\n  %4 = opaque 0x00010000000121bf(%1)\n  br bb3\nbb3:\n  %5 = phi [%3, bb1], [%4, bb2]\n  %6 = load.u64 [%5+0]\n  ret %6\n}",
        A,
    );
    assert!(t.contains("phi [0, bb1], [8, bb2]"), "{t}");
    assert!(t.contains("and.64"), "{t}");
}

#[test]
fn a_value_that_may_be_another_pointer_is_left_alone() {
    let t = lower_ir(
        "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  condbr.64.eq %0, 0, bb1, bb2\nbb1:\n  %1 = opaque 0x00010000000121bf(%0)\n  br bb3\nbb2:\n  %2 = add.64 %fp, -8\n  br bb3\nbb3:\n  %3 = phi [%1, bb1], [%2, bb2]\n  %4 = load.u64 [%3+0]\n  ret %4\n}",
        A,
    );
    assert!(!t.contains("and.64"), "{t}");
}

/// A cast of a pointer that is provably not an arena value (another map's
/// value such as a `.bss` variable, the stack, the context, a helper's
/// pointer result; through phis and constant offsets) is refused: natively it
/// names an arena page nothing backs, lowered its low 32 bits would be an
/// offset into the heap (the selftest `arena_htab_asm`).
#[test]
fn a_cast_of_a_pointer_that_is_not_an_arena_value_is_refused() {
    let cast = |v: &str| format!("  %8 = opaque 0x00000001000121bf({v})\n  %9 = load.u64 [%8+0]\n  ret %9\n}}");
    for (what, pre, v) in [
        ("frame", "", "%0"),
        (".bss of another map", "  %1 = ldsym.map_value_fd 0x1000000008\n", "%0"),
        ("another map", "  %1 = ldsym.map_fd 8\n", "%0"),
        ("context", "", "%arg1"),
        ("map_lookup_elem", "  %1 = ldsym.map_fd 8\n  %2 = call helper#1(%1, %fp)\n", "%0"),
    ] {
        let def = match what {
            "frame" => "  %0 = add.64 %fp, -8\n".to_string(),
            "context" => String::new(),
            "map_lookup_elem" => "  %0 = add.64 %2, 8\n".to_string(),
            _ => "  %0 = add.64 %1, 16\n".to_string(),
        };
        let src = format!("func main {{\nbb0:\n  store.u64 [%fp-8], 0\n{pre}{def}{}", cast(v));
        let e = lower_ir_err(&src, A);
        assert_eq!(e.kind, ErrorKind::InvalidInput, "{what}: {e}");
        assert!(format!("{e}").contains("not an arena value"), "{what}: {e}");
    }
    // through a phi with a value of unknown origin
    let src = "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = ldsym.map_value_fd 0x8\n  condbr.64.eq %0, 0, bb1, bb2\nbb1:\n  br bb2\nbb2:\n  %2 = phi [%0, bb0], [%1, bb1]\n  %3 = opaque 0x00000001000121bf(%2)\n  %4 = load.u64 [%3+0]\n  ret %4\n}";
    assert_eq!(lower_ir_err(src, A).kind, ErrorKind::InvalidInput);
    // the ordinary shapes stay accepted: an arena global plus an offset, a loaded pointer, NULL,
    // the alloc kfunc's result, a phi of a global and a loaded pointer
    let src = "func main {\nbb0:\n  %0 = ldsym.map_value_fd 0x1000000007\n  %1 = add.64 %0, 8\n  %2 = opaque 0x00000001000121bf(%1)\n  %3 = load.u64 [%arg1+0]\n  %4 = opaque 0x00000001000121bf(%3)\n  %5 = opaque 0x00000001000121bf(0)\n  %6 = ldsym.map_fd 7\n  %7 = call kfunc#2147483633:0(%6, 0, 1, 0, 0)\n  %8 = opaque 0x00000001000121bf(%7)\n  store.u64 [%2+0], 1\n  store.u64 [%4+0], 2\n  store.u64 [%8+0], 3\n  ret %5\n}";
    let t = lower_ir(src, A);
    assert!(!t.contains("0x00000001000121bf") && t.contains("zext.32.64 %"), "{t}");
    let src = "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = ldsym.map_value_fd 0x7\n  condbr.64.eq %0, 0, bb1, bb2\nbb1:\n  br bb2\nbb2:\n  %2 = phi [%0, bb0], [%1, bb1]\n  %3 = opaque 0x00000001000121bf(%2)\n  %4 = load.u64 [%3+0]\n  ret %4\n}";
    assert!(lower_ir(src, A).contains("and.64"));
}

#[test]
fn null_compares_stay_compares_with_zero() {
    let t = lower_ir(
        "func main {\nbb0:\n  %9 = ldsym.map_fd 7\n  %0 = call kfunc#2147483633:0(%9, 0, 1, 0xffffffffffffffff, 0)\n  condbr.64.eq %0, 0, bb1, bb2\nbb1:\n  ret 0\nbb2:\n  %1 = opaque 0x00010000000121bf(%0)\n  store.u64 [%1+0], 1\n  ret 1\n}",
        A,
    );
    assert!(!t.contains("kfunc"), "{t}");
    assert!(t.contains(", 0, bb"), "{t}");
}

/// The selftests `verifier_arena` `iter_maps2` and `iter_maps3`: the map
/// argument is not the program's arena map (a `seq_file`, a map's inner map
/// meta), which the verifier rejects natively; the lowering must not accept
/// what it would ignore.
#[test]
fn a_page_kfunc_call_must_name_the_arena_map() {
    let call = |m: &str| format!("  %9 = call kfunc#2147483633:0({m}, 0, 1, 0, 0)\n  ret 0\n}}");
    // iter_maps2: ctx->meta->seq
    let src = format!("func main {{\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = load.u64 [%0+0]\n{}", call("%1"));
    let e = lower_ir_err(&src, A);
    assert_eq!(e.kind, ErrorKind::InvalidInput, "{e}");
    assert!(format!("{e}").contains("not the arena map"), "{e}");
    // iter_maps3: ctx->map->inner_map_meta
    let src = format!("func main {{\nbb0:\n  %0 = load.u64 [%arg1+8]\n  %1 = load.u64 [%0+64]\n{}", call("%1"));
    assert_eq!(lower_ir_err(&src, A).kind, ErrorKind::InvalidInput);
    // another map, a map value, a phi with something else, a free of another map
    assert_eq!(lower_ir_err(&format!("func main {{\nbb0:\n  %0 = ldsym.map_fd 8\n{}", call("%0")), A).kind, ErrorKind::InvalidInput);
    assert_eq!(lower_ir_err(&format!("func main {{\nbb0:\n  %0 = ldsym.map_value_fd 7\n{}", call("%0")), A).kind, ErrorKind::InvalidInput);
    let src = "func main {\nbb0:\n  %0 = ldsym.map_fd 7\n  condbr.64.eq %arg2, 0, bb1, bb2\nbb1:\n  br bb2\nbb2:\n  %1 = phi [%0, bb0], [%arg1, bb1]\n  %2 = call kfunc#2147483633:0(%1, 0, 1, 0, 0)\n  ret 0\n}";
    assert_eq!(lower_ir_err(src, A).kind, ErrorKind::InvalidInput);
    let src = "func main {\nbb0:\n  %0 = load.u64 [%arg1+0]\n  %1 = call kfunc#2147483634:0(%arg1, %0, 1)\n  ret 0\n}";
    assert_eq!(lower_ir_err(src, A).kind, ErrorKind::InvalidInput);
    // the shapes clang emits are accepted: `&arena` right before the call, hoisted out of a loop
    // (one ld_imm64 used in the loop), or merged by a phi of two loads of the arena
    let t = lower_ir("func main {\nbb0:\n  %0 = ldsym.map_fd 7\n  %1 = call kfunc#2147483633:0(%0, 0, 1, 0, 0)\n  ret 0\n}", A);
    assert!(!t.contains("kfunc"), "{t}");
    let src = "func main {\nbb0:\n  %0 = ldsym.map_fd 7\n  br bb1\nbb1:\n  %1 = phi [0, bb0], [%3, bb1]\n  %2 = call kfunc#2147483633:0(%0, 0, 1, 0, 0)\n  %3 = add.64 %1, 1\n  condbr.64.ult %3, 4, bb1, bb2\nbb2:\n  ret 0\n}";
    assert!(!lower_ir(src, A).contains("kfunc"));
    let src = "func main {\nbb0:\n  condbr.64.eq %arg2, 0, bb1, bb2\nbb1:\n  %0 = ldsym.map_fd 7\n  br bb3\nbb2:\n  %1 = ldsym.map_fd 7\n  br bb3\nbb3:\n  %2 = phi [%0, bb1], [%1, bb2]\n  %3 = call kfunc#2147483634:0(%2, 4096, 1)\n  ret 0\n}";
    assert!(!lower_ir(src, A).contains("kfunc"));
}

#[test]
fn alloc_and_free_calls_become_inline_code() {
    let t = lower_ir(
        "func main {\nbb0:\n  %9 = ldsym.map_fd 7\n  %0 = call kfunc#2147483633:0(%9, 0, 1, 0xffffffffffffffff, 0)\n  %1 = call kfunc#2147483634:0(%9, %0, 1)\n  ret 0\n}",
        A,
    );
    assert!(!t.contains("kfunc"), "{t}");
    // cmpxchg on the free list, fetch_add on the bump pointer, both through the header (hdr = size + pad)
    assert!(t.contains("opaque 0x000000f1000821db"), "{t}");
    assert!(t.contains("opaque 0x00000001000021db"), "{t}");
    assert!(t.contains("ldsym.map_value_fd 0x10100000000007"), "{t}");
    // without alloc=/free= the calls stay
    let t = lower_ir(
        "func main {\nbb0:\n  %0 = call kfunc#2147483633:0(%arg1, 0, 1, 0xffffffffffffffff, 0)\n  ret 0\n}",
        "fd=7,size=1048576",
    );
    assert!(t.contains("kfunc"), "{t}");
}

// ------------------------------------------------------------ differential

#[test]
fn globals_loads_stores_and_offsets_match_the_arena() {
    let p = prog![
        global(R1, 0),
        cast_kern(R1, R1),
        ldx(Size::DW, R2, R1, 0),
        ldx(Size::DW, R3, R1, 8),
        alu64_reg(Alu::Add, R2, R3),
        stx(Size::DW, R1, R2, 16),
        st(Size::W, R1, 100, 0x1234),
        st(Size::H, R1, 4094, 0x55),
        // a pointer 4000 bytes on, accessed at -8 and +8000 (beyond pad)
        mov64_reg(R4, R1),
        alu64_imm(Alu::Add, R4, 4000),
        stx(Size::DW, R4, R2, -8),
        stx(Size::DW, R4, R3, 8000),
        ldxs(Size::W, R5, R1, 100),
        // a global at a large offset
        global(R6, 20000),
        cast_kern(R6, R6),
        stx(Size::B, R6, R5, 3),
        ldx(Size::DW, R0, R1, 16),
        alu64_reg(Alu::Add, R0, R5),
        exit(),
    ];
    differential("globals", &p, &[&[]]);
}

#[test]
fn a_phi_of_arena_pointers_and_a_user_pointer_stored_and_reloaded() {
    let p = prog![
        ldx(Size::DW, R2, R1, 0),
        global(R3, 0),
        global(R4, 8),
        jmp_imm(Jmp::Jgt, R2, 5, 2),
        cast_kern(R5, R3),
        ja(1),
        cast_kern(R5, R4),
        ldx(Size::DW, R0, R5, 0),
        // store the user form of the pointer into the arena, read it back
        cast_user(R6, R5),
        global(R7, 32),
        cast_kern(R7, R7),
        stx(Size::DW, R7, R6, 0),
        ldx(Size::DW, R8, R7, 0),
        cast_kern(R8, R8),
        ldx(Size::DW, R9, R8, 0),
        alu64_reg(Alu::Add, R0, R9),
        // NULL stays NULL through both casts
        mov64_imm(R1, 0),
        cast_user(R1, R1),
        alu64_reg(Alu::Add, R0, R1),
        // the stored pointer is cleared again (its value differs between the forms)
        st(Size::DW, R7, 0, 0),
        exit(),
    ];
    let mut big = [0u8; 8];
    big[0] = 9;
    differential("phi", &p, &[&[0u8; 8], &big]);
}

#[test]
fn page_allocation_free_and_reuse_match_the_arena() {
    let p = prog![
        alloc(0, 1, 0),
        mov64_reg(R6, R0),
        jmp_imm(Jmp::Jne, R6, 0, 2),
        mov64_imm(R0, -1),
        exit(),
        cast_kern(R7, R6),
        st(Size::DW, R7, 0, 0x11),
        st(Size::DW, R7, 4088, 0x22),
        ldx(Size::DW, R8, R7, 0),
        ldx(Size::DW, R1, R7, 4088),
        alu64_reg(Alu::Add, R8, R1),
        free(R6, 1),
        // the page comes back, zeroed
        alloc(0, 1, 0),
        mov64_reg(R9, R0),
        cast_kern(R1, R9),
        ldx(Size::DW, R2, R1, 4088),
        alu64_reg(Alu::Add, R8, R2),
        mov64_imm(R0, 0),
        jmp_reg(Jmp::Jne, R9, R6, 1),
        mov64_imm(R0, 1000),
        alu64_reg(Alu::Add, R0, R8),
        // three pages: write the last one, free them all
        mov64_reg(R8, R0),
        alloc(0, 3, 0),
        mov64_reg(R6, R0),
        cast_kern(R7, R6),
        st(Size::DW, R7, 8192, 0x33),
        ldx(Size::DW, R1, R7, 8192),
        alu64_reg(Alu::Add, R8, R1),
        free(R6, 3),
        // failures: fixed address, flags, zero pages, more pages than the arena
        alloc(4096, 1, 0),
        alu64_reg(Alu::Add, R8, R0),
        alloc(0, 1, 1),
        alu64_reg(Alu::Add, R8, R0),
        alloc(0, 0, 0),
        alu64_reg(Alu::Add, R8, R0),
        alloc(0, 300, 0),
        alu64_reg(Alu::Add, R8, R0),
        // NULL and zero-page frees do nothing
        mov64_imm(R6, 0),
        free(R6, 1),
        mov64_reg(R0, R8),
        exit(),
    ];
    let r = differential("alloc", &p, &[&[]]);
    let [bump, list, n_alloc, n_free, n_fail] = header(&r);
    // page 4096 was allocated, freed and allocated again, then 3 pages bumped
    // and freed onto the list as one chain (top: the first of them)
    assert_eq!(bump, 4096 + 4 * 4096, "header {:?}", header(&r));
    assert_eq!(list & 0xffff_ffff, 2 * 4096, "header {:?}", header(&r));
    assert_eq!(list >> 32, 3, "push, pop, push of the chain");
    assert_eq!((n_alloc, n_free, n_fail), (5, 4, 4));
}

#[test]
fn a_freed_run_is_reused_page_by_page_and_a_free_stops_at_the_arena_end() {
    let p = prog![
        // 20 pages, a marker in the first and the 16th; free all 20 (16 go back, 4 leak)
        alloc(0, 20, 0),
        mov64_reg(R6, R0),
        cast_kern(R7, R6),
        st(Size::DW, R7, 0, 1),
        mov64_reg(R8, R7),
        alu64_imm(Alu::Add, R8, 15 * 4096),
        st(Size::DW, R8, 8, 5),
        free(R6, 20),
        // three single pages come back in order, zeroed
        mov64_imm(R9, 0),
        alloc(0, 1, 0),
        jmp_reg(Jmp::Jne, R0, R6, 1),
        alu64_imm(Alu::Add, R9, 1),
        cast_kern(R1, R0),
        ldx(Size::DW, R2, R1, 0),
        alu64_reg(Alu::Add, R9, R2),
        alloc(0, 1, 0),
        mov64_reg(R1, R6),
        alu64_imm(Alu::Add, R1, 4096),
        jmp_reg(Jmp::Jne, R0, R1, 1),
        alu64_imm(Alu::Add, R9, 2),
        alloc(0, 1, 0),
        cast_kern(R1, R0),
        ldx(Size::DW, R2, R1, 0),
        alu64_reg(Alu::Add, R9, R2),
        // the rest of the arena (256 - 1 - 20 pages), then free its last page with cnt 2
        alloc(0, 235, 0),
        jmp_imm(Jmp::Jeq, R0, 0, 10),
        alu64_imm(Alu::Add, R0, 234 * 4096),
        mov64_reg(R6, R0),
        cast_kern(R7, R6),
        st(Size::DW, R7, 16, 7),
        free(R6, 2),
        alu64_imm(Alu::Add, R9, 100),
        // that page comes back, zeroed
        alloc(0, 1, 0),
        jmp_reg(Jmp::Jne, R0, R6, 1),
        alu64_imm(Alu::Add, R9, 1000),
        cast_kern(R1, R0),
        ldx(Size::DW, R2, R1, 16),
        alu64_reg(Alu::Add, R9, R2),
        mov64_reg(R0, R9),
        exit(),
    ];
    let r = differential("runs", &p, &[&[]]);
    assert_eq!(r.r0(), Some(1103), "{:?}", header(&r));
    let [_, _, _, n_free, n_fail] = header(&r);
    assert_eq!((n_free, n_fail), (17, 4), "16 of 20 pages and 1 of 2 at the end; the 4 leaked pages");
}

#[test]
fn an_exhausted_arena_returns_null_and_rolls_the_bump_back() {
    // 255 pages fit after the globals' page; the 256th fails
    let p = prog![
        mov64_imm(R8, 0),
        alloc(0, 200, 0),
        jmp_imm(Jmp::Jeq, R0, 0, 1),
        alu64_imm(Alu::Add, R8, 1),
        alloc(0, 100, 0),
        jmp_imm(Jmp::Jeq, R0, 0, 1),
        alu64_imm(Alu::Add, R8, 2),
        alloc(0, 55, 0),
        jmp_imm(Jmp::Jeq, R0, 0, 1),
        alu64_imm(Alu::Add, R8, 4),
        alloc(0, 1, 0),
        jmp_imm(Jmp::Jeq, R0, 0, 1),
        alu64_imm(Alu::Add, R8, 8),
        mov64_reg(R0, R8),
        exit(),
    ];
    let r = differential("exhaust", &p, &[&[]]);
    assert_eq!(r.r0(), Some(5));
    assert_eq!(header(&r)[0], SIZE, "the failed bump was rolled back");
}

#[test]
fn pages_limits_the_allocator_below_the_rounded_size() {
    // 6 pages after the globals' page: 5 fit, the 6th one fails.
    let one = prog![alloc(0, 5, 0), mov64_reg(R6, R0), alloc(0, 1, 0), mov64_reg(R7, R0), alloc(0, 0, 0)];
    let mut p = one;
    p.extend(prog![mov64_imm(R0, 0), jmp_imm(Jmp::Jeq, R6, 0, 1), alu64_imm(Alu::Add, R0, 1), jmp_imm(Jmp::Jeq, R7, 0, 1), alu64_imm(Alu::Add, R0, 2), exit()]);
    let out = compile(&p, &ArenaFacts, &format!("arena_lower(fd={FD},size={SIZE},pages=6,alloc={ALLOC},free={FREE})"), 10).unwrap();
    assert_eq!(run(&out, &lowered_input(&[])).r0(), Some(1), "{}", text(&out));
    let out = compile(&p, &ArenaFacts, &popt(), 10).unwrap();
    assert_eq!(run(&out, &lowered_input(&[])).r0(), Some(3));
}

#[test]
fn atomics_on_arena_memory_match_the_arena() {
    let p = prog![
        alloc(0, 1, 0),
        cast_kern(R7, R0),
        global(R6, 0),
        cast_kern(R6, R6),
        mov64_imm(R2, 3),
        atomic(Size::DW, R7, R2, 8, 0x00),
        mov64_imm(R2, 4),
        atomic(Size::DW, R7, R2, 8, 0x01),
        mov64_reg(R8, R2),
        mov64_imm(R2, 9),
        atomic(Size::W, R7, R2, 4092, 0x00),
        mov64_imm(R2, 100),
        atomic(Size::DW, R6, R2, 0, 0xe1),
        alu64_reg(Alu::Add, R8, R2),
        // cmpxchg: g1 == 7 -> 70
        mov64_imm(R0, 7),
        mov64_imm(R3, 70),
        atomic(Size::DW, R6, R3, 8, 0xf1),
        alu64_reg(Alu::Add, R8, R0),
        // lock *(u64 *)(r7 + 16) += r7: base and value in one register
        atomic(Size::DW, R7, R7, 16, 0x00),
        st(Size::DW, R7, 16, 0),
        ldx(Size::DW, R0, R7, 8),
        alu64_reg(Alu::Add, R0, R8),
        exit(),
    ];
    differential("atomics", &p, &[&[]]);
}

#[test]
fn a_subprogram_dereferences_an_arena_pointer_it_is_passed() {
    // main: r1 = &g0 (user form); call f; return g0 + r0
    // f(p): q = cast(p); *(q + 24) = 42; return *(q + 8)
    let p = prog![
        global(R1, 0),
        call_local(6),
        global(R2, 0),
        cast_kern(R2, R2),
        ldx(Size::DW, R3, R2, 24),
        alu64_reg(Alu::Add, R0, R3),
        exit(),
        // f
        cast_kern(R1, R1),
        st(Size::DW, R1, 24, 42),
        ldx(Size::DW, R0, R1, 8),
        exit(),
    ];
    differential("subprog", &p, &[&[]]);
}
