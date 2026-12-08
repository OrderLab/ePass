//! `msan`: a read of a stack byte that the function never wrote throws.
//!
//! Each test assembles a program, compiles it through the driver with `msan`
//! (and the default pipeline), and runs both versions in the reference
//! interpreter, whose stack starts filled with `STACK_FILL`:
//!
//! * inputs on which the original reads only written bytes give the same
//!   result (the pass does not change a program that has the property);
//! * inputs on which it reads an unwritten byte end in the guard
//!   (`throw_ret` = 0) at that read.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Outcome, Request};
use epass_core::facts::DefaultFacts;
use epass_core::pm::Policy;
use epass_core::{Ctx, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{run, Input, STACK_FILL};
use epass_std::{disasm, StdHost};

/// Compile `p` with `popt`; returns the bytecode and the log.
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

fn ctx_words(a: u32, b: u32) -> Input {
    let mut i = Input::default();
    i.ctx[..4].copy_from_slice(&a.to_le_bytes());
    i.ctx[4..8].copy_from_slice(&b.to_le_bytes());
    i
}

const FILL64: u64 = u64::from_le_bytes([STACK_FILL; 8]);

#[test]
fn reads_of_written_bytes_are_discharged_statically() {
    // *(u64 *)(r10 - 8) = 5; *(u32 *)(r10 - 12) = 6; r0 = [r10 - 8] + [r10 - 12]
    let p = vec![
        st(Size::DW, R10, -8, 5),
        st(Size::W, R10, -12, 6),
        ldx(Size::DW, R0, R10, -8),
        ldx(Size::W, R1, R10, -12),
        alu64_reg(Alu::Add, R0, R1),
        exit(),
    ];
    let (base, _) = compile(&p, "");
    let (out, log) = compile(&p, "msan");
    assert_eq!(base, out, "nothing to check:\n{}", text(&out));
    assert!(log.contains("msan: 0 reads checked at run time (cooperative; 0 with a variable offset), 2 discharged statically, 0 always unwritten"), "{log}");
    assert_eq!(run(&out, &Input::default()).r0(), Some(11));
}

#[test]
fn a_read_of_a_never_written_slot_throws() {
    // r0 = *(u64 *)(r10 - 8): the slot is never written
    let p = vec![ldx(Size::DW, R0, R10, -8), alu64_imm(Alu::Add, R0, 1), exit()];
    assert_eq!(run(&p, &Input::default()).r0(), Some(FILL64.wrapping_add(1)));
    let (out, log) = compile(&p, "msan");
    assert!(log.contains("1 always unwritten (throw)"), "{log}");
    assert!(log.contains("always sees an unwritten stack byte (r10-8, 8 bytes)"), "{log}");
    assert_eq!(run(&out, &Input::default()).r0(), Some(0), "{}", text(&out));
    // without the pass the read stays (no store, so nothing to promote)
    assert_eq!(run(&compile(&p, "").0, &Input::default()).r0(), Some(FILL64.wrapping_add(1)));
}

#[test]
fn granularity_is_the_byte() {
    // a 4-byte store, then an 8-byte load of the slot: bytes r10-4..r10-1 are unwritten
    let p = vec![st(Size::W, R10, -8, 7), ldx(Size::DW, R0, R10, -8), exit()];
    let (out, log) = compile(&p, "msan");
    assert!(log.contains("1 always unwritten"), "{log}");
    assert_eq!(run(&out, &Input::default()).r0(), Some(0));
    // the 4-byte load of the same bytes is fine
    let q = vec![st(Size::W, R10, -8, 7), ldx(Size::W, R0, R10, -8), exit()];
    let (out, log) = compile(&q, "msan");
    assert!(log.contains("1 discharged statically"), "{log}");
    assert_eq!(run(&out, &Input::default()).r0(), Some(7));
}

/// `if ctx.u32[0] != 0 { *(SIZE *)(r10 - 8) = 42 } r0 = *(u64 *)(r10 - 8) + 1`
fn path_dependent(size: Size) -> Vec<u64> {
    vec![
        ldx(Size::W, R2, R1, 0),
        jmp_imm(Jmp::Jeq, R2, 0, 1),
        st(size, R10, -8, 42),
        ldx(Size::DW, R0, R10, -8),
        alu64_imm(Alu::Add, R0, 1),
        exit(),
    ]
}

#[test]
fn a_read_written_on_some_paths_is_checked_at_run_time() {
    let p = path_dependent(Size::DW);
    let (out, log) = compile(&p, "msan");
    assert!(log.contains("msan: 1 reads checked at run time (cooperative; 0 with a variable offset)"), "{log}");
    assert!(log.contains("shadow 8 bytes"), "{log}");
    let t = text(&out);
    assert!(t.contains("= 0xff") || t.contains("= 255"), "an 8-byte store sets its shadow byte with one store:\n{t}");
    // written path: unchanged
    let i = ctx_words(1, 0);
    assert_eq!(run(&p, &i).r0(), Some(43));
    assert_eq!(run(&out, &i).r0(), Some(43), "{t}");
    // unwritten path: the original reads the fill bytes, the checked one throws
    let i = ctx_words(0, 0);
    assert_eq!(run(&p, &i).r0(), Some(FILL64.wrapping_add(1)));
    assert_eq!(run(&out, &i).r0(), Some(0), "{t}");
}

#[test]
fn independent_checks_go_through_a_forgotten_copy() {
    let p = path_dependent(Size::DW);
    let (coop, _) = compile(&p, "msan");
    let (out, log) = compile(&p, "msan(indep=1)");
    assert!(log.contains("msan: 1 reads checked at run time (independent; 0 with a variable offset)"), "{log}");
    // the stack idiom: a 4-byte store and load in the upper half of an 8-byte slot
    assert!(out.len() >= coop.len() + 2, "{}", text(&out));
    assert_eq!(run(&out, &ctx_words(1, 0)).r0(), Some(43));
    assert_eq!(run(&out, &ctx_words(0, 0)).r0(), Some(0));
    let q = variable_slots();
    let (out, _) = compile(&q, "msan(indep=1)");
    let mut i = ctx_words(3, 3);
    i.ctx[8] = 1;
    assert_eq!(run(&out, &i).r0(), Some(99));
    let mut i = ctx_words(3, 4);
    i.ctx[8] = 1;
    assert_eq!(run(&out, &i).r0(), Some(0));
}

#[test]
fn a_partial_write_on_some_paths_is_checked_per_byte() {
    // a 4-byte store on one path: the 8-byte load always misses r10-4..-1 (static)
    let p = path_dependent(Size::W);
    let (out, log) = compile(&p, "msan");
    assert!(log.contains("1 always unwritten"), "{log}");
    assert_eq!(run(&out, &ctx_words(1, 0)).r0(), Some(0));
    // both halves, one of them on a path only: run-time check with a mask
    let q = vec![
        st(Size::W, R10, -4, 1),
        ldx(Size::W, R2, R1, 0),
        jmp_imm(Jmp::Jeq, R2, 0, 1),
        st(Size::W, R10, -8, 42),
        ldx(Size::DW, R0, R10, -8),
        exit(),
    ];
    let (out, log) = compile(&q, "msan");
    assert!(log.contains("1 reads checked at run time"), "{log}");
    assert_eq!(run(&out, &ctx_words(1, 0)).r0(), run(&q, &ctx_words(1, 0)).r0());
    assert_eq!(run(&q, &ctx_words(1, 0)).r0(), Some((1u64 << 32) | 42));
    assert_eq!(run(&out, &ctx_words(0, 0)).r0(), Some(0), "{}", text(&out));
}

/// Write slot `ctx.u32[0] & 7` of an 8-slot array at r10-64 (when `ctx.u32[2]`
/// is nonzero), read slot `ctx.u32[1] & 7`: variable offsets both ways.
fn variable_slots() -> Vec<u64> {
    vec![
        mov64_reg(R6, R1),
        ldx(Size::W, R7, R6, 8),
        jmp_imm(Jmp::Jeq, R7, 0, 7),
        ldx(Size::W, R2, R6, 0),
        alu64_imm(Alu::And, R2, 7),
        alu64_imm(Alu::Lsh, R2, 3),
        mov64_reg(R3, R10),
        alu64_imm(Alu::Add, R3, -64),
        alu64_reg(Alu::Add, R3, R2),
        st(Size::DW, R3, 0, 99),
        ldx(Size::W, R2, R6, 4),
        alu64_imm(Alu::And, R2, 7),
        alu64_imm(Alu::Lsh, R2, 3),
        mov64_reg(R3, R10),
        alu64_imm(Alu::Add, R3, -64),
        alu64_reg(Alu::Add, R3, R2),
        ldx(Size::DW, R0, R3, 0),
        exit(),
    ]
}

#[test]
fn variable_offsets_use_the_shadow_at_run_time() {
    let p = variable_slots();
    let (out, log) = compile(&p, "msan");
    assert!(log.contains("1 reads checked at run time (cooperative; 1 with a variable offset)"), "{log}");
    assert!(log.contains("1 shadow updates"), "{log}");
    let t = text(&out);
    for (w, r) in [(3u32, 3u32), (0, 0), (7, 7)] {
        let mut i = ctx_words(w, r);
        i.ctx[8] = 1;
        assert_eq!(run(&p, &i).r0(), Some(99));
        assert_eq!(run(&out, &i).r0(), Some(99), "slot {w} written and read\n{t}");
    }
    for (w, r) in [(3u32, 4u32), (0, 7), (7, 0)] {
        let mut i = ctx_words(w, r);
        i.ctx[8] = 1;
        assert_eq!(run(&p, &i).r0(), Some(FILL64));
        assert_eq!(run(&out, &i).r0(), Some(0), "slot {w} written, {r} read\n{t}");
    }
    // nothing written at all
    assert_eq!(run(&out, &ctx_words(2, 2)).r0(), Some(0));
}

#[test]
fn helper_buffers_count_as_written_by_the_prototype() {
    // bpf_get_current_comm(r10 - 16, 16) writes 16 bytes: the read is discharged
    let p = vec![
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -16),
        mov64_imm(R2, 16),
        call(16),
        ldx(Size::DW, R0, R10, -8),
        exit(),
    ];
    let (_, log) = compile(&p, "msan");
    assert!(log.contains("1 discharged statically"), "{log}");
    // with size 8 the upper slot stays unwritten
    let mut q = p.clone();
    q[2] = mov64_imm(R2, 8);
    let (out, log) = compile(&q, "msan");
    assert!(log.contains("1 always unwritten"), "{log}");
    assert_eq!(run(&out, &Input::default()).r0(), Some(0));
}

#[test]
fn a_frame_pointer_given_to_a_callee_counts_as_writing_the_frame() {
    // main: call sub(r10 - 8); r0 = *(u64 *)(r10 - 16)  (sub writes [r1 - 8])
    let p = vec![
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -8),
        call_local(2),
        ldx(Size::DW, R0, R10, -16),
        exit(),
        // sub:
        st(Size::DW, R1, -8, 5),
        mov64_imm(R0, 0),
        exit(),
    ];
    let (out, log) = compile(&p, "msan");
    assert!(log.contains("1 discharged statically"), "{log}");
    assert_eq!(run(&out, &Input::default()).r0(), Some(5));
}

#[test]
fn helper_reads_are_checked_with_args() {
    // bpf_trace_printk(r10 - 8, 8) of a buffer whose upper half is unwritten
    let p = vec![
        st(Size::W, R10, -8, 0x41),
        mov64_reg(R1, R10),
        alu64_imm(Alu::Add, R1, -8),
        mov64_imm(R2, 8),
        call(6),
        mov64_imm(R0, 1),
        exit(),
    ];
    let (out, _) = compile(&p, "msan");
    assert_eq!(run(&out, &Input::default()).r0(), Some(1), "loads only by default");
    let (out, log) = compile(&p, "msan(args)");
    assert!(log.contains("1 always unwritten"), "{log}");
    assert_eq!(run(&out, &Input::default()).r0(), Some(0));
    let mut q = p.clone();
    q[0] = st(Size::DW, R10, -8, 0x41);
    let (out, log) = compile(&q, "msan(args)");
    assert!(log.contains("1 discharged statically"), "{log}");
    assert_eq!(run(&out, &Input::default()).r0(), Some(1));
}

#[test]
fn no_check_is_placed_under_a_spin_lock() {
    // the verifier rejects a throw while a bpf_spin_lock is held
    let p = vec![
        mov64_reg(R6, R1),
        ldx(Size::W, R2, R6, 0),
        jmp_imm(Jmp::Jeq, R2, 0, 1),
        st(Size::DW, R10, -8, 1),
        mov64_reg(R1, R6),
        call(93),
        ldx(Size::DW, R7, R10, -8),
        mov64_reg(R1, R6),
        call(94),
        ldx(Size::DW, R0, R10, -8),
        exit(),
    ];
    let (_, log) = compile(&p, "msan");
    assert!(log.contains("2 reads checked at run time") && log.contains("1 checks not placed under a spin lock"), "{log}");
}

#[test]
fn options_are_validated() {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 24);
    let policy = Policy::permissive(&heap);
    assert!(epass_core::pm::Pipeline::build(&policy, "msan(x)", &heap).is_err());
    assert!(epass_core::pm::Pipeline::build(&policy, "msan(args)", &heap).is_ok());
    assert!(epass_core::pm::Pipeline::build(&policy, "msan(args;indep=1)", &heap).is_ok());
    assert!(epass_core::pm::Pipeline::build(&policy, "msan(indep=2)", &heap).is_err());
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

const SIZES: [(Size, i16); 4] = [(Size::B, 1), (Size::H, 2), (Size::W, 4), (Size::DW, 8)];

/// Straight-line code with forward branches on context bits over four 8-byte
/// slots at r10-32..r10-1: stores and loads of 1..8 bytes at aligned
/// offsets, variable-offset 8-byte stores and loads, and helper writes. Every
/// loaded value goes into r7 (`r7 = r7 * 31 + v`), the result.
fn gen_block(rng: &mut Rng, depth: u32, out: &mut Vec<u64>) {
    let n = 1 + rng.below(6);
    for _ in 0..n {
        match rng.below(if depth < 2 { 8 } else { 6 }) {
            0 | 1 => {
                let (s, w) = SIZES[rng.below(4) as usize];
                let off = -32 + 8 * rng.below(4) as i16 + w * rng.below((8 / w) as u64) as i16;
                out.push(st(s, R10, off, (rng.next() as i32) | 1));
            }
            2 | 3 => {
                let (s, w) = SIZES[rng.below(4) as usize];
                let off = -32 + 8 * rng.below(4) as i16 + w * rng.below((8 / w) as u64) as i16;
                out.extend([ldx(s, R2, R10, off), alu64_imm(Alu::Mul, R7, 31), alu64_reg(Alu::Add, R7, R2)]);
            }
            4 => {
                // r3 = r10 - 32 + (ctx byte & 3) * 8; store or load 8 bytes there
                let b = rng.below(32) as i16;
                out.extend([ldx(Size::B, R2, R6, b), alu64_imm(Alu::And, R2, 3), alu64_imm(Alu::Lsh, R2, 3), mov64_reg(R3, R10), alu64_imm(Alu::Add, R3, -32), alu64_reg(Alu::Add, R3, R2)]);
                if rng.below(2) == 0 {
                    out.push(st(Size::DW, R3, 0, (rng.next() as i32) | 1));
                } else {
                    out.extend([ldx(Size::DW, R2, R3, 0), alu64_imm(Alu::Mul, R7, 31), alu64_reg(Alu::Add, R7, R2)]);
                }
            }
            5 => {
                // bpf_get_current_comm(r10 - 16, 8 or 16): the helper writes the buffer
                let n = if rng.below(2) == 0 { 8 } else { 16 };
                out.extend([mov64_reg(R1, R10), alu64_imm(Alu::Add, R1, -16), mov64_imm(R2, n), call(16)]);
            }
            _ => {
                let mut inner = Vec::new();
                gen_block(rng, depth + 1, &mut inner);
                let b = rng.below(32) as i16;
                out.extend([ldx(Size::B, R2, R6, b), alu64_imm(Alu::And, R2, 1), jmp_imm(Jmp::Jeq, R2, 0, inner.len() as i16)]);
                out.extend(inner);
            }
        }
    }
}

fn gen_program(rng: &mut Rng) -> Vec<u64> {
    let mut p = vec![mov64_reg(R6, R1), mov64_imm(R7, 1)];
    gen_block(rng, 0, &mut p);
    p.extend([mov64_reg(R0, R7), alu64_imm(Alu::Or, R0, 1), exit()]);
    p
}

/// Oracle: the original reads an unwritten byte (that influences the result)
/// exactly when its result changes if the frame is pre-filled with other
/// bytes. Then `msan` must throw (0); otherwise it must not change the result.
#[test]
fn random_programs_agree_with_the_fill_oracle() {
    let mut checked = (0u32, 0u32);
    for seed in 1..=3000u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let p = gen_program(&mut rng);
        let mut filled: Vec<u64> = (0..4).map(|k| st(Size::DW, R10, -32 + 8 * k, 0x5555_5555)).collect();
        filled.extend(&p);
        for popt in ["msan", "msan(indep=1)", "msan(indep=1),!stack_promote", "msan,!stack_promote", "msan,pointer_check(stack;indep=1)", "msan,pointer_check(form=mask)", "msan,pointer_check"] {
            let (out, _) = compile(&p, popt);
            for _ in 0..3 {
                let mut i = Input::default();
                for b in i.ctx.iter_mut().take(32) {
                    *b = rng.next() as u8;
                }
                let a = run(&p, &i).r0();
                let b = run(&filled, &i).r0();
                let c = run(&out, &i).r0();
                if a != b {
                    checked.1 += 1;
                    assert_eq!(c, Some(0), "seed {seed} ({popt}): reads unwritten stack, must throw\n{}\n{}", text(&p), text(&out));
                } else {
                    checked.0 += 1;
                    assert_eq!(c, a, "seed {seed} ({popt}): reads written stack only, must be unchanged\n{}\n{}", text(&p), text(&out));
                }
            }
        }
    }
    eprintln!("msan differential: {} clean runs unchanged, {} violating runs stopped", checked.0, checked.1);
    assert!(checked.0 > 1000 && checked.1 > 1000, "{checked:?}");
}

// ------------------------------------------------------------------- .epir

/// Parse `src`, run the single pass `pass(args)`, validate, print.
fn run_one(src: &str, pass: &str, args: Option<&str>) -> String {
    use epass_core::ir::{parse::parse, print::print, verify::verify};
    use epass_core::pm::{Options, PassCx};
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 28);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 16, ..Limits::USERSPACE }, Level::Info).unwrap();
    let mut f = parse(src, &heap, &ctx).unwrap();
    verify(&f, &ctx, false).unwrap();
    let info = epass_core::pm::find(pass).unwrap();
    let facts = DefaultFacts::default();
    let opts = Options::default();
    (info.run)(&mut f, &PassCx { ctx: &ctx, facts: &facts, opts: &opts, starts: &[] }, args).unwrap();
    let mut s = String::new();
    print(&mut s as &mut dyn std::fmt::Write, &f).unwrap();
    verify(&f, &ctx, false).unwrap_or_else(|e| panic!("{pass} produced invalid IR: {e}\n{s}"));
    s
}

const PATH_EPIR: &str = "; epir v2
func main {
bb0:
  %0 = load.u32 [%arg1+0]
  condbr.64.eq %0, 0, bb2, bb1
bb1: ; preds bb0
  store.u64 [%fp-8], 42
  br bb2
bb2: ; preds bb0 bb1
  %1 = load.u64 [%fp-8]
  ret %1
}
";

#[test]
fn epir_shadow_check_and_update() {
    let out = run_one(PATH_EPIR, "msan", None);
    // the shadow slot, zeroed at entry; the store sets its granule (one 8-byte
    // store: every other granule of the shadow word is untracked); the load checks it
    assert!(out.contains("slot $0 size=8"), "{out}");
    assert!(out.contains("store.u64 [%0+0], 0") && out.contains("store.u64 [%2+0], -1"), "{out}");
    assert!(out.contains("load.u8") && out.contains("condbr.64.ne %4, 255") && out.contains("throw"), "{out}");
    let ind = run_one(PATH_EPIR, "msan", Some("indep=1"));
    // the stack idiom of `forget`: a 4-byte store and load
    assert!(ind.contains("store.u32") && ind.contains("load.u32 [%") && ind.matches("load.u32").count() >= 2, "{ind}");
}
