//! Callbacks: functions whose address a program takes with `ld_imm64` +
//! `BPF_PSEUDO_FUNC` and hands to a helper or kfunc that calls them.
//!
//! For every kind the kernel has, a program is lifted, compiled function by
//! function and linked, and then run in the reference interpreter next to
//! the original, with the callback actually invoked (the interpreter counts
//! the invocations, and both programs must make the same number):
//!
//! * synchronous: `bpf_loop`, `bpf_for_each_map_elem`, `bpf_find_vma`,
//!   `bpf_user_ringbuf_drain` (the helper calls the function before it
//!   returns), and the `less` function of `bpf_rbtree_add_impl`;
//! * asynchronous: `bpf_timer_set_callback` and the work-queue kfuncs (the
//!   function runs after the program, in a frame of its own);
//! * the exception callback (named by a BTF declaration tag; nothing refers
//!   to it, the loader passes its start);
//! * a callback that calls a subprogram, a callback shared by two call
//!   sites, and callbacks that receive a pointer into the caller's frame
//!   through their context argument and write next to it.

use epass_core::bpf::BpfInsn;
use epass_core::driver::{self, Gopt, Input as DInput, Request};
use epass_core::facts::{DefaultFacts, Facts, Isa, RetClass, Sig};
use epass_core::pm::{Pipeline, Policy};
use epass_core::{Ctx, ErrorKind, Heap, Level, Limits};
use epass_interp::asm::*;
use epass_interp::{compare, run, Input, Kfunc, MapDef, Outcome, RunResult};
use epass_std::StdHost;

// ----------------------------------------------------------------- assembler

/// One item of a function. Calls and function references name the target
/// function by index; jumps name a label of the same function.
enum I {
    Raw(u64),
    Wide([u64; 2]),
    Call(usize),
    LdFunc(u8, usize),
    /// A jump instruction (offset 0) and the label it goes to.
    J(u64, &'static str),
    Label(&'static str),
}

impl From<u64> for I {
    fn from(x: u64) -> I {
        I::Raw(x)
    }
}

impl From<[u64; 2]> for I {
    fn from(x: [u64; 2]) -> I {
        I::Wide(x)
    }
}

macro_rules! func {
    ($($e:expr),* $(,)?) => { vec![$(I::from($e)),*] };
}

fn size(i: &I) -> usize {
    match i {
        I::Wide(_) | I::LdFunc(..) => 2,
        I::Label(_) => 0,
        _ => 1,
    }
}

/// Lay the functions out in order, resolve calls, function references and
/// jumps (as libbpf and the assembler do). Returns the program and the slot
/// where each function starts.
fn assemble(funcs: &[Vec<I>]) -> (Vec<u64>, Vec<usize>) {
    let mut starts = Vec::new();
    let mut at = 0usize;
    for f in funcs {
        starts.push(at);
        at += f.iter().map(size).sum::<usize>();
    }
    let mut out = Vec::new();
    for (k, f) in funcs.iter().enumerate() {
        let mut labels = std::collections::HashMap::new();
        let mut pc = starts[k];
        for i in f {
            if let I::Label(l) = i {
                labels.insert(*l, pc);
            }
            pc += size(i);
        }
        for i in f {
            let pc = out.len();
            match i {
                I::Raw(x) => out.push(*x),
                I::Wide(w) => out.extend(w),
                I::Call(t) => out.push(call_local((starts[*t] as i64 - pc as i64 - 1) as i32)),
                I::LdFunc(d, t) => out.extend(ld_func(*d, (starts[*t] as i64 - pc as i64 - 1) as i32)),
                I::J(x, l) => {
                    let off = labels[l] as i64 - pc as i64 - 1;
                    let mut j = BpfInsn::from_u64(*x);
                    j.off = off as i16;
                    out.push(j.to_u64());
                }
                I::Label(_) => {}
            }
        }
    }
    (out, starts)
}

/// A kfunc call (`BPF_PSEUDO_KFUNC_CALL`) to BTF id `id`.
fn kcall(id: i32) -> u64 {
    BpfInsn::new(0x85, 0, 2, 0, id).to_u64()
}

// Kfunc ids of the tests (the interpreter models them by id, see `inputs`).
const THROW: i32 = 9001;
const OBJ_NEW: i32 = 9002;
const RB_ADD: i32 = 9003;
const RB_FIRST: i32 = 9004;
const WQ_INIT: i32 = 9005;
const WQ_SET_CALLBACK: i32 = 9006;
const WQ_START: i32 = 9007;

// Maps of the tests (fd -> definition).
const COUNTS: u32 = 1; // key u32, value u64
const RINGBUF: u32 = 2;
const TIMERS: u32 = 3; // key u32, value: bpf_timer/bpf_wq (16 bytes) + u64 + pad
const SEEN: u32 = 4; // key u32, value u64
const GLOBALS: u32 = 5; // .bss: the rbtree root at offset 0

fn inputs() -> Vec<Input> {
    let mut base = Input::default();
    base.maps.insert(COUNTS, MapDef { key_size: 4, value_size: 8 });
    base.maps.insert(RINGBUF, MapDef { key_size: 4, value_size: 8 });
    base.maps.insert(TIMERS, MapDef { key_size: 4, value_size: 32 });
    base.maps.insert(SEEN, MapDef { key_size: 4, value_size: 8 });
    base.maps.insert(GLOBALS, MapDef { key_size: 4, value_size: 64 });
    for (id, k) in [
        (THROW, Kfunc::Throw),
        (OBJ_NEW, Kfunc::ObjNew { size: 32 }),
        (RB_ADD, Kfunc::RbtreeAdd),
        (RB_FIRST, Kfunc::RbtreeFirst),
        (WQ_INIT, Kfunc::WqInit),
        (WQ_SET_CALLBACK, Kfunc::WqSetCallback),
        (WQ_START, Kfunc::WqStart),
    ] {
        base.kfuncs.insert(id, k);
    }
    let words: [[u64; 4]; 6] = [
        [0, 0, 0, 0],
        [1, 2, 3, 4],
        [7, 100, 33, 9],
        [12, 5, 1 << 40, 3],
        [2, u64::MAX, 6, 1],
        [40, 1, 1, 1],
    ];
    words
        .iter()
        .map(|w| {
            let mut ctx: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
            ctx.resize(256, 0);
            Input { ctx, ..base.clone() }
        })
        .collect()
}

// ------------------------------------------------------------------- driving

/// The host's facts: the default helper table, and the prototypes of the
/// test kfuncs (a loader gives them from BTF; without them ePass refuses a
/// subprogram that may forward an incoming register to the call).
struct TestFacts;

impl Facts for TestFacts {
    fn helper(&self, id: i32) -> Option<Sig> {
        DefaultFacts::default().helper(id)
    }
    fn kfunc(&self, btf_id: i32, _fd: i16) -> Option<Sig> {
        let (nargs, ret) = match btf_id {
            THROW => (1, RetClass::Void),
            OBJ_NEW => (2, RetClass::Ptr),
            RB_ADD => (5, RetClass::Scalar),
            RB_FIRST => (1, RetClass::Ptr),
            WQ_INIT => (3, RetClass::Scalar),
            WQ_SET_CALLBACK => (4, RetClass::Scalar),
            WQ_START => (2, RetClass::Scalar),
            _ => return None,
        };
        Some(Sig { nargs, optional_from: nargs, ret })
    }
    fn allow_unknown_calls(&self) -> bool {
        true
    }
    fn isa(&self) -> Isa {
        Isa::V4
    }
}

struct Out {
    insns: Vec<u64>,
    offsets: Vec<u32>,
}

fn compile(p: &[u64], colors: u8, popt: &str, func_starts: &[u32]) -> Result<Out, epass_core::Error> {
    let host = StdHost::new();
    let heap = Heap::new(&host, 1 << 30);
    let ctx = Ctx::new(&heap, Limits { log_bytes: 1 << 12, ..Limits::USERSPACE }, Level::Error).unwrap();
    let facts = TestFacts;
    let policy = Policy::permissive(&heap);
    let pipeline = Pipeline::build(&policy, popt, &heap).unwrap();
    let ins: Vec<BpfInsn> = p.iter().map(|&r| BpfInsn::from_u64(r)).collect();
    let gopt = Gopt { ra_colors: colors, check: true, verify_each: true, ..Gopt::default() };
    let req = Request { input: DInput::Bytecode(&ins), gopt, popt, requested: true, func_starts };
    let o = driver::compile(&ctx, &facts, &policy, &pipeline, &req)?;
    Ok(Out { insns: o.insns.iter().map(|i| i.to_u64()).collect(), offsets: o.offsets.iter().copied().collect() })
}

fn disasm(p: &[u64]) -> String {
    let mut s = String::new();
    for (i, &r) in p.iter().enumerate() {
        let x = BpfInsn::from_u64(r);
        s.push_str(&format!("  {i:4}: code={:#04x} dst=r{} src=r{} off={} imm={}\n", x.code, x.dst, x.src, x.off, x.imm));
    }
    s
}

fn run_with(p: &[u64], input: &Input, exception_cb: Option<usize>) -> RunResult {
    let mut i = input.clone();
    i.exception_cb = exception_cb;
    run(p, &i)
}

const POPTS: [&str; 3] = ["", "!phi", "!const_prop,!phi,!zext_elim,!dce"];

/// Compile `p` under every pass configuration and register budget, run it
/// next to the original on every input. `exc`: slot of an exception
/// callback that only the loader knows (passed as a function start).
/// `nostack_ok`: a configuration may fall back with "no stack space" (a
/// frame address reaches the callback and the function needs a spill slot).
/// Returns how many configurations compiled.
fn check(name: &str, p: &[u64], exc: Option<usize>, nostack_ok: bool) -> usize {
    assert!(epass_interp::uninit_reads(p).is_empty(), "{name}: the test program reads an uninitialized register");
    let starts: Vec<u32> = exc.iter().map(|&s| s as u32).collect();
    let mut compiled = 0;
    let mut invoked = 0;
    for popt in POPTS {
        for colors in [10u8, 6, 4] {
            let out = match compile(p, colors, popt, &starts) {
                Ok(o) => o,
                Err(e) if nostack_ok && e.kind == ErrorKind::NoStack => continue,
                Err(e) => panic!("{name} (popt={popt:?}, colors={colors}): {e}\n{}", disasm(p)),
            };
            compiled += 1;
            let bad = epass_interp::uninit_reads(&out.insns);
            assert!(bad.is_empty(), "{name} (popt={popt:?}, colors={colors}): uninitialized reads {bad:?}\n{}", disasm(&out.insns));
            let new_exc = exc.map(|s| out.offsets[s] as usize);
            for input in inputs() {
                let a = run_with(p, &input, exc);
                let b = run_with(&out.insns, &input, new_exc);
                assert!(matches!(a.outcome, Outcome::Exit(_)), "{name}: the original must run to its end: {:?}", a.outcome);
                if let Err(m) = compare(&a, &b) {
                    panic!(
                        "{name} (popt={popt:?}, colors={colors}): {m}\noriginal:\n{}rewritten:\n{}",
                        disasm(p),
                        disasm(&out.insns)
                    );
                }
                assert_eq!(a.callbacks, b.callbacks, "{name} (popt={popt:?}, colors={colors}): callback invocations");
                invoked += a.callbacks;
            }
        }
    }
    assert!(compiled > 0, "{name}: no configuration compiled");
    assert!(invoked > 0, "{name}: the callback never ran");
    compiled
}

// ------------------------------------------------------------- synchronous

/// `bpf_loop(3, cb, &ctx, 0)` where ctx is a word of the caller's frame;
/// the callback adds its index to the word and 5 to the word *below* it,
/// and the caller reads both back. r7..r9 are live across the call.
fn bpf_loop_writes_next_to_its_context() -> Vec<u64> {
    assemble(&[
        func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R7, R6, 0),
            ldx(Size::DW, R8, R6, 8),
            ldx(Size::DW, R9, R6, 16),
            st(Size::DW, R10, -8, 0),
            st(Size::DW, R10, -16, 0),
            mov64_imm(R1, 3),
            I::LdFunc(R2, 1),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, -8),
            mov64_imm(R4, 0),
            call(181),
            ldx(Size::DW, R1, R10, -8),
            ldx(Size::DW, R2, R10, -16),
            alu64_reg(Alu::Add, R0, R1),
            alu64_reg(Alu::Add, R0, R2),
            alu64_reg(Alu::Add, R0, R7),
            alu64_reg(Alu::Add, R0, R8),
            alu64_reg(Alu::Add, R0, R9),
            exit(),
        ],
        func![
            ldx(Size::DW, R3, R2, 0),
            alu64_reg(Alu::Add, R3, R1),
            stx(Size::DW, R2, R3, 0),
            ldx(Size::DW, R4, R2, -8),
            alu64_imm(Alu::Add, R4, 5),
            stx(Size::DW, R2, R4, -8),
            mov64_imm(R0, 0),
            exit(),
        ],
    ])
    .0
}

#[test]
fn bpf_loop_callback_with_a_pointer_into_the_callers_frame() {
    check("bpf_loop_ctx", &bpf_loop_writes_next_to_its_context(), None, false);
}

/// Three elements go into a hash map, then `bpf_for_each_map_elem` visits
/// them: the callback reads the key, increments the value in place, adds
/// both to an accumulator in the caller's frame (its context) and stops at
/// the key the caller left next to the accumulator.
fn for_each_map_elem_program() -> Vec<u64> {
    let mut main = func![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        alu64_imm(Alu::And, R7, 3),
        stx(Size::DW, R10, R7, -16),
        st(Size::DW, R10, -24, 0),
        ldx(Size::DW, R8, R6, 8),
    ];
    for k in 0..3 {
        main.extend(func![
            st(Size::W, R10, -4, k),
            mov64_reg(R3, R8),
            alu64_imm(Alu::Add, R3, 10 * (k + 1)),
            stx(Size::DW, R10, R3, -32),
            ld_map_fd(R1, COUNTS),
            mov64_reg(R2, R10),
            alu64_imm(Alu::Add, R2, -4),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, -32),
            mov64_imm(R4, 0),
            call(2),
        ]);
    }
    main.extend(func![
        ld_map_fd(R1, COUNTS),
        I::LdFunc(R2, 1),
        mov64_reg(R3, R10),
        alu64_imm(Alu::Add, R3, -24),
        mov64_imm(R4, 0),
        call(164),
        ldx(Size::DW, R1, R10, -24),
        alu64_imm(Alu::Mul, R0, 1000),
        alu64_reg(Alu::Add, R0, R1),
        exit(),
    ]);
    assemble(&[
        main,
        func![
            ldx(Size::W, R6, R2, 0),
            ldx(Size::DW, R7, R3, 0),
            alu64_imm(Alu::Add, R7, 1),
            stx(Size::DW, R3, R7, 0),
            mov64_reg(R8, R6),
            alu64_imm(Alu::Mul, R8, 100),
            alu64_reg(Alu::Add, R8, R7),
            ldx(Size::DW, R9, R4, 0),
            alu64_reg(Alu::Add, R9, R8),
            stx(Size::DW, R4, R9, 0),
            ldx(Size::DW, R1, R4, 8),
            mov64_imm(R0, 0),
            I::J(jmp_reg(Jmp::Jne, R6, R1, 0), "out"),
            mov64_imm(R0, 1),
            I::Label("out"),
            exit(),
        ],
    ])
    .0
}

#[test]
fn for_each_map_elem_callback() {
    check("for_each_map_elem", &for_each_map_elem_program(), None, false);
}

/// `bpf_find_vma(task, addr, cb, &word, 0)`: the callback reads a field of
/// the VMA and stores it into the caller's word. No callback for addr 0.
fn find_vma_program() -> Vec<u64> {
    assemble(&[
        func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R7, R6, 0),
            st(Size::DW, R10, -8, 0),
            mov64_imm(R1, 77),
            mov64_reg(R2, R7),
            I::LdFunc(R3, 1),
            mov64_reg(R4, R10),
            alu64_imm(Alu::Add, R4, -8),
            mov64_imm(R5, 0),
            call(180),
            ldx(Size::DW, R1, R10, -8),
            alu64_imm(Alu::Mul, R0, 3),
            alu64_reg(Alu::Add, R0, R1),
            exit(),
        ],
        func![
            ldx(Size::DW, R4, R2, 16),
            alu64_reg(Alu::Add, R4, R1),
            stx(Size::DW, R3, R4, 0),
            mov64_imm(R0, 0),
            exit(),
        ],
    ])
    .0
}

#[test]
fn find_vma_callback() {
    check("find_vma", &find_vma_program(), None, false);
}

/// `bpf_user_ringbuf_drain(map, cb, &acc, 0)`: the callback copies 8 bytes
/// of each sample out of the dynptr into its own frame with
/// `bpf_dynptr_read` and folds them into the caller's accumulator; it
/// returns `stop` (1 ends the drain after the first sample).
fn user_ringbuf_drain_program(stop: i32) -> Vec<u64> {
    assemble(&[
        func![
            st(Size::DW, R10, -8, 0),
            ld_map_fd(R1, RINGBUF),
            I::LdFunc(R2, 1),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, -8),
            mov64_imm(R4, 0),
            call(209),
            ldx(Size::DW, R1, R10, -8),
            alu64_imm(Alu::Mul, R0, 1000),
            alu64_reg(Alu::Add, R0, R1),
            exit(),
        ],
        func![
            mov64_reg(R6, R2),
            mov64_reg(R3, R1),
            mov64_reg(R1, R10),
            alu64_imm(Alu::Add, R1, -8),
            mov64_imm(R2, 8),
            mov64_imm(R4, 4),
            mov64_imm(R5, 0),
            call(201),
            ldx(Size::DW, R1, R10, -8),
            ldx(Size::DW, R2, R6, 0),
            alu64_imm(Alu::Mul, R2, 31),
            alu64_reg(Alu::Xor, R2, R1),
            stx(Size::DW, R6, R2, 0),
            mov64_imm(R0, stop),
            exit(),
        ],
    ])
    .0
}

#[test]
fn user_ringbuf_drain_callback() {
    check("user_ringbuf_drain", &user_ringbuf_drain_program(0), None, false);
    check("user_ringbuf_drain_stop", &user_ringbuf_drain_program(1), None, false);
}

/// Three objects from `bpf_obj_new` (key at offset 0, `bpf_rb_node` at 8)
/// go into a tree with `bpf_rbtree_add_impl(root, &obj->node, less, 0, 0)`;
/// the program returns the key of `bpf_rbtree_first`. `less(a, b)` compares
/// the keys with `container_of`, i.e. it reads 8 bytes *below* each pointer
/// it is given; with `via_subprog` it does that through a bpf-to-bpf call.
fn rbtree_program(via_subprog: bool) -> Vec<u64> {
    let mut main = func![mov64_reg(R6, R1), ldx(Size::DW, R7, R6, 0), alu64_imm(Alu::And, R7, 0xffff)];
    for k in [5, 2, 9] {
        main.extend(func![
            mov64_imm(R1, 0),
            mov64_imm(R2, 0),
            kcall(OBJ_NEW),
            I::J(jmp_imm(Jmp::Jeq, R0, 0, 0), "fail"),
            mov64_reg(R8, R7),
            alu64_imm(Alu::Add, R8, k),
            stx(Size::DW, R0, R8, 0),
            mov64_reg(R2, R0),
            alu64_imm(Alu::Add, R2, 8),
            ld_imm64_src(R1, 2, GLOBALS as u64),
            I::LdFunc(R3, 1),
            mov64_imm(R4, 0),
            mov64_imm(R5, 0),
            kcall(RB_ADD),
        ]);
    }
    main.extend(func![
        ld_imm64_src(R1, 2, GLOBALS as u64),
        kcall(RB_FIRST),
        I::J(jmp_imm(Jmp::Jeq, R0, 0, 0), "fail"),
        ldx(Size::DW, R0, R0, -8),
        exit(),
        I::Label("fail"),
        mov64_imm(R0, -1),
        exit(),
    ]);
    let less = if via_subprog {
        func![
            mov64_reg(R6, R2),
            I::Call(2),
            mov64_reg(R7, R0),
            mov64_reg(R1, R6),
            I::Call(2),
            mov64_reg(R3, R0),
            mov64_imm(R0, 1),
            I::J(jmp_reg(Jmp::Jlt, R7, R3, 0), "out"),
            mov64_imm(R0, 0),
            I::Label("out"),
            exit(),
        ]
    } else {
        func![
            ldx(Size::DW, R3, R1, -8),
            ldx(Size::DW, R4, R2, -8),
            mov64_imm(R0, 1),
            I::J(jmp_reg(Jmp::Jlt, R3, R4, 0), "out"),
            mov64_imm(R0, 0),
            I::Label("out"),
            exit(),
        ]
    };
    let key_of = func![ldx(Size::DW, R0, R1, -8), exit()];
    let fs = if via_subprog { vec![main, less, key_of] } else { vec![main, less] };
    assemble(&fs).0
}

#[test]
fn rbtree_less_callback() {
    check("rbtree_less", &rbtree_program(false), None, false);
}

#[test]
fn a_callback_that_calls_a_subprogram() {
    check("rbtree_less_via_subprog", &rbtree_program(true), None, false);
}

/// Two `bpf_loop` call sites hand the same function to the helper, each
/// with a different word of the caller's frame as the context.
fn shared_callback_program() -> Vec<u64> {
    let mut main = func![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        alu64_imm(Alu::And, R7, 7),
        st(Size::DW, R10, -8, 0),
        st(Size::DW, R10, -16, 100),
    ];
    for (n, ctx) in [(3, -8), (2, -16)] {
        main.extend(func![
            mov64_reg(R1, R7),
            alu64_imm(Alu::Add, R1, n),
            I::LdFunc(R2, 1),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, ctx),
            mov64_imm(R4, 0),
            call(181),
        ]);
    }
    main.extend(func![
        ldx(Size::DW, R1, R10, -8),
        ldx(Size::DW, R2, R10, -16),
        alu64_imm(Alu::Mul, R1, 1000),
        alu64_reg(Alu::Add, R1, R2),
        mov64_reg(R0, R1),
        exit(),
    ]);
    assemble(&[
        main,
        func![
            ldx(Size::DW, R3, R2, 0),
            alu64_imm(Alu::Mul, R3, 3),
            alu64_reg(Alu::Add, R3, R1),
            stx(Size::DW, R2, R3, 0),
            mov64_imm(R0, 0),
            exit(),
        ],
    ])
    .0
}

#[test]
fn a_callback_shared_by_two_call_sites() {
    let p = shared_callback_program();
    check("shared_callback", &p, None, false);
    // both references survive
    let out = compile(&p, 10, "", &[]).unwrap();
    let refs = out.insns.iter().filter(|&&x| BpfInsn::from_u64(x).code == 0x18 && BpfInsn::from_u64(x).src == 4).count();
    assert_eq!(refs, 2, "{}", disasm(&out.insns));
}

// ------------------------------------------------------------ asynchronous

/// The element of `TIMERS` with key 0 holds a timer (or work queue) at
/// offset 0 and a counter at 16. The program sets the counter from its
/// context, arms the object with `cb` and returns; after it returned, the
/// callback `cb(map, key, value)` writes 3 * counter into `SEEN[key]`.
fn async_program(init: Vec<I>, set_cb: Vec<I>, start: Vec<I>) -> Vec<u64> {
    let mut main = func![
        mov64_reg(R6, R1),
        ldx(Size::DW, R7, R6, 0),
        st(Size::W, R10, -4, 0),
        ld_map_fd(R1, TIMERS),
        mov64_reg(R2, R10),
        alu64_imm(Alu::Add, R2, -4),
        call(1),
        I::J(jmp_imm(Jmp::Jeq, R0, 0, 0), "out"),
        mov64_reg(R8, R0),
        stx(Size::DW, R8, R7, 16),
        mov64_reg(R1, R8),
        ld_map_fd(R2, TIMERS),
        mov64_imm(R3, 0),
    ];
    main.extend(init);
    main.extend(func![mov64_reg(R1, R8), I::LdFunc(R2, 1), mov64_imm(R3, 0), mov64_imm(R4, 0)]);
    main.extend(set_cb);
    main.extend(func![mov64_reg(R1, R8), mov64_imm(R2, 0), mov64_imm(R3, 0)]);
    main.extend(start);
    main.extend(func![I::Label("out"), mov64_reg(R0, R7), alu64_imm(Alu::And, R0, 0xff), exit()]);
    assemble(&[
        main,
        func![
            ldx(Size::DW, R4, R3, 16),
            alu64_imm(Alu::Mul, R4, 3),
            stx(Size::DW, R10, R4, -8),
            ld_map_fd(R1, SEEN),
            mov64_reg(R3, R10),
            alu64_imm(Alu::Add, R3, -8),
            mov64_imm(R4, 0),
            call(2),
            mov64_imm(R0, 0),
            exit(),
        ],
    ])
    .0
}

#[test]
fn timer_callback() {
    let p = async_program(func![call(169)], func![call(170)], func![call(171)]);
    check("timer", &p, None, false);
}

#[test]
fn work_queue_callback() {
    let p = async_program(func![kcall(WQ_INIT)], func![kcall(WQ_SET_CALLBACK)], func![kcall(WQ_START)]);
    check("wq", &p, None, false);
}

// --------------------------------------------------------------- exception

/// `if (ctx[0] > 10) bpf_throw(ctx[0] * 3)`, directly or from a subprogram;
/// the exception callback returns cookie + 1. Nothing refers to the
/// callback: its start reaches the compiler as a `func_info` start.
fn exception_program(nested: bool) -> (Vec<u64>, usize) {
    let thrower = func![
        I::J(jmp_imm(Jmp::Jgt, R1, 10, 0), "throw"),
        mov64_reg(R0, R1),
        exit(),
        I::Label("throw"),
        alu64_imm(Alu::Mul, R1, 3),
        kcall(THROW),
        mov64_imm(R0, 0),
        exit(),
    ];
    let cb = func![mov64_reg(R0, R1), alu64_imm(Alu::Add, R0, 1), exit()];
    let (p, starts) = if nested {
        let main = func![
            mov64_reg(R6, R1),
            ldx(Size::DW, R7, R6, 0),
            mov64_reg(R1, R7),
            I::Call(1),
            alu64_imm(Alu::Add, R0, 1000),
            exit(),
        ];
        assemble(&[main, thrower, cb])
    } else {
        let mut main = func![mov64_reg(R6, R1), ldx(Size::DW, R1, R6, 0)];
        main.extend(thrower);
        assemble(&[main, cb])
    };
    (p, *starts.last().unwrap())
}

#[test]
fn exception_callback() {
    for nested in [false, true] {
        let (p, cb) = exception_program(nested);
        // without its start the callback is unreachable code: refused
        let e = compile(&p, 10, "", &[]).err().expect("refused without func_info");
        assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
        check(&format!("exception nested={nested}"), &p, Some(cb), false);
    }
}

// ------------------------------------------------------- the harness itself

/// The comparison must see what a callback does: change one instruction
/// inside the callback of each kind and the runs must differ on some input.
#[test]
fn the_comparison_sees_inside_callbacks() {
    let differs = |name: &str, p: &[u64], from: u64, to: u64, exc: Option<usize>| {
        let at = p.iter().rposition(|&x| x == from).unwrap_or_else(|| panic!("{name}: instruction not found"));
        let mut q = p.to_vec();
        q[at] = to;
        let seen = inputs().iter().any(|i| compare(&run_with(p, i, exc), &run_with(&q, i, exc)).is_err());
        assert!(seen, "{name}: a changed callback went unnoticed");
    };
    differs("bpf_loop", &bpf_loop_writes_next_to_its_context(), alu64_imm(Alu::Add, R4, 5), alu64_imm(Alu::Add, R4, 6), None);
    differs("for_each", &for_each_map_elem_program(), alu64_imm(Alu::Mul, R8, 100), alu64_imm(Alu::Mul, R8, 101), None);
    differs("find_vma", &find_vma_program(), ldx(Size::DW, R4, R2, 16), ldx(Size::DW, R4, R2, 24), None);
    differs("drain", &user_ringbuf_drain_program(0), alu64_imm(Alu::Mul, R2, 31), alu64_imm(Alu::Mul, R2, 37), None);
    let rb = rbtree_program(false);
    let jlt = rb.iter().copied().find(|&x| BpfInsn::from_u64(x).code == 0xad).unwrap();
    let mut jgt = BpfInsn::from_u64(jlt);
    jgt.code = 0x2d;
    differs("rbtree", &rb, jlt, jgt.to_u64(), None);
    differs("timer", &async_program(func![call(169)], func![call(170)], func![call(171)]), alu64_imm(Alu::Mul, R4, 3), alu64_imm(Alu::Mul, R4, 4), None);
    differs(
        "wq",
        &async_program(func![kcall(WQ_INIT)], func![kcall(WQ_SET_CALLBACK)], func![kcall(WQ_START)]),
        alu64_imm(Alu::Mul, R4, 3),
        alu64_imm(Alu::Mul, R4, 4),
        None,
    );
    let (p, cb) = exception_program(true);
    differs("exception", &p, alu64_imm(Alu::Add, R0, 1), alu64_imm(Alu::Add, R0, 2), Some(cb));
}
