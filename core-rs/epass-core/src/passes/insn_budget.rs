//! `insn_budget` and `jmp_complexity` (Instrument, default off): stop an
//! execution after a configured amount of executed code.
//!
//! The verifier bounds each program on its own (1M processed instructions),
//! but a chain of tail calls runs up to 33 programs, a callback runs as often
//! as its helper calls it, and a loop the verifier accepted can still run
//! long. This pass counts the code a run executes and `throw`s once the
//! count exceeds `limit`.
//!
//! **What is counted.** `insn_budget` counts IR instructions (every
//! non-phi instruction, terminators included; a call counts 1, whatever the
//! helper or kfunc then does). `jmp_complexity` counts executed basic blocks,
//! i.e. executed branch instructions (jumps, conditional jumps, returns; a
//! jump to the next block counts although code generation drops it). Not
//! counted: the instructions the pass adds, phi copies and register-allocator
//! spill code, time inside helpers and kfuncs.
//!
//! **Where.** The control-flow graph is cut into regions at *heads*: the
//! entry plus, with `at=loops` (default), the target of every retreating edge
//! of a depth-first search (every cycle contains one, also in an irreducible
//! graph); with `at=joins` also every block with two or more predecessors
//! (regions are then trees); with `at=blocks` every block (the exact count;
//! the v1 jump counter checked at every jump). Inside a region the edges form
//! a DAG. On entering a head the counter is charged the weight of the
//! **heaviest path** through the head's region (longest path over the DAG,
//! stopping at other heads), so a run is charged at least what it executes,
//! and the program throws if the counter then exceeds `limit`: it is stopped at
//! the head whose region could take it past the limit.
//!
//! **Where a check may not throw.** A `throw` is an exit, and the verifier
//! refuses an exit that holds a reference or a lock. A head reachable from a
//! call that may acquire or release one (a kfunc other than the iterator and
//! dynptr kfuncs, which take a frame address first: `bpf_obj_new`, RCU and
//! preemption sections, ...; the socket lookup, spin lock, ringbuf and
//! `bpf_kptr_xchg` helpers) is charged but not checked; in a subprogram also
//! a head from which such a call is reachable (it may release what the caller
//! holds), and every head of a subprogram that may return a non-scalar (its
//! caller would go on with `throw_ret` in place of a pointer). The count goes
//! on, and the next check outside such a region stops the run. A check in an
//! open-coded iterator loop is placed: the verifier rejects its `throw`
//! (unreleased iterator) until `lower_throw` destroys live iterators.
//!
//! **Callees.** A `throw` in a bpf-to-bpf callee or callback returns
//! `throw_ret` from that callee only. Its counter is its own (per
//! activation), so the caller is not stopped by it: the caller goes on with
//! `throw_ret` as the call's result and stops only when its own count
//! exceeds the limit (the callee's work is not added to it).
//!
//! **Two forms of check** (`indep`). *Cooperative* (default without `fd`):
//! the counter itself is compared; in a loop the verifier unrolls it knows
//! the count, decides the compare and deletes a check it proves never fires
//! (it costs nothing at run time then, and it protects only as long as the
//! verifier's model is right). *Independent* (`indep=1`, and always with
//! `fd`): the compare is made on a copy that went through the xor idiom of
//! the `forget` pass with a never-written slot (the identity at run time, an
//! unknown scalar to the verifier, which therefore never removes it; reading
//! the unwritten slot needs a privileged load), or, with `fd`, on the count
//! loaded from map memory the verifier does not track. A function with a loop
//! the verifier proves by convergence (`may_goto` or a kfunc call in the
//! function) gets independent checks in either mode: the verifier does not
//! count those iterations, and tracking a count there would keep it from
//! converging.
//!
//! **Storage.**
//! * Without `fd=`: a pass-owned 8-byte frame slot per function, set at entry.
//!   The budget holds per *activation* of a function: a bpf-to-bpf callee, a
//!   callback and a tail-called program each have their own. A callee that
//!   exceeds it throws: it returns `throw_ret` to its caller. This mode needs
//!   no loader and runs in the kernel host. A loop-free function whose
//!   heaviest path is within `limit` gets nothing: the bound is proved
//!   statically.
//! * With `fd=<map fd>`: a `BPF_MAP_TYPE_PERCPU_ARRAY` (key 4 bytes, value
//!   at least 8) whose element 0 carries the count of the current execution
//!   on this CPU from one program of a tail-call chain to the next. The main
//!   function looks it up at entry (and throws if the lookup fails), starts
//!   its counter from it, stores the counter back before every
//!   `bpf_tail_call`, and stores 0 before every `ret` and `throw`: a new
//!   execution starts where the main function leaves, not at an entry (a
//!   tail-called program also starts at its entry, and a successful tail call
//!   never returns). The chain is thus stopped at the first check at which
//!   the count of all its programs' main functions exceeds `limit`.
//!   Subprograms and callbacks keep a per-activation frame counter even
//!   then: they may run under the caller's spin lock, where no helper (the
//!   lookup) may be called. Limits: every program that shares the map must be
//!   instrumented with it (an uninstrumented program in a chain neither counts
//!   nor resets); a program that leaves through `bpf_throw` or through a
//!   `throw` that a later pass inserts does not reset (the next run on that
//!   CPU starts with the old count, which can only stop it early); a program
//!   that interrupts another one on the same CPU shares the counter, and its
//!   exit resets it; the lookup needs `bpf_map_lookup_elem`, which some
//!   `struct_ops` programs lack.
//!
//! Each check is `if c <= limit goto next` with the trap as its
//! fall-through, so the verifier explores the short trap path first and its
//! stack of pending branches does not grow with the iterations of a loop it
//! unrolls (an independent check there still costs the verifier the trap path
//! and the check once per unrolled iteration).
//!
//! Usage: `insn_budget(limit=<n>,fd=<map fd>,at=loops|joins|blocks,indep=0|1)`,
//! all optional (default `limit=1000000`, no `fd`, `at=loops`, `indep=1` with
//! `fd` and 0 without);
//! `jmp_complexity(...)` takes the same options (default `limit=100`).
//! `limit` is 1 to 2^40. The stopped program returns the gopt `throw_ret`
//! (default 0), which has to be a value the program type allows.

use crate::analysis::{Cfg, Class, Classes};
use crate::error::{Error, Result};
use crate::facts::RetClass;
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Builder, Callee, Cond, FrameSlot, Function, InsnId, Op, Size, SlotId, SymKind, Value, Width};
use crate::mem::{FVec, IdxVec};
use crate::passes::util::{parse_u64, split_before};
use crate::pm::{PassCx, PassInfo, Phase};

/// The Instrument passes that may add a `throw` run first, so that the
/// main function's reset covers their throws too.
const AFTER: &[&str] = &["clamp", "helper_check", "ret_range", "assert", "pointer_check", "divmod_range", "loop_counter", "forget", "flip", "div_by_zero", "heap_asan"];

pub const INFO: PassInfo = PassInfo {
    name: "insn_budget",
    phase: Phase::Instrument,
    after: AFTER,
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |arg| parse(arg, Unit::Insn).map(|_| ()),
    run: run_insn,
};

pub const JMP: PassInfo = PassInfo {
    name: "jmp_complexity",
    phase: Phase::Instrument,
    after: AFTER,
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |arg| parse(arg, Unit::Jmp).map(|_| ()),
    run: run_jmp,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    /// IR instructions (`insn_budget`).
    Insn,
    /// Basic blocks, i.e. branch instructions (`jmp_complexity`).
    Jmp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sites {
    Loops,
    Joins,
    Blocks,
}

#[derive(Clone, Copy, Debug)]
struct Args {
    limit: u64,
    fd: Option<u32>,
    at: Sites,
    /// Independent checks (`indep=1`): compare a copy of the counter that
    /// the verifier was made to forget. Default: on with `fd`, off without.
    indep: Option<bool>,
}

const MAX_LIMIT: u64 = 1 << 40;
const MAP_LOOKUP_ELEM: i32 = 1;

fn parse(arg: Option<&str>, unit: Unit) -> Result<Args> {
    let bad = |m: &'static str| Error::invalid_input(m);
    let mut a = match unit {
        Unit::Insn => Args { limit: 1_000_000, fd: None, at: Sites::Loops, indep: None },
        Unit::Jmp => Args { limit: 100, fd: None, at: Sites::Loops, indep: None },
    };
    let (mut seen_limit, mut seen_fd, mut seen_at, mut seen_indep) = (false, false, false, false);
    for item in arg.unwrap_or("").split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (k, v) = item.split_once('=').ok_or(bad("insn_budget: options are key=value"))?;
        let seen = match k.trim() {
            "limit" => {
                a.limit = match parse_u64(v) {
                    Some(n) if (1..=MAX_LIMIT).contains(&n) => n,
                    _ => return Err(bad("insn_budget: limit must be 1 to 2^40")),
                };
                &mut seen_limit
            }
            "fd" => {
                a.fd = Some(parse_u64(v).and_then(|n| u32::try_from(n).ok()).ok_or(bad("insn_budget: bad fd"))?);
                &mut seen_fd
            }
            "at" => {
                a.at = match v.trim() {
                    "loops" => Sites::Loops,
                    "joins" => Sites::Joins,
                    "blocks" => Sites::Blocks,
                    _ => return Err(bad("insn_budget: at must be loops, joins or blocks")),
                };
                &mut seen_at
            }
            "indep" => {
                a.indep = match v.trim() {
                    "0" => Some(false),
                    "1" => Some(true),
                    _ => return Err(bad("insn_budget: indep must be 0 or 1")),
                };
                &mut seen_indep
            }
            _ => return Err(bad("insn_budget: unknown option")),
        };
        if core::mem::replace(seen, true) {
            return Err(bad("insn_budget: option given twice"));
        }
    }
    Ok(a)
}

fn run_insn<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    run(f, cx, parse(arg, Unit::Insn)?, Unit::Insn)
}

fn run_jmp<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    run(f, cx, parse(arg, Unit::Jmp)?, Unit::Jmp)
}

fn weight(f: &Function<'_>, b: BlockId, unit: Unit) -> Result<u64> {
    match unit {
        Unit::Jmp => Ok(1),
        Unit::Insn => {
            let mut n = 0u64;
            for i in f.iter_block(b) {
                if !matches!(f.op(i)?, Op::Phi) {
                    n += 1;
                }
            }
            Ok(n)
        }
    }
}

fn first_non_phi(f: &Function<'_>, b: BlockId) -> Result<InsnId> {
    for i in f.iter_block(b) {
        if !matches!(f.op(i)?, Op::Phi) {
            return Ok(i);
        }
    }
    Err(Error::internal("insn_budget: block without terminator"))
}


/// Heads in reverse postorder with the weight of the heaviest path through
/// each head's region; also whether the function has a cycle.
#[inline(never)]
fn regions<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, cfg: &Cfg<'h>, a: &Args, unit: Unit) -> Result<(FVec<'h, (BlockId, u64)>, bool)> {
    let heap = f.heap();
    let nb = f.block_id_bound();
    let mut head: IdxVec<'h, BlockId, bool> = IdxVec::filled(heap, nb, false)?;
    *head.at_mut(f.entry())? = true;
    let mut cyclic = false;
    for &b in cfg.rpo() {
        let ib = cfg.rpo_index(b).ok_or(Error::internal("rpo"))?;
        if a.at == Sites::Blocks || (a.at == Sites::Joins && f.preds(b)?.len() >= 2) {
            *head.at_mut(b)? = true;
        }
        for &s in f.successors(b)?.as_slice() {
            cx.ctx.tick()?;
            if cfg.rpo_index(s).ok_or(Error::internal("rpo"))? <= ib {
                *head.at_mut(s)? = true;
                cyclic = true;
            }
        }
    }
    let mut len: IdxVec<'h, BlockId, u64> = IdxVec::filled(heap, nb, 0)?;
    for &b in cfg.rpo().iter().rev() {
        cx.ctx.tick()?;
        let mut m = 0u64;
        for &s in f.successors(b)?.as_slice() {
            if !*head.at(s)? {
                m = m.max(*len.at(s)?);
            }
        }
        *len.at_mut(b)? = weight(f, b, unit)?.saturating_add(m);
    }
    let mut heads = FVec::new(heap);
    for &b in cfg.rpo() {
        if *head.at(b)? {
            heads.push((b, *len.at(b)?))?;
        }
    }
    Ok((heads, cyclic))
}

/// Weight of the heaviest path from the entry of an acyclic function.
#[inline(never)]
fn longest_path<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, cfg: &Cfg<'h>, unit: Unit) -> Result<u64> {
    let mut len: IdxVec<'h, BlockId, u64> = IdxVec::filled(f.heap(), f.block_id_bound(), 0)?;
    for &b in cfg.rpo().iter().rev() {
        cx.ctx.tick()?;
        let mut m = 0u64;
        for &s in f.successors(b)?.as_slice() {
            m = m.max(*len.at(s)?);
        }
        *len.at_mut(b)? = weight(f, b, unit)?.saturating_add(m);
    }
    Ok(*len.at(f.entry())?)
}

const TAIL_CALL: i32 = 12;

/// Calls after which a `throw` (an exit) may be illegal: the program may hold
/// a reference or a lock the verifier wants released before an exit, or (in a
/// subprogram) release one its caller holds. Helpers: socket lookups and
/// release, spin lock and unlock, ringbuf reservations (also dynptr),
/// `bpf_kptr_xchg`. Kfuncs: every kfunc (`bpf_obj_new`, `bpf_rcu_read_lock`,
/// `bpf_preempt_disable`, ...) except those whose first argument is a frame
/// address: the open-coded iterator kfuncs (`bpf_iter_*`; the iterator lives
/// on the stack; `lower_throw` is to destroy a live iterator) and the dynptr
/// kfuncs. A check in an iterator loop is therefore placed, and rejected by
/// the verifier until `lower_throw` releases iterators.
fn holds_resource(f: &Function<'_>, classes: &Classes<'_>, i: InsnId) -> Result<bool> {
    Ok(match f.op(i)? {
        Op::Call { callee: Callee::Kfunc { .. }, .. } => {
            f.operand_count(i)? == 0 || classes.of(f.operand(i, 0)?).class != Class::Stack
        }
        Op::Call { callee: Callee::Helper(id), .. } => matches!(id, 84 | 85 | 86 | 93 | 94 | 99 | 131 | 132 | 133 | 194 | 198 | 199 | 200),
        _ => false,
    })
}

/// A loop the verifier proves by convergence rather than by unrolling
/// (`may_goto`, an iterator or other kfunc call in the function): it does not
/// count the iterations, so it cannot discharge a cooperative check there.
fn converges(f: &Function<'_>, cfg: &Cfg<'_>) -> Result<bool> {
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            if matches!(f.op(i)?, Op::MayGoto { .. } | Op::Call { callee: Callee::Kfunc { .. }, .. }) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Blocks where a check may not `throw`: reachable from a resource call (in
/// any function), or (in a subprogram) also reaching one.
#[inline(never)]
fn unsafe_blocks<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, cfg: &Cfg<'h>) -> Result<IdxVec<'h, BlockId, bool>> {
    let heap = f.heap();
    let nb = f.block_id_bound();
    let ret = |op: &Op| match op {
        Op::Call { callee: Callee::Helper(id), .. } => cx.facts.helper(*id).map_or(RetClass::Ptr, |s| s.ret),
        _ => RetClass::Ptr,
    };
    let classes = Classes::compute(f, cfg, cx.ctx, &ret)?;
    let mut has: IdxVec<'h, BlockId, bool> = IdxVec::filled(heap, nb, false)?;
    let mut bad: IdxVec<'h, BlockId, bool> = IdxVec::filled(heap, nb, false)?;
    let mut work: FVec<'h, BlockId> = FVec::new(heap);
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if holds_resource(f, &classes, i)? {
                *has.at_mut(b)? = true;
                work.push(b)?;
                break;
            }
        }
    }
    // Forward: everything after a resource call.
    let mut seeds: FVec<'h, BlockId> = FVec::new(heap);
    for &b in work.iter() {
        seeds.push(b)?;
    }
    while let Some(b) = work.pop() {
        cx.ctx.tick()?;
        for &s in f.successors(b)?.as_slice() {
            if !*bad.at(s)? {
                *bad.at_mut(s)? = true;
                work.push(s)?;
            }
        }
    }
    if f.is_sub() && !returns_scalars(f, &classes, cfg)? {
        // A subprogram that throws returns `throw_ret` to its caller, which
        // goes on with it: only where every return value is a scalar.
        for &b in cfg.rpo() {
            *bad.at_mut(b)? = true;
        }
        return Ok(bad);
    }
    if f.is_sub() {
        // Backward: everything before one (it may release what the caller holds).
        let mut back: IdxVec<'h, BlockId, bool> = IdxVec::filled(heap, nb, false)?;
        for &b in seeds.iter() {
            *back.at_mut(b)? = true;
            work.push(b)?;
        }
        while let Some(b) = work.pop() {
            cx.ctx.tick()?;
            for &p in f.preds(b)? {
                if cfg.is_reachable(p) && !*back.at(p)? {
                    *back.at_mut(p)? = true;
                    work.push(p)?;
                }
            }
        }
        for &b in cfg.rpo() {
            if *back.at(b)? {
                *bad.at_mut(b)? = true;
            }
        }
    }
    Ok(bad)
}

/// Every `ret` of the function returns a scalar (or nothing).
fn returns_scalars<'h>(f: &Function<'h>, classes: &Classes<'h>, cfg: &Cfg<'h>) -> Result<bool> {
    for &b in cfg.rpo() {
        if let Some(t) = f.terminator(b)? {
            if f.op(t)? == Op::Ret {
                let v = f.operand(t, 0)?;
                if v != Value::Undef && classes.of(v).class != Class::Scalar {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    /// Checks the verifier may discharge (it tracks the counter).
    cooperative: u32,
    /// Checks on a value the verifier knows nothing about.
    independent: u32,
    charge_only: u32,
    discharged: u32,
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, a: Args, unit: Unit) -> Result<()> {
    let name = match unit {
        Unit::Insn => "insn_budget",
        Unit::Jmp => "jmp_complexity",
    };
    // The shared counter lives in the main function only: a subprogram may
    // run under a caller's spin lock, where no helper (the map lookup) may be
    // called.
    let fd = if f.is_sub() { None } else { a.fd };
    let indep = a.indep.unwrap_or(a.fd.is_some());
    let mut sites: FVec<'h, (BlockId, u64, bool)> = FVec::new(f.heap());
    let conv;
    {
        let cfg = Cfg::compute(f, cx.ctx)?;
        let (heads, cyclic) = regions(f, cx, &cfg, &a, unit)?;
        if fd.is_none() && !cyclic {
            // Every run of an acyclic function executes at most its heaviest path.
            let total = longest_path(f, cx, &cfg, unit)?;
            if total <= a.limit {
                crate::ctx_log!(cx.ctx, crate::Level::Info, "{}: 0 checks, {} discharged (acyclic, at most {} <= {})\n", name, heads.len(), total, a.limit);
                return Ok(());
            }
        }
        let bad = unsafe_blocks(f, cx, &cfg)?;
        for &(h, l) in heads.iter() {
            sites.push((h, l, !*bad.at(h)?))?;
        }
        conv = converges(f, &cfg)?;
    }
    // A cooperative check in a loop the verifier proves by convergence would
    // make it track the count per iteration (it never converges then):
    // such a function gets independent checks.
    let form = if indep || conv { Form::Independent } else { Form::Cooperative };
    let n = instrument(f, &sites, a.limit, fd, form)?;
    crate::ctx_log!(
        cx.ctx,
        crate::Level::Info,
        "{}: {} cooperative and {} independent checks inserted, {} charges without a check (a resource may be held), {} discharged{}\n",
        name,
        n.cooperative,
        n.independent,
        n.charge_only,
        n.discharged,
        if fd.is_some() { ", shared counter" } else { "" }
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Cooperative,
    Independent,
}

/// End the block `h` before `first` with `if c <= limit goto rest`, the
/// fallthrough being a new trap block: `[*p = 0;] throw`. The verifier
/// explores the short trap path first and then the pushed continuation, so
/// a check in a loop it unrolls does not pile up pending states.
fn check<'h>(f: &mut Function<'h>, first: InsnId, c: Value, limit: u64, reset: Option<Value>) -> Result<BlockId> {
    let origin = f.insn(first)?.origin;
    let (head, tail) = split_before(f, first)?;
    let err = f.add_block()?;
    {
        let mut b = Builder::at_end(f, err);
        b.set_origin(origin);
        if let Some(p) = reset {
            b.store(Size::B8, p, 0, Value::Const(0))?;
        }
        b.throw()?;
    }
    let mut b = Builder::at_end(f, head);
    b.set_origin(origin);
    b.condbr(Cond::Ule, Width::W64, c, Value::Const(limit), tail, err)?;
    Ok(err)
}

/// Instrument the heads `(block, charge, a throw is legal there)`. The
/// counter is a pass-owned frame slot (loaded, incremented and stored back
/// at each head). A cooperative check compares it directly: where the
/// verifier knows the count (a loop it unrolls) it decides the check and
/// deletes it. An independent check compares a copy passed through the
/// `forget` pass's xor idiom with a never-written slot (an unknown value to
/// the verifier, the identity at run time), so it always executes. With
/// `fd`, the main function starts the counter from element 0 of the map
/// (unknown to the verifier: its checks are independent without the idiom),
/// stores it back before every tail call and resets it at every exit.
#[inline(never)]
fn instrument<'h>(f: &mut Function<'h>, sites: &FVec<'h, (BlockId, u64, bool)>, limit: u64, fd: Option<u32>, form: Form) -> Result<Counts> {
    let mut n = Counts::default();
    let mut traps: FVec<'h, BlockId> = FVec::new(f.heap());
    let entry = f.entry();
    let slot = f.add_slot(FrameSlot { size: 8, align: 8, may_hold_ptr: false })?;
    let mut first = first_non_phi(f, entry)?;
    let origin = f.insn(first)?.origin;
    // Prologue.
    let p = match fd {
        None => None,
        Some(fd) => {
            // The counter slot holds the lookup key (0) first.
            let mut b = Builder::new(f, At::Before(first));
            b.set_origin(origin);
            b.slot_store(slot, Value::Const(0))?;
            let map = b.ldsym(SymKind::MapFd, u64::from(fd))?;
            let kaddr = b.slot_addr(slot, 0)?;
            let p = b.call(Callee::Helper(MAP_LOOKUP_ELEM), &[map, kaddr])?;
            let (e, body) = split_before(f, first)?;
            let errnull = f.add_block()?;
            Builder::at_end(f, errnull).throw()?;
            traps.push(errnull)?;
            let mut b = Builder::at_end(f, e);
            b.set_origin(origin);
            b.condbr(Cond::Ne, Width::W64, p, Value::Const(0), body, errnull)?;
            first = first_non_phi(f, body)?;
            Some(p)
        }
    };
    // The never-written slot of the xor idiom (frame counters only).
    let mut unknown: Option<SlotId> = None;
    for &(h, l, safe) in sites.iter() {
        let at = if h == entry { first } else { first_non_phi(f, h)? };
        let origin = f.insn(at)?.origin;
        let mut b = Builder::new(f, At::Before(at));
        b.set_origin(origin);
        let c = if h == entry {
            // The entry runs once per activation: its charge starts the counter.
            match p {
                Some(p) => {
                    let s = b.load(Size::B8, false, p, 0)?;
                    b.bin(BinOp::Add, Width::W64, s, Value::Const(l))?
                }
                None => Value::Const(l),
            }
        } else {
            let c = b.slot_load(slot)?;
            b.bin(BinOp::Add, Width::W64, c, Value::Const(l))?
        };
        b.slot_store(slot, c)?;
        if p.is_none() && h == entry && l <= limit {
            n.discharged += 1;
            continue;
        }
        if !safe {
            n.charge_only += 1;
            continue;
        }
        // The compare needs a register: a constant entry charge is read back.
        let c = match c {
            Value::Const(_) => b.slot_load(slot)?,
            c => c,
        };
        let v = match (p, form) {
            (Some(_), _) => {
                n.independent += 1;
                c
            }
            (None, Form::Cooperative) => {
                n.cooperative += 1;
                c
            }
            (None, Form::Independent) => {
                n.independent += 1;
                let u = match unknown {
                    Some(u) => u,
                    None => {
                        let u = f.add_slot(FrameSlot { size: 8, align: 8, may_hold_ptr: false })?;
                        unknown = Some(u);
                        u
                    }
                };
                crate::passes::forget::idiom(f, Some(u), At::Before(at), c, crate::passes::forget::Kind::XorSlot, Some(origin.unwrap_or(u32::MAX)))?
            }
        };
        traps.push(check(f, at, v, limit, p)?)?;
    }
    if let Some(p) = p {
        // Hand the count to a tail-called program; reset it where the main
        // function leaves (a new execution starts there).
        let mut tails: FVec<'h, InsnId> = FVec::new(f.heap());
        let mut exits: FVec<'h, InsnId> = FVec::new(f.heap());
        for blk in f.blocks() {
            // Our traps reset already; the null trap has no counter.
            if traps.contains(&blk) {
                continue;
            }
            for i in f.iter_block(blk) {
                match f.op(i)? {
                    Op::Call { callee: Callee::Helper(TAIL_CALL), .. } => tails.push(i)?,
                    Op::Ret | Op::Throw => exits.push(i)?,
                    _ => {}
                }
            }
        }
        for &t in tails.iter() {
            let origin = f.insn(t)?.origin;
            let mut b = Builder::new(f, At::Before(t));
            b.set_origin(origin);
            let c = b.slot_load(slot)?;
            b.store(Size::B8, p, 0, c)?;
        }
        for &t in exits.iter() {
            let origin = f.insn(t)?.origin;
            let mut b = Builder::new(f, At::Before(t));
            b.set_origin(origin);
            b.store(Size::B8, p, 0, Value::Const(0))?;
        }
    }
    Ok(n)
}
