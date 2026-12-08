//! `msan` (Canonicalize, before `stack_promote`): stop a read of a stack byte
//! that the function has not written.
//!
//! **Property.** In every activation of every function (the main program,
//! each bpf-to-bpf callee and each callback has its own 512-byte frame), a
//! load from the function's own frame (`[r10 + c]` or a pointer derived from
//! `r10`) whose bytes include one that was not written earlier in the same
//! activation throws instead of reading it. Granularity is the byte: a 4-byte
//! store followed by an 8-byte load of the same slot is a violation. "Written"
//! means:
//!
//! * a store of the function through a frame pointer (constant or variable
//!   offset);
//! * a helper call that receives a frame pointer, by the helper prototype
//!   (`helper_args`): an `ARG_PTR_TO_UNINIT_MEM` buffer and its size argument
//!   (a constant size marks exactly `[p, p + size)`; a variable size
//!   everything from `p` to the frame top), the fixed-size `long`/`int`/dynptr
//!   arguments (8, 4, 16 bytes); read-only memory, map keys and map values
//!   (`R`, `K`, `V`) write nothing; any other argument kind everything from `p`
//!   to the frame top;
//! * conservatively, everything from `p` to the frame top for a kfunc that
//!   receives `p = r10 + c`, and **the whole frame** for a frame pointer
//!   handed to code of the program (a local call, a helper that runs a
//!   callback, a call that also receives a function reference), to a call
//!   with unknown arity, through a frame pointer whose offset is unknown, or
//!   to an opaque instruction (atomics). Such bytes count as written whether or
//!   not the callee writes them: the pass never stops a read of written
//!   bytes, at the price of missing a read of a byte that the callee left
//!   unwritten.
//!
//! The check is on the read, not on the use of the value: a read whose value
//! is ignored afterwards (a speculative load, a struct copy with padding) is
//! stopped too.
//!
//! The bound of every check is a fixed fact, the 512-byte frame of the
//! activation and the bytes the access covers; nothing depends on the
//! verifier's inference.
//!
//! **Not covered.** Reads through a pointer into *another* activation's frame
//! (a callee or callback reading its caller's frame through an argument) are
//! not checked: the callee's frame pointer is its own `r10`. Helper reads of
//! the frame (`bpf_map_update_elem` of a key with padding, a perf event
//! record) are checked only with `msan(args)`: the prototype gives the size
//! of read-only memory arguments (`R` + `S`) when it is a constant; map keys
//! and values (`K`, `V`) need the map's sizes, which the host does not supply,
//! and stay unchecked. A `throw` in a callee returns `throw_ret` from that
//! callee; its caller goes on with that value as the call's result. Reads that
//! the verifier already refuses (unprivileged programs, constant-offset reads
//! when `allow_uninit_stack` is off) are checked anyway.
//!
//! **What is decided statically.** A forward must-analysis ("written on every
//! path") and a may-analysis ("written on some path") over the bytes of the
//! frame decide each constant-offset read:
//!
//! * every byte written on every path: no check (discharged);
//! * some byte written on no path: the read always violates the property; it
//!   is replaced by `throw` (the pass logs a warning with the instruction);
//! * otherwise a run-time check of the bytes not written on every path.
//!
//! Only those bytes get a run-time shadow: 1 bit per stack byte, one shadow
//! byte per 8-byte granule, in one pass-owned frame slot that covers the
//! granules from the lowest to the highest tracked one (8 to 64 bytes of
//! stack, rounded up to 8; zeroed at function entry with one 8-byte store per
//! 64 frame bytes). A read through a frame pointer with a variable offset
//! needs every byte at or above the lowest address it can reach tracked.
//! Stores update the shadow only for tracked bytes that the must-analysis
//! does not already know to be written: an aligned 8-byte store of a
//! granule is one `store.u8 0xff`, narrower stores a load/or/store. Stack
//! accesses are aligned to their size (the verifier requires it), so one
//! access touches one shadow byte; a check is a shadow load, an `and` unless
//! the access covers the whole granule, and a branch to `throw`.
//!
//! An access with a variable offset computes its frame offset at run time as
//! `addr - r10` (a pointer difference, which the verifier allows when it
//! allows reads of uninitialised stack: `allow_ptr_leaks` and
//! `allow_uninit_stack` are both `perfmon_capable()`); an address outside the
//! tracked range is not checked (a pointer that is not a frame pointer on this
//! path, e.g. a phi of a frame pointer and a map value).
//!
//! **Placement.** The pass runs before `stack_promote`, which forwards stored
//! values to loads and defines a read that no store reaches as 0: after it
//! the reads are gone. The shadow uses pass-owned slots that no later pass
//! promotes or removes, and the guards are branches to `throw`, which the
//! optimisations keep. With `!stack_promote` the analysis is the same.
//!
//! **Cooperative and independent checks.** By default (`indep=0`) a check is
//! a load of the shadow byte and a branch to its own `throw` block. The
//! verifier tracks the shadow's contents on each path (constant stores into a
//! stack slot), so it removes a check that no path it explores can fail: such
//! a check costs nothing at run time, and protects nothing where the
//! verifier's own tracking of stack writes is wrong. With `indep=1` the
//! loaded shadow byte goes through the stack idiom of `forget` (a 4-byte
//! store and load in the upper half of a pass-owned slot, which the verifier
//! does not track): the verifier cannot decide the check and it always
//! executes (2 more instructions per check, 8 more bytes of stack).
//!
//! Usage: `msan`, `msan(args)` (also helper reads of constant size),
//! `msan(indep=1)`, `msan(args;indep=1)`. `verbose` logs the reads checked
//! at run time and their form, discharged and always violating, the shadow
//! updates and the shadow size.

use crate::analysis::facts::{call_runs_code, func_values};
use crate::analysis::{Cfg, Magnitude, Provenance, StackFact};
use crate::error::{Error, Result};
use crate::ir::cleanup::remove_unreachable;
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Callee, Cond, FrameSlot, Function, InsnId, Op, Size, SlotId, Value, Width};
use crate::mem::{FVec, IdxVec};
use crate::passes::helper_args::arg_kinds;
use crate::passes::util::{has_ringbuf_reserve, split_before};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "msan",
    phase: Phase::Canonicalize,
    after: &["frame_align"],
    before: &["stack_promote"],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |a| parse(a).map(|_| ()),
    run,
};

/// Frame size in bytes; byte `k` of a [`Bits`] is frame offset `k - 512`.
const FRAME: i64 = 512;

/// One bit per frame byte.
type Bits = [u64; 8];
const NONE: Bits = [0; 8];
const ALL: Bits = [u64::MAX; 8];

/// `(args, indep)`.
fn parse(a: Option<&str>) -> Result<(bool, bool)> {
    let mut r = (false, false);
    for it in crate::passes::util::items(a) {
        match it {
            "args" => r.0 = true,
            "indep=1" => r.1 = true,
            "indep=0" => r.1 = false,
            _ => return Err(Error::invalid_input("msan: expected `args`, `indep=0|1`")),
        }
    }
    Ok(r)
}

fn set_range(s: &mut Bits, lo: u16, n: u16) {
    let hi = (u32::from(lo) + u32::from(n)).min(FRAME as u32);
    for k in u32::from(lo)..hi {
        if let Some(w) = s.get_mut((k / 64) as usize) {
            *w |= 1u64 << (k % 64);
        }
    }
}

fn range_bits(lo: u16, n: u16) -> Bits {
    let mut s = NONE;
    set_range(&mut s, lo, n);
    s
}

fn and(a: &Bits, b: &Bits) -> Bits {
    let mut r = NONE;
    for (k, w) in r.iter_mut().enumerate() {
        *w = a.get(k).copied().unwrap_or(0) & b.get(k).copied().unwrap_or(0);
    }
    r
}

fn or_in(a: &mut Bits, b: &Bits) {
    for (k, w) in a.iter_mut().enumerate() {
        *w |= b.get(k).copied().unwrap_or(0);
    }
}

fn minus(a: &Bits, b: &Bits) -> Bits {
    let mut r = NONE;
    for (k, w) in r.iter_mut().enumerate() {
        *w = a.get(k).copied().unwrap_or(0) & !b.get(k).copied().unwrap_or(0);
    }
    r
}

fn is_empty(a: &Bits) -> bool {
    a.iter().all(|&w| w == 0)
}

/// Shadow byte of granule `g` (bits of frame bytes `8g..8g+8`).
fn granule(s: &Bits, g: usize) -> u8 {
    s.get(g / 8).map_or(0, |w| (w >> ((g % 8) * 8)) as u8)
}

/// A frame access, in frame-byte indexes (`offset + 512`).
#[derive(Clone, Copy, Debug)]
enum Ev {
    /// Constant-offset read of `[lo, lo + n)`.
    Read { lo: u16, n: u16 },
    /// Constant-offset write (or conservative write) of `[lo, lo + n)`.
    Write { lo: u16, n: u16 },
    /// Read through a frame pointer with a variable offset (operand 0 of a
    /// load); `lo` is the lowest index it can reach.
    VarRead { lo: u16 },
    /// Store through a frame pointer with a variable offset.
    VarWrite,
}

/// `[c, c + n)` as frame indexes, if inside the frame.
fn frame_range(c: i64, n: u32) -> Option<(u16, u16)> {
    let lo = c.checked_add(FRAME)?;
    let n = i64::from(n);
    if lo < 0 || lo.checked_add(n)? > FRAME || n == 0 {
        return None;
    }
    Some((lo as u16, n as u16))
}

fn whole() -> Ev {
    Ev::Write { lo: 0, n: FRAME as u16 }
}

/// Up to the frame top from index `lo`.
fn to_top(lo: u16) -> Ev {
    Ev::Write { lo, n: (FRAME as u16).saturating_sub(lo) }
}

/// The frame events of instruction `i`, reads first.
#[inline(never)]
fn classify<'h>(
    f: &Function<'h>,
    prov: &Provenance<'h>,
    funcs: &IdxVec<'h, InsnId, bool>,
    args: bool,
    i: InsnId,
    out: &mut FVec<'h, (InsnId, Ev)>,
) -> Result<()> {
    match f.op(i)? {
        Op::Load { size, off, .. } => match prov.of(f.operand(i, 0)?) {
            StackFact::Stack { lo, exact: true } => {
                if let Some((l, n)) = frame_range(lo.saturating_add(i64::from(off)), size.bytes()) {
                    out.push((i, Ev::Read { lo: l, n }))?;
                }
            }
            StackFact::Stack { lo, exact: false } => {
                let l = lo.saturating_add(i64::from(off)).saturating_add(FRAME).clamp(0, FRAME - 1);
                out.push((i, Ev::VarRead { lo: l as u16 }))?;
            }
            StackFact::Unknown | StackFact::Unseen => out.push((i, Ev::VarRead { lo: 0 }))?,
            StackFact::NotStack => {}
        },
        Op::Store { size, off } => match prov.of(f.operand(i, 0)?) {
            StackFact::Stack { lo, exact: true } => {
                if let Some((l, n)) = frame_range(lo.saturating_add(i64::from(off)), size.bytes()) {
                    out.push((i, Ev::Write { lo: l, n }))?;
                }
            }
            StackFact::NotStack => {}
            _ => out.push((i, Ev::VarWrite))?,
        },
        Op::Call { callee, unknown_arity } => {
            let runs = call_runs_code(f, i, callee, funcs)?;
            let n = f.operand_count(i)?;
            let kinds = match callee {
                Callee::Helper(id) => arg_kinds(id),
                _ => [b'o'; 5],
            };
            // reads first: they see the frame before the call
            for pass in 0..2 {
                for k in 0..n {
                    let fact = prov.of(f.operand(i, k)?);
                    if fact == StackFact::NotStack {
                        continue;
                    }
                    let kind = kinds.get(k).copied().unwrap_or(b'o');
                    let size = match (kinds.get(k + 1), f.operand(i, k + 1).ok()) {
                        (Some(b'S'), Some(Value::Const(c))) if c > 0 && c <= FRAME as u64 => Some(c as u32),
                        _ => None,
                    };
                    let at = match fact {
                        StackFact::Stack { lo, exact: true } => frame_range(lo, 1).map(|r| r.0),
                        _ => None,
                    };
                    let plain = !runs && !unknown_arity;
                    let ev = match (at, callee) {
                        (Some(a), Callee::Helper(_)) if plain => match kind {
                            b'R' | b'K' | b'V' => {
                                if pass == 0 && args && kind == b'R' {
                                    if let Some((l, n)) = size.and_then(|s| frame_range(i64::from(a) - FRAME, s)) {
                                        out.push((i, Ev::Read { lo: l, n }))?;
                                    }
                                }
                                None
                            }
                            b'M' => Some(match size.and_then(|s| frame_range(i64::from(a) - FRAME, s)) {
                                Some((l, n)) => Ev::Write { lo: l, n },
                                None => to_top(a),
                            }),
                            b'L' => Some(Ev::Write { lo: a, n: 8.min(FRAME as u16 - a) }),
                            b'I' => Some(Ev::Write { lo: a, n: 4.min(FRAME as u16 - a) }),
                            b'D' => Some(Ev::Write { lo: a, n: 16.min(FRAME as u16 - a) }),
                            _ => Some(to_top(a)),
                        },
                        (Some(a), Callee::Kfunc { .. }) if plain => Some(to_top(a)),
                        _ => Some(whole()),
                    };
                    if pass == 1 {
                        if let Some(ev) = ev {
                            out.push((i, ev))?;
                        }
                    }
                }
            }
        }
        Op::Opaque(_) => {
            for v in f.operands(i) {
                if prov.of(v) != StackFact::NotStack {
                    out.push((i, whole()))?;
                    break;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Apply a write to the must/may states.
fn apply(ev: Ev, must: &mut Bits, may: &mut Bits) {
    match ev {
        Ev::Write { lo, n } => {
            set_range(must, lo, n);
            set_range(may, lo, n);
        }
        Ev::VarWrite => *may = ALL,
        Ev::Read { .. } | Ev::VarRead { .. } => {}
    }
}

#[derive(Clone, Copy, Debug)]
enum Act {
    /// The read always sees an unwritten byte.
    Bad(InsnId),
    /// Check the shadow bits `need` before the read.
    Check(InsnId, Bits),
    /// Check the bytes of the load at run time.
    VarCheck(InsnId),
    /// Before the write: set `set` (tracked, not yet known written); granules
    /// whose tracked bits are all set afterwards (`left` empty) take one byte
    /// store.
    Update(InsnId, Bits, Bits),
    VarUpdate(InsnId),
}

/// Per-block entry states of the must and may analyses.
struct Flow<'h> {
    must: IdxVec<'h, BlockId, Bits>,
    may: IdxVec<'h, BlockId, Bits>,
}

#[inline(never)]
fn solve<'h>(f: &Function<'h>, cfg: &Cfg<'h>, evs: &FVec<'h, (InsnId, Ev)>, span: &IdxVec<'h, BlockId, (u32, u32)>, cx: &PassCx<'_, 'h>) -> Result<Flow<'h>> {
    let heap = f.heap();
    let mut fl = Flow { must: IdxVec::filled(heap, f.block_id_bound(), ALL)?, may: IdxVec::filled(heap, f.block_id_bound(), NONE)? };
    let mut out_must: IdxVec<'h, BlockId, Bits> = IdxVec::filled(heap, f.block_id_bound(), ALL)?;
    let mut out_may: IdxVec<'h, BlockId, Bits> = IdxVec::filled(heap, f.block_id_bound(), NONE)?;
    let entry = f.entry();
    let mut changed = true;
    while changed {
        changed = false;
        for &b in cfg.rpo() {
            cx.ctx.tick()?;
            let (mut must, mut may) = if b == entry { (NONE, NONE) } else { (ALL, NONE) };
            for &p in f.preds(b)? {
                if !cfg.is_reachable(p) {
                    continue;
                }
                must = and(&must, out_must.at(p)?);
                or_in(&mut may, out_may.at(p)?);
            }
            *fl.must.at_mut(b)? = must;
            *fl.may.at_mut(b)? = may;
            let (s, e) = *span.at(b)?;
            for k in s..e {
                if let Some(&(_, ev)) = evs.get(k as usize) {
                    apply(ev, &mut must, &mut may);
                }
            }
            if *out_must.at(b)? != must || *out_may.at(b)? != may {
                *out_must.at_mut(b)? = must;
                *out_may.at_mut(b)? = may;
                changed = true;
            }
        }
    }
    Ok(fl)
}

/// Counters for the log.
#[derive(Default)]
struct Stats {
    checks: u32,
    var_checks: u32,
    discharged: u32,
    bad: u32,
    updates: u32,
    /// Checks not placed because a spin lock may be held there.
    locked: u32,
}

/// What the pass will emit.
struct Plan<'h> {
    acts: FVec<'h, Act>,
    /// Frame bytes with an exact shadow bit.
    tracked: Bits,
    st: Stats,
}

/// Decide every read (`tracked` collects the bytes that need a shadow), then
/// every write (which needs `tracked`).
#[inline(never)]
fn decide<'h>(
    f: &Function<'h>,
    cfg: &Cfg<'h>,
    fl: &Flow<'h>,
    evs: &FVec<'h, (InsnId, Ev)>,
    span: &IdxVec<'h, BlockId, (u32, u32)>,
    plan: &mut Plan<'h>,
    cx: &PassCx<'_, 'h>,
) -> Result<()> {
    let Plan { acts, tracked, st } = plan;
    for round in 0..2 {
        for &b in cfg.rpo() {
            let mut must = *fl.must.at(b)?;
            let mut may = *fl.may.at(b)?;
            let (s, e) = *span.at(b)?;
            for k in s..e {
                cx.ctx.tick()?;
                let Some(&(i, ev)) = evs.get(k as usize) else { continue };
                match (round, ev) {
                    (0, Ev::Read { lo, n }) => {
                        let bytes = range_bits(lo, n);
                        let need = minus(&bytes, &must);
                        if is_empty(&need) {
                            st.discharged += 1;
                        } else if !is_empty(&minus(&bytes, &may)) {
                            st.bad += 1;
                            crate::ctx_log!(cx.ctx, crate::Level::Warn, "msan: the read at {:?} always sees an unwritten stack byte (r10{:+}, {} bytes)\n", f.insn(i)?.origin, i64::from(lo) - FRAME, n);
                            acts.push(Act::Bad(i))?;
                        } else {
                            st.checks += 1;
                            crate::ctx_log!(cx.ctx, crate::Level::Debug, "msan: run-time check of the read at {:?} (r10{:+}, {} bytes)\n", f.insn(i)?.origin, i64::from(lo) - FRAME, n);
                            or_in(tracked, &need);
                            acts.push(Act::Check(i, need))?;
                        }
                    }
                    (0, Ev::VarRead { lo }) => {
                        st.var_checks += 1;
                        crate::ctx_log!(cx.ctx, crate::Level::Debug, "msan: run-time check of the variable-offset read at {:?} (at or above r10{:+})\n", f.insn(i)?.origin, i64::from(lo) - FRAME);
                        set_range(tracked, lo, (FRAME as u16).saturating_sub(lo));
                        acts.push(Act::VarCheck(i))?;
                    }
                    (1, Ev::Write { lo, n }) => {
                        let w = range_bits(lo, n);
                        let set = minus(&and(&w, tracked), &must);
                        if !is_empty(&set) {
                            let mut known = must;
                            or_in(&mut known, &w);
                            let left = minus(tracked, &known);
                            st.updates += 1;
                            acts.push(Act::Update(i, set, left))?;
                        }
                    }
                    (1, Ev::VarWrite) if !is_empty(tracked) => {
                        st.updates += 1;
                        acts.push(Act::VarUpdate(i))?;
                    }
                    _ => {}
                }
                apply(ev, &mut must, &mut may);
            }
        }
    }
    Ok(())
}

/// Where the shadow lives: granules `gmin..=gmax` of the frame in `slot`.
#[derive(Clone, Copy)]
struct Shadow {
    slot: SlotId,
    gmin: usize,
    /// Tracked frame bytes from `gmin * 8` (a multiple of 8).
    span: u64,
}

struct Emit {
    err: Option<BlockId>,
    /// Every check gets its own `throw` block (cooperative checks: a branch
    /// whose target another branch also reaches survives the verifier's
    /// dead-code removal even when it is redundant).
    per_guard: bool,
    /// Independent checks: the shadow byte goes through the stack idiom of
    /// `forget`, so the verifier cannot decide the check.
    indep: bool,
    fslot: Option<SlotId>,
}

fn err_block<'h>(f: &mut Function<'h>, em: &mut Emit, origin: Option<u32>) -> Result<BlockId> {
    if let (Some(e), false) = (em.err, em.per_guard) {
        return Ok(e);
    }
    let e = f.add_block()?;
    let t = f.insert(At::End(e), Op::Throw, &[])?;
    f.set_origin(t, origin)?;
    if !em.per_guard {
        em.err = Some(e);
    }
    Ok(e)
}

fn ins<'h>(f: &mut Function<'h>, at: At, origin: Option<u32>, op: Op, opnds: &[Value]) -> Result<Value> {
    let id = f.insert(at, op, opnds)?;
    f.set_origin(id, origin)?;
    Ok(Value::Insn(id))
}

fn bin<'h>(f: &mut Function<'h>, at: At, origin: Option<u32>, op: BinOp, a: Value, b: Value) -> Result<Value> {
    ins(f, at, origin, Op::Bin { op, w: Width::W64 }, &[a, b])
}

/// Shadow byte of granule `g` (frame granule index).
fn shadow_at<'h>(f: &mut Function<'h>, at: At, origin: Option<u32>, sh: Shadow, g: usize) -> Result<Value> {
    let off = i32::try_from(g.checked_sub(sh.gmin).ok_or(Error::internal("msan: granule"))?).map_err(|_| Error::internal("msan: granule"))?;
    ins(f, at, origin, Op::SlotAddr { slot: sh.slot, off }, &[])
}

/// `if (shadow[g] & need) != need -> throw`, in front of `i`, for every granule.
fn emit_check<'h>(f: &mut Function<'h>, em: &mut Emit, sh: Shadow, i: InsnId, need: &Bits) -> Result<()> {
    let origin = f.insn(i)?.origin;
    for g in 0..(FRAME as usize / 8) {
        let m = granule(need, g);
        if m == 0 {
            continue;
        }
        let (head, tail) = split_before(f, i)?;
        let at = At::End(head);
        let a = shadow_at(f, at, origin, sh, g)?;
        let mut x = ins(f, at, origin, Op::Load { size: Size::B1, signed: false, off: 0 }, &[a])?;
        if em.indep {
            x = crate::passes::forget::forget_scalar(f, &mut em.fslot, at, x, true, origin)?;
        }
        if m != 0xff {
            x = bin(f, at, origin, BinOp::And, x, Value::Const(u64::from(m)))?;
        }
        let e = err_block(f, em, origin)?;
        ins(f, at, origin, Op::CondBr { cond: Cond::Ne, w: Width::W64, t: e, f: tail }, &[x, Value::Const(u64::from(m))])?;
    }
    Ok(())
}

/// Before the write `i`: set the bits `set`; a granule (or a whole 8-byte
/// shadow word) whose tracked bits are all known set afterwards takes a store.
fn emit_update<'h>(f: &mut Function<'h>, sh: Shadow, i: InsnId, set: &Bits, left: &Bits) -> Result<()> {
    let origin = f.insn(i)?.origin;
    let at = At::Before(i);
    let words = (sh.span / 64) as usize;
    for w in 0..words {
        let g0 = sh.gmin + w * 8;
        let mut any = false;
        let mut full = true;
        for g in g0..g0 + 8 {
            any |= granule(set, g) != 0;
            full &= granule(left, g) == 0;
        }
        if !any {
            continue;
        }
        if full {
            let a = shadow_at(f, at, origin, sh, g0)?;
            ins(f, at, origin, Op::Store { size: Size::B8, off: 0 }, &[a, Value::Const(u64::MAX)])?;
            continue;
        }
        for g in g0..g0 + 8 {
            let m = granule(set, g);
            if m == 0 {
                continue;
            }
            let a = shadow_at(f, at, origin, sh, g)?;
            let v = if granule(left, g) == 0 {
                Value::Const(0xff)
            } else {
                let x = ins(f, at, origin, Op::Load { size: Size::B1, signed: false, off: 0 }, &[a])?;
                bin(f, at, origin, BinOp::Or, x, Value::Const(u64::from(m)))?
            };
            ins(f, at, origin, Op::Store { size: Size::B1, off: 0 }, &[a, v])?;
        }
    }
    Ok(())
}

/// Run-time shadow index and mask of the access `i` (a load or a store with a
/// variable frame offset). Emits into `head`; returns `(chk, tail, p, m)`
/// where `chk` is a new block entered when the address is in the tracked
/// range (`p` is computed there: the shadow byte address; `m` the access's
/// bits).
fn emit_var_addr<'h>(f: &mut Function<'h>, sh: Shadow, i: InsnId) -> Result<(BlockId, BlockId, Value, Value)> {
    let origin = f.insn(i)?.origin;
    let (size, off) = match f.op(i)? {
        Op::Load { size, off, .. } | Op::Store { size, off } => (size, off),
        _ => return Err(Error::internal("msan: not an access")),
    };
    let base = f.operand(i, 0)?;
    let (head, tail) = split_before(f, i)?;
    let at = At::End(head);
    // u = addr - r10 + 512 - gmin * 8, the byte index into the shadow's range
    let d = bin(f, at, origin, BinOp::Sub, base, Value::FramePtr)?;
    let k = i64::from(off) + FRAME - (sh.gmin as i64) * 8;
    let u = bin(f, at, origin, BinOp::Add, d, Value::Const(k as u64))?;
    let chk = f.add_block()?;
    ins(f, at, origin, Op::CondBr { cond: Cond::Uge, w: Width::W64, t: tail, f: chk }, &[u, Value::Const(sh.span)])?;
    let at = At::End(chk);
    let g = bin(f, at, origin, BinOp::LShr, u, Value::Const(3))?;
    let s = ins(f, at, origin, Op::SlotAddr { slot: sh.slot, off: 0 }, &[])?;
    let p = bin(f, at, origin, BinOp::Add, s, g)?;
    let sub = bin(f, at, origin, BinOp::And, u, Value::Const(7))?;
    let ones = (1u64 << size.bytes()) - 1;
    let m = bin(f, at, origin, BinOp::Shl, Value::Const(ones), sub)?;
    Ok((chk, tail, p, m))
}

fn emit_var_check<'h>(f: &mut Function<'h>, em: &mut Emit, sh: Shadow, i: InsnId) -> Result<()> {
    let origin = f.insn(i)?.origin;
    let (chk, tail, p, m) = emit_var_addr(f, sh, i)?;
    let at = At::End(chk);
    let mut x = ins(f, at, origin, Op::Load { size: Size::B1, signed: false, off: 0 }, &[p])?;
    if em.indep {
        x = crate::passes::forget::forget_scalar(f, &mut em.fslot, at, x, true, origin)?;
    }
    let y = bin(f, at, origin, BinOp::And, x, m)?;
    let e = err_block(f, em, origin)?;
    ins(f, at, origin, Op::CondBr { cond: Cond::Ne, w: Width::W64, t: e, f: tail }, &[y, m])?;
    Ok(())
}

fn emit_var_update<'h>(f: &mut Function<'h>, sh: Shadow, i: InsnId) -> Result<()> {
    let origin = f.insn(i)?.origin;
    let (chk, tail, p, m) = emit_var_addr(f, sh, i)?;
    let at = At::End(chk);
    let x = ins(f, at, origin, Op::Load { size: Size::B1, signed: false, off: 0 }, &[p])?;
    let y = bin(f, at, origin, BinOp::Or, x, m)?;
    ins(f, at, origin, Op::Store { size: Size::B1, off: 0 }, &[p, y])?;
    ins(f, at, origin, Op::Br { target: tail }, &[])?;
    Ok(())
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let (args, indep) = parse(arg)?;
    let heap = f.heap();
    let mut evs: FVec<'h, (InsnId, Ev)> = FVec::new(heap);
    let mut span: IdxVec<'h, BlockId, (u32, u32)> = IdxVec::filled(heap, f.block_id_bound(), (0, 0))?;
    let cfg = Cfg::compute(f, cx.ctx)?;
    {
        let mag = Magnitude::compute(f, &cfg, cx.ctx)?;
        let prov = Provenance::compute(f, &cfg, &mag, cx.ctx)?;
        let funcs = func_values(f, cx.ctx)?;
        for &b in cfg.rpo() {
            let s = evs.len() as u32;
            for i in f.iter_block(b) {
                cx.ctx.tick()?;
                classify(f, &prov, &funcs, args, i, &mut evs)?;
            }
            *span.at_mut(b)? = (s, evs.len() as u32);
        }
    }
    if !evs.iter().any(|e| matches!(e.1, Ev::Read { .. } | Ev::VarRead { .. })) {
        return Ok(());
    }
    if !f.preds(f.entry())?.is_empty() {
        return Err(Error::internal("msan: entry block has predecessors"));
    }
    let fl = solve(f, &cfg, &evs, &span, cx)?;
    let held = crate::passes::pointer_check::spin_locked(f, &cfg, cx)?;
    let mut plan = Plan { acts: FVec::new(heap), tracked: NONE, st: Stats::default() };
    decide(f, &cfg, &fl, &evs, &span, &mut plan, cx)?;
    let Plan { acts, tracked, mut st } = plan;
    drop(fl);
    drop(evs);
    let mut sh = None;
    let (mut gmin, mut gmax) = (usize::MAX, 0usize);
    for g in 0..(FRAME as usize / 8) {
        if granule(&tracked, g) != 0 {
            gmin = gmin.min(g);
            gmax = gmax.max(g);
        }
    }
    if gmin <= gmax {
        let bytes = (gmax - gmin + 1).div_ceil(8) * 8;
        let slot = f.add_slot(FrameSlot { size: bytes as u32, align: 8, may_hold_ptr: false })?;
        let s = Shadow { slot, gmin, span: bytes as u64 * 8 };
        let entry = f.entry();
        for w in 0..bytes / 8 {
            let a = ins(f, At::AfterPhis(entry), None, Op::SlotAddr { slot, off: (w * 8) as i32 }, &[])?;
            let Value::Insn(ai) = a else { continue };
            ins(f, At::After(ai), None, Op::Store { size: Size::B8, off: 0 }, &[a, Value::Const(0)])?;
        }
        sh = Some(s);
    }
    let mut em = Emit { err: None, per_guard: !indep || has_ringbuf_reserve(f)?, indep, fslot: None };
    for &a in acts.iter() {
        cx.ctx.tick()?;
        // a throw under a spin lock is rejected by the verifier
        if let Act::Bad(i) | Act::Check(i, _) | Act::VarCheck(i) = a {
            if crate::passes::pointer_check::is_locked(&held, i) {
                st.locked += 1;
                continue;
            }
        }
        match (a, sh) {
            (Act::Bad(i), _) => {
                let origin = f.insn(i)?.origin;
                let (head, _) = split_before(f, i)?;
                let e = err_block(f, &mut em, origin)?;
                ins(f, At::End(head), origin, Op::Br { target: e }, &[])?;
            }
            (Act::Check(i, need), Some(s)) => emit_check(f, &mut em, s, i, &need)?,
            (Act::VarCheck(i), Some(s)) => emit_var_check(f, &mut em, s, i)?,
            (Act::Update(i, set, left), Some(s)) => emit_update(f, s, i, &set, &left)?,
            (Act::VarUpdate(i), Some(s)) => emit_var_update(f, s, i)?,
            _ => return Err(Error::internal("msan: shadow")),
        }
    }
    if st.bad > 0 {
        remove_unreachable(f, cx.ctx)?;
    }
    crate::ctx_log!(
        cx.ctx,
        crate::Level::Info,
        "msan: {} reads checked at run time ({}; {} with a variable offset), {} discharged statically, {} always unwritten (throw), {} shadow updates, shadow {} bytes, {} checks not placed under a spin lock\n",
        st.checks + st.var_checks,
        if indep { "independent" } else { "cooperative" },
        st.var_checks,
        st.discharged,
        st.bad,
        st.updates,
        sh.map_or(0, |s| s.span / 8),
        st.locked
    );
    Ok(())
}
