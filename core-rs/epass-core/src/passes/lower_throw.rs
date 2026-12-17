//! `lower_throw` (mandatory, Finalize): a `throw` becomes `ret <code>`
//! (gopt `throw_ret`, default 0) after discarding every ringbuf reservation
//! that is still outstanding where it is, and after releasing the open-coded
//! iterators, ringbuf dynptrs, spin lock and RCU/no-preemption sections the
//! function holds there ([`super::throw_held`], which also refuses a throw
//! that holds a reference ePass cannot release). The verifier rejects
//! programs that exit holding a reference, so the release is required.
//!
//! The reservation analysis is the must-analysis of the C core's
//! `translate_throw_df`: IN(b) = ∩ OUT(preds), OUT(b) = (IN(b) ∪ GEN(b)) −
//! KILL(b), where GEN are `bpf_ringbuf_reserve` calls and KILL the
//! reservations passed directly to `bpf_ringbuf_submit`/`_discard`, made
//! path-sensitive for the record's NULL test (`res == 0` / `res != 0`,
//! 64-bit): on the successor taken when the reservation failed, and wherever
//! that edge dominates, the record is not held, and on the other successor
//! it is known not to be NULL. Three problems with that GEN and KILL:
//! *reserved* (must; the plain one above: NULL or not, the record has not
//! been given back), *held* (may; the NULL edge kills: the record may be a
//! live reservation) and *non-NULL* (must; the non-NULL edge generates, the
//! NULL edge, the reserve call and KILL kill).
//!
//! At a throw, a record that is reserved and held is discarded:
//! `bpf_ringbuf_discard(res, 0)` where it is non-NULL on every path, else
//! under its own test, `if (res != 0) bpf_ringbuf_discard(res, 0)` (paths on
//! which it is NULL merge with paths on which it is not, or it has not been
//! tested yet). The verifier follows that test path by path, as it follows
//! the program's own: on a NULL path `res` is the scalar 0 and the jump is
//! known, a non-NULL record compared with 0 is known unequal, an untested
//! one is split into its NULL and non-NULL states. A record reserved but
//! held on no path (the throw is on the NULL side of its test) is not
//! touched: the verifier rejects the NULL value as an argument of the
//! discard. A record held on some paths and given back, or never reserved,
//! on others has no single right release: a throw block that is only a throw
//! gets one copy per incoming edge, each with the discards of its edge (as
//! [`super::throw_held`] does); anywhere else the throw is refused.

use crate::analysis::Cfg;
use crate::error::{Error, Result};
use crate::ir::func::At;
use crate::ir::{BlockId, Callee, Cond, Function, InsnId, Op, Size, Value, Width};
use crate::mem::{BitSet, FVec, IdxVec};
use crate::passes::throw_held::{null_test, throw_pos, trap_only};
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "lower_throw",
    phase: Phase::Finalize,
    after: &[],
    before: &[],
    default_on: true,
    user_controllable: false,
    mandatory: true,
    check_args: no_args,
    run,
};

const RINGBUF_RESERVE: i32 = 131;
const RINGBUF_SUBMIT: i32 = 132;
const RINGBUF_DISCARD: i32 = 133;

fn helper(op: Op) -> Option<i32> {
    match op {
        Op::Call {
            callee: Callee::Helper(id),
            ..
        } => Some(id),
        _ => None,
    }
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    let heap = f.heap();
    let mut throws: FVec<'h, InsnId> = FVec::new(heap);
    let mut reserves: FVec<'h, InsnId> = FVec::new(heap);
    for b in f.blocks() {
        for i in f.iter_block(b) {
            match f.op(i)? {
                Op::Throw => throws.push(i)?,
                op if helper(op) == Some(RINGBUF_RESERVE) => reserves.push(i)?,
                _ => {}
            }
        }
    }
    if throws.is_empty() {
        return Ok(());
    }
    let ret = Value::Const(cx.opts.throw_ret as i64 as u64);
    if cx.opts.poison_throw {
        // The first instruction of every trap block is a load through the
        // scalar 0. The verifier rejects it ("invalid mem access 'scalar'")
        // on every path that reaches the block; a program that still loads
        // has therefore been proven unable to reach any throw.
        for &t in throws.iter() {
            f.insert(At::Before(t), Op::Load { size: Size::B8, signed: false, off: 0 }, &[Value::Const(0)])?;
        }
    }
    // Iterators, dynptrs, the spin lock and sections held at a throw are
    // released in front of it (or on its incoming edges); a reference ePass
    // cannot release is refused.
    crate::passes::throw_held::release_at_throws(f, cx, &mut throws)?;
    if reserves.is_empty() {
        for &t in throws.iter() {
            f.set_terminator_with(t, Op::Ret, &[ret])?;
        }
        return Ok(());
    }
    // Reservation index of each reserve call.
    let mut rindex: IdxVec<'h, InsnId, u32> = IdxVec::filled(heap, f.insn_id_bound(), u32::MAX)?;
    for (k, &r) in reserves.iter().enumerate() {
        *rindex.at_mut(r)? = k as u32;
    }
    let n = reserves.len();
    let nb = f.block_id_bound();
    let mut gen: IdxVec<'h, BlockId, BitSet<'h>> = IdxVec::new(heap);
    let mut kill: IdxVec<'h, BlockId, BitSet<'h>> = IdxVec::new(heap);
    for _ in 0..nb {
        gen.push(BitSet::new(heap, n)?)?;
        kill.push(BitSet::new(heap, n)?)?;
    }
    for b in f.blocks() {
        for i in f.iter_block(b) {
            let op = f.op(i)?;
            match helper(op) {
                Some(RINGBUF_RESERVE) => {
                    gen.at_mut(b)?.insert(*rindex.at(i)? as usize)?;
                }
                Some(RINGBUF_SUBMIT | RINGBUF_DISCARD) => {
                    let arg = f.operand(i, 0)?;
                    let k = match arg {
                        Value::Insn(d) if *rindex.at(d)? != u32::MAX => *rindex.at(d)?,
                        _ => {
                            return Err(Error::unsupported(
                                "throw with a ringbuf release of an indirect reservation",
                            )
                            .at(i.0))
                        }
                    };
                    kill.at_mut(b)?.insert(k as usize)?;
                }
                _ => {}
            }
        }
    }
    let cfg = Cfg::compute(f, cx.ctx)?;
    let fl = solve(f, cx, &cfg, &rindex, &gen, &kill, n)?;
    let mut st = State::new(heap, n)?;
    let mut plan: FVec<'h, (InsnId, bool)> = FVec::new(heap);
    let mut preds: FVec<'h, BlockId> = FVec::new(heap);
    // The throws to lower are those found so far; the per-edge copies made
    // below are lowered where they are made.
    let count = throws.len();
    for j in 0..count {
        let t = *throws.get(j).ok_or(Error::internal("throw"))?;
        let b = f.insn(t)?.block();
        if !cfg.is_reachable(b) {
            f.set_terminator_with(t, Op::Ret, &[ret])?;
            continue;
        }
        st.copy_from(&fl, b)?;
        if !st.uneven() {
            st.plan(&reserves, &mut plan)?;
            lower(f, t, plan.as_slice(), ret)?;
            continue;
        }
        // Held on some paths only. A trap reached from several blocks: a
        // trap of its own for each edge that has something to discard.
        if f.preds(b)?.len() < 2 || !trap_only(f, b, cx.opts.poison_throw)? {
            return Err(Error::unsupported("throw where a ringbuf reservation is held on some paths only").at(throw_pos(f, t)?));
        }
        preds.clear();
        for &p in f.preds(b)? {
            preds.push(p)?;
        }
        for &p in preds.iter() {
            if !cfg.is_reachable(p) {
                continue;
            }
            st.edge(f, &fl, &rindex, p, b)?;
            if st.uneven() {
                return Err(Error::unsupported("throw where a ringbuf reservation is held on some paths only").at(throw_pos(f, t)?));
            }
            st.plan(&reserves, &mut plan)?;
            if plan.is_empty() {
                continue;
            }
            let e = f.add_block()?;
            if cx.opts.poison_throw {
                f.insert(At::End(e), Op::Load { size: Size::B8, signed: false, off: 0 }, &[Value::Const(0)])?;
            }
            let t2 = f.insert(At::End(e), Op::Throw, &[])?;
            f.set_origin(t2, f.insn(t)?.origin)?;
            f.retarget(p, b, e)?;
            lower(f, t2, plan.as_slice(), ret)?;
        }
        // What still reaches `b` holds nothing.
        f.set_terminator_with(t, Op::Ret, &[ret])?;
    }
    Ok(())
}

/// `bpf_ringbuf_discard(r, 0)` for each `(r, tested)` of `plan` (under
/// `if (r != 0)` when `tested`), then `ret`, in place of throw `t`.
fn lower(f: &mut Function<'_>, t: InsnId, plan: &[(InsnId, bool)], ret: Value) -> Result<()> {
    let discard = Op::Call {
        callee: Callee::Helper(RINGBUF_DISCARD),
        unknown_arity: false,
    };
    for &(r, tested) in plan {
        if !tested {
            f.insert(At::Before(t), discard, &[Value::Insn(r), Value::Const(0)])?;
        }
    }
    let origin = f.insn(t)?.origin;
    let mut term = t;
    let mut done = false;
    for &(r, tested) in plan {
        if !tested {
            continue;
        }
        let (rel, next) = (f.add_block()?, f.add_block()?);
        f.insert(At::End(rel), discard, &[Value::Insn(r), Value::Const(0)])?;
        let br = f.insert(At::End(rel), Op::Br { target: next }, &[])?;
        f.set_origin(br, origin)?;
        f.set_terminator_with(term, Op::CondBr { cond: Cond::Eq, w: Width::W64, t: next, f: rel }, &[Value::Insn(r), Value::Const(0)])?;
        term = f.insert(At::End(next), Op::Ret, &[ret])?;
        f.set_origin(term, origin)?;
        done = true;
    }
    if !done {
        f.set_terminator_with(t, Op::Ret, &[ret])?;
    }
    Ok(())
}

/// OUT sets of the three problems (see the module comment).
struct Flow<'h> {
    reserved: IdxVec<'h, BlockId, BitSet<'h>>,
    held: IdxVec<'h, BlockId, BitSet<'h>>,
    nonnull: IdxVec<'h, BlockId, BitSet<'h>>,
}

/// The reservations at one point.
struct State<'h> {
    reserved: BitSet<'h>,
    held: BitSet<'h>,
    nonnull: BitSet<'h>,
}

impl<'h> State<'h> {
    fn new(heap: &'h crate::mem::Heap<'h>, n: usize) -> Result<Self> {
        Ok(State { reserved: BitSet::new(heap, n)?, held: BitSet::new(heap, n)?, nonnull: BitSet::new(heap, n)? })
    }

    /// At the end of block `b`.
    fn copy_from(&mut self, fl: &Flow<'h>, b: BlockId) -> Result<()> {
        self.reserved.copy_from(fl.reserved.at(b)?)?;
        self.held.copy_from(fl.held.at(b)?)?;
        self.nonnull.copy_from(fl.nonnull.at(b)?)
    }

    /// On the edge `p -> s`.
    fn edge(&mut self, f: &Function<'h>, fl: &Flow<'h>, rindex: &IdxVec<'h, InsnId, u32>, p: BlockId, s: BlockId) -> Result<()> {
        self.copy_from(fl, p)?;
        if let Some((d, null)) = null_test(f, p, s)? {
            let k = rindex.get(d).copied().unwrap_or(u32::MAX);
            if k != u32::MAX {
                if null {
                    self.held.remove(k as usize)?;
                    self.nonnull.remove(k as usize)?;
                } else {
                    self.nonnull.insert(k as usize)?;
                }
            }
        }
        Ok(())
    }

    /// A record that may be live on some path and is not reserved on all.
    fn uneven(&self) -> bool {
        self.held.iter().any(|k| !self.reserved.contains(k))
    }

    /// The records to discard, in reservation order, and whether each needs
    /// its NULL test.
    fn plan(&self, reserves: &FVec<'h, InsnId>, plan: &mut FVec<'h, (InsnId, bool)>) -> Result<()> {
        plan.clear();
        for k in self.held.iter() {
            if self.reserved.contains(k) {
                let r = *reserves.get(k).ok_or(Error::internal("reservation"))?;
                plan.push((r, !self.nonnull.contains(k)))?;
            }
        }
        Ok(())
    }
}

fn set_changed(cur: &mut BitSet<'_>, new: &BitSet<'_>) -> Result<bool> {
    if cur.count() == new.count() && new.iter().all(|k| cur.contains(k)) {
        return Ok(false);
    }
    cur.copy_from(new)?;
    Ok(true)
}

#[inline(never)]
fn solve<'h>(
    f: &Function<'h>,
    cx: &PassCx<'_, 'h>,
    cfg: &Cfg<'h>,
    rindex: &IdxVec<'h, InsnId, u32>,
    gen: &IdxVec<'h, BlockId, BitSet<'h>>,
    kill: &IdxVec<'h, BlockId, BitSet<'h>>,
    n: usize,
) -> Result<Flow<'h>> {
    let heap = f.heap();
    let mut fl = Flow { reserved: IdxVec::new(heap), held: IdxVec::new(heap), nonnull: IdxVec::new(heap) };
    for _ in 0..f.block_id_bound() {
        fl.reserved.push(BitSet::new(heap, n)?)?;
        fl.held.push(BitSet::new(heap, n)?)?;
        fl.nonnull.push(BitSet::new(heap, n)?)?;
    }
    // Must problems: start OUT at "all" for non-entry blocks.
    for &b in cfg.rpo() {
        if b != f.entry() {
            for k in 0..n {
                fl.reserved.at_mut(b)?.insert(k)?;
                fl.nonnull.at_mut(b)?.insert(k)?;
            }
        }
    }
    let mut inb = State::new(heap, n)?;
    let mut e = State::new(heap, n)?;
    let mut changed = true;
    while changed {
        changed = false;
        for &b in cfg.rpo() {
            cx.ctx.tick()?;
            inb.reserved.clear();
            inb.held.clear();
            inb.nonnull.clear();
            let mut first = true;
            for &p in f.preds(b)? {
                if !cfg.is_reachable(p) {
                    continue;
                }
                e.edge(f, &fl, rindex, p, b)?;
                if first {
                    inb.reserved.copy_from(&e.reserved)?;
                    inb.nonnull.copy_from(&e.nonnull)?;
                    first = false;
                } else {
                    inb.reserved.intersect_with(&e.reserved)?;
                    inb.nonnull.intersect_with(&e.nonnull)?;
                }
                inb.held.union_with(&e.held)?;
            }
            if b == f.entry() {
                // Nothing is held on entry (and a loop back to the entry
                // still meets that path).
                inb.reserved.clear();
                inb.nonnull.clear();
            }
            // OUT = (IN ∪ GEN) − KILL; a new record is not yet tested.
            inb.reserved.union_with(gen.at(b)?)?;
            inb.held.union_with(gen.at(b)?)?;
            for k in gen.at(b)?.iter() {
                inb.nonnull.remove(k)?;
            }
            for k in kill.at(b)?.iter() {
                inb.reserved.remove(k)?;
                inb.held.remove(k)?;
                inb.nonnull.remove(k)?;
            }
            changed |= set_changed(fl.reserved.at_mut(b)?, &inb.reserved)?;
            changed |= set_changed(fl.held.at_mut(b)?, &inb.held)?;
            changed |= set_changed(fl.nonnull.at_mut(b)?, &inb.nonnull)?;
        }
    }
    Ok(fl)
}
