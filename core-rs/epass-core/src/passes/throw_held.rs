//! What a function holds where it throws, and its release on the throw path
//! (part of `lower_throw`).
//!
//! The verifier rejects a function that returns while it holds a resource:
//! an open-coded iterator (`bpf_iter_<type>_new` until `_destroy`), a
//! ringbuf dynptr (`bpf_ringbuf_reserve_dynptr` until `_submit_dynptr` or
//! `_discard_dynptr`), the spin lock, an RCU read section or a section with
//! preemption disabled ("Unreleased reference", "bpf_spin_unlock is
//! missing", ...). A `throw` that a pass put inside such a region ends the
//! function there, so its path must release what is held, innermost first:
//!
//! | resource | opened by | released on the throw path by |
//! |---|---|---|
//! | iterator in a stack slot | kfunc `IterNew` (host fact) | its `destroy` kfunc on the slot |
//! | ringbuf dynptr in a stack slot | helper 198 | helper 200 (`discard_dynptr(slot, 0)`) |
//! | spin lock | helper 93 | helper 94 on the same pointer |
//! | RCU / no-preemption section | kfunc `SectionBegin` (host fact) | its `end` kfunc |
//! | socket reference | helpers 84, 85, 99 | none: refused |
//! | referenced kptr | helper 194 | none: refused (the release depends on the type) |
//! | reference of a `KF_ACQUIRE` kfunc | kfunc `Acquire` (host fact) | none: refused |
//!
//! (Ringbuf records, helper 131, are released by `lower_throw` itself.)
//!
//! Two forward dataflows over the function, with the same transfer: *must*
//! (held on every path) and *may* (held on some path). Stack objects are
//! keyed by their frame offset; only objects in this function's own frame
//! are tracked: an iterator that a caller opened and passed in is the
//! caller's to destroy (a callee that throws returns `throw_ret` and the
//! caller continues, its iterator still open).
//!
//! A throw where must and may agree gets its releases in front of it. A
//! throw block that paths with different holdings reach (`loop_counter`'s
//! shared trap, for instance) gets them on each incoming edge instead. A
//! releasable resource held on some paths only, and any resource ePass
//! cannot release held on every path, is a compile error naming the throw
//! and the resource; a reference held on some paths only is left to the
//! verifier (its path may be infeasible). Kills of references are liberal
//! (any use of the pointer other than a null test or a load through it), so
//! the refusal fires only where the reference is certainly still held. A
//! reference is not held on the edge of its NULL test (`d == 0` / `d != 0`,
//! 64-bit) that `d` takes when NULL, nor anywhere that edge dominates: the
//! may problem kills it there, and the refusal needs the reference in both
//! problems, so a throw where a NULL and a non-NULL outcome merge is still
//! refused.

use crate::analysis::Cfg;
use crate::ctx_log;
use crate::error::{Error, Result};
use crate::facts::{KfuncId, KfuncRole};
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Callee, Cond, Function, InsnId, Op, Size, Value, Width};
use crate::Level;
use crate::mem::{heap_sort_by_key, BitSet, FVec, IdxVec};
use crate::pm::PassCx;

const SK_LOOKUP_TCP: i32 = 84;
const SK_LOOKUP_UDP: i32 = 85;
const SK_RELEASE: i32 = 86;
const SPIN_LOCK: i32 = 93;
const SPIN_UNLOCK: i32 = 94;
const SKC_LOOKUP_TCP: i32 = 99;
const KPTR_XCHG: i32 = 194;
const RINGBUF_RESERVE_DYNPTR: i32 = 198;
const RINGBUF_SUBMIT_DYNPTR: i32 = 199;
const RINGBUF_DISCARD_DYNPTR: i32 = 200;

/// What identifies a held resource for the calls that end it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    /// A stack object (iterator, dynptr) at this offset of the own frame.
    Frame(i64),
    /// The spin lock (the verifier allows one at a time).
    Lock,
    /// A section that this kfunc ends.
    Section(KfuncId),
    /// A reference: the value of the call that acquired it.
    Ref(InsnId),
}

/// How the throw path gives it back.
#[derive(Clone, Copy, Debug)]
enum Release {
    /// `destroy(fp + off)`.
    Destroy(KfuncId, i64),
    /// `bpf_ringbuf_discard_dynptr(fp + off, 0)`.
    DiscardDynptr(i64),
    /// `bpf_spin_unlock(lock)`.
    Unlock(Value),
    /// `end()`.
    End(KfuncId),
    /// It cannot: the message of the refusal.
    Refuse(&'static str),
}

#[derive(Clone, Copy, Debug)]
struct Held {
    open: InsnId,
    key: Key,
    release: Release,
}

/// One effect of an instruction on what is held.
#[derive(Clone, Copy, Debug)]
enum Event {
    Open(Held),
    Close(Key),
    /// Ends every stack object (a release whose slot is not known).
    CloseFrames,
    /// Ends every reference (a release kfunc or `bpf_sk_release`).
    CloseRefs,
}

fn frame_offset(f: &Function<'_>, v: Value) -> Result<Option<i64>> {
    let mut v = v;
    let mut acc: i64 = 0;
    for _ in 0..8 {
        match v {
            Value::FramePtr => return Ok(Some(acc)),
            Value::Insn(i) => {
                let Op::Bin { op, w: Width::W64 } = f.op(i)? else { return Ok(None) };
                let (a, b) = (f.operand(i, 0)?, f.operand(i, 1)?);
                let (base, c) = match (op, a.as_const(), b.as_const()) {
                    (BinOp::Add | BinOp::Sub, _, Some(c)) => (a, c as i64),
                    (BinOp::Add, Some(c), _) => (b, c as i64),
                    _ => return Ok(None),
                };
                let next = if op == BinOp::Sub { acc.checked_sub(c) } else { acc.checked_add(c) };
                let Some(next) = next else { return Ok(None) };
                acc = next;
                v = base;
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn arg_frame(f: &Function<'_>, i: InsnId, k: usize) -> Result<Option<i64>> {
    if f.operand_count(i)? <= k {
        return Ok(None);
    }
    frame_offset(f, f.operand(i, k)?)
}

/// The resource event of call `i`, if any. `unknown` is set for a kfunc
/// whose role the host does not know and that is passed a frame address.
fn call_event(f: &Function<'_>, cx: &PassCx<'_, '_>, i: InsnId, callee: Callee, unknown: &mut Option<InsnId>) -> Result<Option<Event>> {
    let frame = |k: usize| arg_frame(f, i, k);
    Ok(match callee {
        Callee::Helper(RINGBUF_RESERVE_DYNPTR) => frame(3)?.map(|o| Event::Open(Held { open: i, key: Key::Frame(o), release: Release::DiscardDynptr(o) })),
        Callee::Helper(RINGBUF_SUBMIT_DYNPTR | RINGBUF_DISCARD_DYNPTR) => Some(match frame(0)? {
            Some(o) => Event::Close(Key::Frame(o)),
            None => Event::CloseFrames,
        }),
        Callee::Helper(SPIN_LOCK) if f.operand_count(i)? > 0 => Some(Event::Open(Held { open: i, key: Key::Lock, release: Release::Unlock(f.operand(i, 0)?) })),
        Callee::Helper(SPIN_UNLOCK) => Some(Event::Close(Key::Lock)),
        Callee::Helper(SK_LOOKUP_TCP | SK_LOOKUP_UDP | SKC_LOOKUP_TCP) => Some(Event::Open(Held {
            open: i,
            key: Key::Ref(i),
            release: Release::Refuse("throw while a socket reference (bpf_sk_lookup_*/bpf_skc_lookup_tcp) is held: ePass cannot release it on the throw path"),
        })),
        Callee::Helper(KPTR_XCHG) => Some(Event::Open(Held {
            open: i,
            key: Key::Ref(i),
            release: Release::Refuse("throw while a referenced kptr (bpf_kptr_xchg) is held: its release depends on its type"),
        })),
        Callee::Helper(SK_RELEASE) => Some(Event::CloseRefs),
        Callee::Helper(_) | Callee::Local(_) => None,
        Callee::Kfunc { btf_id, fd_idx } => match cx.facts.kfunc_role(btf_id, fd_idx) {
            None => {
                if unknown.is_none() && frame(0)?.is_some() {
                    *unknown = Some(i);
                }
                None
            }
            Some(None) | Some(Some(KfuncRole::IterNext)) => None,
            Some(Some(KfuncRole::IterNew { destroy })) => frame(0)?.map(|o| Event::Open(Held { open: i, key: Key::Frame(o), release: Release::Destroy(destroy, o) })),
            Some(Some(KfuncRole::IterDestroy)) => Some(match frame(0)? {
                Some(o) => Event::Close(Key::Frame(o)),
                None => Event::CloseFrames,
            }),
            Some(Some(KfuncRole::SectionBegin { end })) => Some(Event::Open(Held { open: i, key: Key::Section(end), release: Release::End(end) })),
            Some(Some(KfuncRole::SectionEnd)) => Some(Event::Close(Key::Section(KfuncId { btf_id, fd_idx }))),
            Some(Some(KfuncRole::Acquire)) => Some(Event::Open(Held {
                open: i,
                key: Key::Ref(i),
                release: Release::Refuse("throw while a reference acquired by a kfunc (KF_ACQUIRE) is held: ePass cannot release it on the throw path"),
            })),
            Some(Some(KfuncRole::Release)) => Some(Event::CloseRefs),
        },
    })
}

/// Per-block transfer: OUT = (IN - kill) | gen.
struct Transfer<'h> {
    gen: IdxVec<'h, BlockId, BitSet<'h>>,
    kill: IdxVec<'h, BlockId, BitSet<'h>>,
}

fn apply(held: &[Held], gen: &mut BitSet<'_>, kill: &mut BitSet<'_>, ev: Event) -> Result<()> {
    for (k, h) in held.iter().enumerate() {
        let hit = match ev {
            // A slot or the lock taken again (in a loop) is the same
            // object; nested sections are each held.
            Event::Open(o) => o.key == h.key && (o.open == h.open || matches!(h.key, Key::Frame(_) | Key::Lock)),
            Event::Close(key) => key == h.key,
            Event::CloseFrames => matches!(h.key, Key::Frame(_)),
            Event::CloseRefs => matches!(h.key, Key::Ref(_)),
        };
        if hit {
            gen.remove(k)?;
            kill.insert(k)?;
        }
    }
    if let Event::Open(o) = ev {
        if let Some(k) = held.iter().position(|h| h.open == o.open) {
            gen.insert(k)?;
        }
    }
    Ok(())
}

/// Release what the function holds at each throw (see the module comment).
/// Changes nothing in a function that opens none of the resources.
#[inline(never)]
pub fn release_at_throws<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, throws: &mut FVec<'h, InsnId>) -> Result<()> {
    let heap = f.heap();
    let mut held: FVec<'h, Held> = FVec::new(heap);
    let mut unknown: Option<InsnId> = None;
    for b in f.blocks() {
        for i in f.iter_block(b) {
            if let Op::Call { callee, .. } = f.op(i)? {
                if let Some(Event::Open(h)) = call_event(f, cx, i, callee, &mut unknown)? {
                    held.push(h)?;
                }
            }
        }
    }
    if let Some(i) = unknown {
        let origin = f.insn(i)?.origin.unwrap_or(i.0);
        ctx_log!(
            cx.ctx,
            Level::Warn,
            "lower_throw: the host does not say what the kfunc called at insn {origin} opens: an iterator or section it begins is not released on a throw path\n"
        );
    }
    if held.is_empty() {
        return Ok(());
    }
    // Innermost first: emit in descending order of the opening instruction.
    heap_sort_by_key(held.as_mut_slice(), |h| (f.insn(h.open).ok().and_then(|d| d.origin).unwrap_or(u32::MAX), h.open.0));
    let n = held.len();
    let mut index: IdxVec<'h, InsnId, u32> = IdxVec::filled(heap, f.insn_id_bound(), u32::MAX)?;
    for (k, h) in held.iter().enumerate() {
        if let Key::Ref(v) = h.key {
            *index.at_mut(v)? = k as u32;
        }
    }
    let nb = f.block_id_bound();
    let mut t = Transfer { gen: IdxVec::new(heap), kill: IdxVec::new(heap) };
    for _ in 0..nb {
        t.gen.push(BitSet::new(heap, n)?)?;
        t.kill.push(BitSet::new(heap, n)?)?;
    }
    let mut ignore = None;
    for b in f.blocks() {
        let (mut gen, mut kill) = (BitSet::new(heap, n)?, BitSet::new(heap, n)?);
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let op = f.op(i)?;
            // A reference ends (as far as the refusal is concerned) at any
            // use other than a null test or a load through it.
            if !matches!(op, Op::CondBr { .. }) {
                for (k, v) in f.operands(i).enumerate() {
                    let Value::Insn(d) = v else { continue };
                    let r = *index.at(d)?;
                    if r == u32::MAX || (k == 0 && matches!(op, Op::Load { .. })) {
                        continue;
                    }
                    apply(held.as_slice(), &mut gen, &mut kill, Event::Close(Key::Ref(d)))?;
                }
            }
            if let Op::Call { callee, .. } = op {
                if let Some(ev) = call_event(f, cx, i, callee, &mut ignore)? {
                    apply(held.as_slice(), &mut gen, &mut kill, ev)?;
                }
            }
        }
        t.gen.at_mut(b)?.copy_from(&gen)?;
        t.kill.at_mut(b)?.copy_from(&kill)?;
    }
    let cfg = Cfg::compute(f, cx.ctx)?;
    let (must, may) = solve(f, cx, &cfg, &t, n, &index)?;
    // Where to release, per throw: in front of it, or on its incoming edges.
    let mut sites: FVec<'h, (InsnId, BlockId, Option<BlockId>)> = FVec::new(heap);
    for &th in throws.iter() {
        let b = f.insn(th)?.block();
        if !cfg.is_reachable(b) {
            continue;
        }
        let (mu, ma) = (must.at(b)?, may.at(b)?);
        if !uneven(held.as_slice(), mu, ma) {
            sites.push((th, b, None))?;
            continue;
        }
        if t.gen.at(b)?.count() != 0 || t.kill.at(b)?.count() != 0 {
            // The throw block itself opens or ends something.
            refuse_uneven(f, th, held.as_slice(), mu, ma)?;
        }
        for &p in f.preds(b)? {
            if cfg.is_reachable(p) {
                sites.push((th, b, Some(p)))?;
            }
        }
    }
    for &(th, b, pred) in sites.iter() {
        let (mu, ma) = match pred {
            None => (must.at(b)?, may.at(b)?),
            Some(p) => (must.at(p)?, may.at(p)?),
        };
        // The reference whose null edge leads here is not held on it (for
        // the block's own throw, `may` already has that edge).
        let null = match pred {
            Some(p) => null_edge(f, p, b)?,
            None => match f.preds(b)? {
                [p] => null_edge(f, *p, b)?,
                _ => None,
            },
        };
        refuse_uneven(f, th, held.as_slice(), mu, ma)?;
        for (k, h) in held.iter().enumerate() {
            if let Release::Refuse(msg) = h.release {
                if mu.contains(k) && ma.contains(k) && null != Some(h.open) {
                    let at = f.insn(h.open)?.origin.unwrap_or(h.open.0);
                    let pos = throw_pos(f, th)?;
                    ctx_log!(cx.ctx, Level::Error, "lower_throw: the throw at insn {pos} holds the reference acquired at insn {at}\n");
                    return Err(Error::unsupported(msg).at(pos));
                }
            }
        }
        if !held.iter().enumerate().any(|(k, h)| mu.contains(k) && !matches!(h.release, Release::Refuse(_))) {
            continue;
        }
        let at = match pred {
            None => At::Before(th),
            Some(p) if trap_only(f, b, cx.opts.poison_throw)? => {
                // A trap of its own for this edge (`lower_throw` lowers its
                // throw too, and still sees the branch of `p`).
                let nb = f.add_block()?;
                if cx.opts.poison_throw {
                    f.insert(At::End(nb), Op::Load { size: Size::B8, signed: false, off: 0 }, &[Value::Const(0)])?;
                }
                let t2 = f.insert(At::End(nb), Op::Throw, &[])?;
                f.set_origin(t2, f.insn(th)?.origin)?;
                f.retarget(p, b, nb)?;
                throws.push(t2)?;
                At::Before(t2)
            }
            Some(p) => {
                let mid = f.split_edge(p, b)?;
                At::BeforeTerminator(mid)
            }
        };
        // `mu` borrows `must`; collect first.
        let mut todo: FVec<'h, Release> = FVec::new(heap);
        for (k, h) in held.iter().enumerate().rev() {
            if mu.contains(k) && !matches!(h.release, Release::Refuse(_)) {
                todo.push(h.release)?;
            }
        }
        for &r in todo.iter() {
            emit(f, at, r)?;
        }
    }
    Ok(())
}

/// Block `b` is a throw and nothing else (but the poison load in front).
pub(super) fn trap_only(f: &Function<'_>, b: BlockId, poison: bool) -> Result<bool> {
    let mut n = 0;
    for i in f.iter_block(b) {
        n += 1;
        match f.op(i)? {
            Op::Throw => {}
            Op::Load { .. } if poison && n == 1 => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

pub(super) fn throw_pos(f: &Function<'_>, th: InsnId) -> Result<u32> {
    if let Some(o) = f.insn(th)?.origin {
        return Ok(o);
    }
    let b = f.insn(th)?.block();
    if let Some(&p) = f.preds(b)?.first() {
        if let Some(term) = f.terminator(p)? {
            if let Some(o) = f.insn(term)?.origin {
                return Ok(o);
            }
        }
    }
    Ok(th.0)
}

/// Whether a releasable resource is held on some paths only.
fn uneven(held: &[Held], mu: &BitSet<'_>, ma: &BitSet<'_>) -> bool {
    held.iter().enumerate().any(|(k, h)| ma.contains(k) && !mu.contains(k) && !matches!(h.release, Release::Refuse(_)))
}

/// A releasable resource held on some paths to the throw only: no single
/// release sequence is right for every path.
fn refuse_uneven(f: &Function<'_>, th: InsnId, held: &[Held], mu: &BitSet<'_>, ma: &BitSet<'_>) -> Result<()> {
    for (k, h) in held.iter().enumerate() {
        if ma.contains(k) && !mu.contains(k) && !matches!(h.release, Release::Refuse(_)) {
            let msg = match h.key {
                Key::Frame(_) => "throw where an iterator or dynptr is live on some paths only",
                Key::Lock => "throw where the spin lock is held on some paths only",
                Key::Section(_) => "throw inside an RCU or no-preemption section on some paths only",
                Key::Ref(_) => continue,
            };
            return Err(Error::unsupported(msg).at(throw_pos(f, th)?));
        }
    }
    Ok(())
}

/// `p` ends in the verifier's NULL test of value `d` (`d == 0` / `d != 0`,
/// 64-bit, two different successors) and `s` is one of its successors:
/// `d`, and whether `s` is the successor taken when `d` is NULL.
pub(super) fn null_test(f: &Function<'_>, p: BlockId, s: BlockId) -> Result<Option<(InsnId, bool)>> {
    let Some(term) = f.terminator(p)? else { return Ok(None) };
    let Op::CondBr { cond, w: Width::W64, t, f: e } = f.op(term)? else { return Ok(None) };
    if t == e || (s != t && s != e) {
        return Ok(None);
    }
    let null = match cond {
        Cond::Eq => s == t,
        Cond::Ne => s == e,
        _ => return Ok(None),
    };
    Ok(match (f.operand(term, 0)?, f.operand(term, 1)?) {
        (Value::Insn(d), Value::Const(0)) | (Value::Const(0), Value::Insn(d)) => Some((d, null)),
        _ => None,
    })
}

/// `p` branches to `b` exactly when value `d` is NULL.
fn null_edge(f: &Function<'_>, p: BlockId, b: BlockId) -> Result<Option<InsnId>> {
    Ok(null_test(f, p, b)?.and_then(|(d, null)| null.then_some(d)))
}

fn same(a: &BitSet<'_>, b: &BitSet<'_>) -> bool {
    a.count() == b.count() && a.iter().all(|k| b.contains(k))
}

/// OUT sets of the must (intersection) and may (union) problems. The may
/// problem drops a reference (`index`: its entry in `held`) on the edge of
/// its NULL test that it takes when NULL.
fn solve<'h>(
    f: &Function<'h>,
    cx: &PassCx<'_, 'h>,
    cfg: &Cfg<'h>,
    t: &Transfer<'h>,
    n: usize,
    index: &IdxVec<'h, InsnId, u32>,
) -> Result<(IdxVec<'h, BlockId, BitSet<'h>>, IdxVec<'h, BlockId, BitSet<'h>>)> {
    let heap = f.heap();
    let nb = f.block_id_bound();
    let mut must: IdxVec<'h, BlockId, BitSet<'h>> = IdxVec::new(heap);
    let mut may: IdxVec<'h, BlockId, BitSet<'h>> = IdxVec::new(heap);
    for _ in 0..nb {
        must.push(BitSet::new(heap, n)?)?;
        may.push(BitSet::new(heap, n)?)?;
    }
    for &b in cfg.rpo() {
        if b != f.entry() {
            let o = must.at_mut(b)?;
            for k in 0..n {
                o.insert(k)?;
            }
        }
    }
    let mut inm = BitSet::new(heap, n)?;
    let mut iny = BitSet::new(heap, n)?;
    let mut edge = BitSet::new(heap, n)?;
    let mut changed = true;
    while changed {
        changed = false;
        for &b in cfg.rpo() {
            cx.ctx.tick()?;
            inm.clear();
            iny.clear();
            let mut first = true;
            for &p in f.preds(b)? {
                if !cfg.is_reachable(p) {
                    continue;
                }
                if first {
                    inm.copy_from(must.at(p)?)?;
                    first = false;
                } else {
                    inm.intersect_with(must.at(p)?)?;
                }
                let null = null_edge(f, p, b)?.and_then(|d| index.get(d).copied()).filter(|&k| k != u32::MAX);
                match null {
                    Some(k) => {
                        edge.copy_from(may.at(p)?)?;
                        edge.remove(k as usize)?;
                        iny.union_with(&edge)?;
                    }
                    None => {
                        iny.union_with(may.at(p)?)?;
                    }
                }
            }
            if b == f.entry() {
                // Nothing is held on entry (and a loop back to the entry
                // still meets that path).
                inm.clear();
            }
            for (cur, inb) in [(must.at_mut(b)?, &mut inm), (may.at_mut(b)?, &mut iny)] {
                for k in t.kill.at(b)?.iter() {
                    inb.remove(k)?;
                }
                inb.union_with(t.gen.at(b)?)?;
                if !same(cur, inb) {
                    cur.copy_from(inb)?;
                    changed = true;
                }
            }
        }
    }
    Ok((must, may))
}

fn emit(f: &mut Function<'_>, at: At, r: Release) -> Result<()> {
    let frame = |f: &mut Function<'_>, off: i64| f.insert(at, Op::Bin { op: BinOp::Add, w: Width::W64 }, &[Value::FramePtr, Value::Const(off as u64)]);
    match r {
        Release::Destroy(k, off) => {
            let a = frame(f, off)?;
            f.insert(at, Op::Call { callee: Callee::Kfunc { btf_id: k.btf_id, fd_idx: k.fd_idx }, unknown_arity: false }, &[Value::Insn(a)])?;
        }
        Release::DiscardDynptr(off) => {
            let a = frame(f, off)?;
            f.insert(at, Op::Call { callee: Callee::Helper(RINGBUF_DISCARD_DYNPTR), unknown_arity: false }, &[Value::Insn(a), Value::Const(0)])?;
        }
        Release::Unlock(v) => {
            f.insert(at, Op::Call { callee: Callee::Helper(SPIN_UNLOCK), unknown_arity: false }, &[v])?;
        }
        Release::End(k) => {
            f.insert(at, Op::Call { callee: Callee::Kfunc { btf_id: k.btf_id, fd_idx: k.fd_idx }, unknown_arity: false }, &[])?;
        }
        Release::Refuse(_) => {}
    }
    Ok(())
}
