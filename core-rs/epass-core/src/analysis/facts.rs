//! Value facts derived from the IR (never declared by it):
//! - stack provenance and the original frame extent,
//! - value class (scalar vs. pointer kinds, nullability),
//! - known zero-extension of the upper 32 bits.
//!
//! All three are forward dataflow over SSA values, solved by iterating
//! instructions in reverse postorder until no fact changes (phis are the
//! only instructions whose inputs can come from later blocks).

use crate::analysis::{Cfg, DomTree};
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::facts::RetClass;
use crate::ir::{BinOp, BlockId, Callee, Cond, Function, InsnId, Op, Value, Width};
use crate::mem::IdxVec;

// ------------------------------------------------------------- provenance

/// Whether a value may point into the frame (r10-relative).
///
/// `Stack { lo, exact }` means "possibly a frame pointer, and if so at
/// offset >= lo"; `exact` means "definitely the frame pointer plus exactly
/// `lo`". Only the lowest reachable frame address matters for placing ePass
/// slots below the program's frame, so joins keep the minimum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackFact {
    /// Not yet computed (optimistic bottom for phis).
    Unseen,
    NotStack,
    Stack { lo: i64, exact: bool },
    /// Possibly a frame pointer at an unbounded offset.
    Unknown,
}

impl StackFact {
    const FP: StackFact = StackFact::Stack { lo: 0, exact: true };

    fn join(self, o: StackFact) -> StackFact {
        use StackFact::*;
        match (self, o) {
            (Unseen, x) | (x, Unseen) => x,
            (Unknown, _) | (_, Unknown) => Unknown,
            (NotStack, NotStack) => NotStack,
            (Stack { lo: a, exact: ea }, Stack { lo: b, exact: eb }) => Stack {
                lo: a.min(b),
                exact: ea && eb && a == b,
            },
            (Stack { lo, .. }, NotStack) | (NotStack, Stack { lo, .. }) => Stack { lo, exact: false },
        }
    }

    fn shift(self, by: i64, exact: bool) -> StackFact {
        match self {
            StackFact::Stack { lo, exact: e } => match lo.checked_add(by) {
                Some(v) if v >= -(1 << 20) => StackFact::Stack {
                    lo: v,
                    exact: e && exact,
                },
                _ => StackFact::Unknown,
            },
            x => x,
        }
    }

    pub fn lowest(self) -> Option<i64> {
        match self {
            StackFact::Stack { lo, .. } => Some(lo),
            _ => None,
        }
    }

    fn may_be_stack(self) -> bool {
        !matches!(self, StackFact::NotStack)
    }
}

/// Stack provenance of every instruction result, including frame pointers
/// that the program spills to (exact) stack slots and reloads.
///
/// SSA values have one fact each; the contents of exact stack slots are
/// tracked flow-sensitively (per block, joined at merges) because compilers
/// reuse spill slots for unrelated values.
#[derive(Debug)]
pub struct Provenance<'h> {
    facts: IdxVec<'h, InsnId, StackFact>,
    /// A frame pointer was stored somewhere other than an exact stack slot.
    pub escaped: bool,
}

/// Phi facts that keep lowering past this many updates are widened to
/// `Unknown` (a loop that decrements a frame pointer).
const WIDEN_AFTER: u8 = 4;

/// Slot contents: sorted (offset, fact) for slots that may hold a frame
/// pointer; absent slots hold scalars.
type SlotState<'h> = crate::mem::FVec<'h, (i64, StackFact)>;

fn state_get(st: &SlotState<'_>, at: i64) -> StackFact {
    match st.binary_search_by_key(&at, |e| e.0) {
        Ok(i) => st.get(i).map_or(StackFact::NotStack, |e| e.1),
        Err(_) => StackFact::NotStack,
    }
}

fn state_set(st: &mut SlotState<'_>, at: i64, v: StackFact) -> Result<()> {
    match st.binary_search_by_key(&at, |e| e.0) {
        Ok(i) => {
            if v == StackFact::NotStack {
                st.remove(i);
            } else if let Some(e) = st.get_mut(i) {
                e.1 = v;
            }
            Ok(())
        }
        Err(i) => {
            if v == StackFact::NotStack {
                Ok(())
            } else {
                st.insert(i, (at, v))
            }
        }
    }
}

/// Kill pointer facts in slots overlapping `[at, at + len)`.
fn state_clobber(st: &mut SlotState<'_>, at: i64, len: i64) {
    st.retain(|e| e.0 + 8 <= at || e.0 >= at + len);
}

fn state_join_into(dst: &mut SlotState<'_>, src: &SlotState<'_>) -> Result<()> {
    for &(k, v) in src.iter() {
        let j = state_get(dst, k).join(v);
        state_set(dst, k, j)?;
    }
    Ok(())
}

/// What an 8-byte load from `addr + off` can return, given the slot contents
/// `st` of the frame. The verifier restores a spilled pointer on an 8-byte
/// read of its slot, and it may know the offset exactly where ePass does
/// not (a spilled constant index), so an address in the frame that is not
/// exact may read any slot. `escaped`: a pointer was also stored elsewhere.
fn reload(addr: StackFact, off: i64, st: &SlotState<'_>, escaped: bool) -> StackFact {
    match addr {
        StackFact::Stack { lo, exact: true } => state_get(st, lo.saturating_add(off)),
        StackFact::Unseen => StackFact::Unseen,
        _ if escaped => StackFact::Unknown,
        StackFact::Stack { .. } | StackFact::Unknown => st.iter().fold(StackFact::NotStack, |a, e| a.join(e.1)),
        StackFact::NotStack => StackFact::NotStack,
    }
}

/// For an opaque instruction that loads a register from memory (an atomic
/// with `BPF_FETCH`, `xchg`, `cmpxchg`, or a load-acquire): the operand index
/// of its address register, the offset, and whether it loads 8 bytes.
///
/// The verifier checks the fetch of a read-modify-write atomic as a register
/// fill from the address (`check_atomic_rmw`: a second `check_mem_access`
/// with the loaded register), so an 8-byte fetch from a slot that holds a
/// spilled pointer returns that pointer, like an 8-byte load. Its write is
/// checked without a source register, which leaves the slot as plain data
/// (`STACK_MISC`): keeping the slot's old contents, as the analyses do, only
/// over-approximates; a frame pointer given as the value written is handled
/// where the operands are accounted for (it exposes the frame).
fn opaque_load(o: &crate::ir::OpaqueInsn) -> Option<(usize, i64, bool)> {
    let raw = crate::bpf::BpfInsn::from_u64(o.raw);
    if raw.class() != crate::bpf::class::STX || raw.mode() != crate::bpf::mode::ATOMIC || o.def.is_none() {
        return None;
    }
    // Load-acquire reads `src + off`; the read-modify-write forms `dst + off`.
    let addr = if raw.imm == 0x100 { raw.src } else { raw.dst };
    if o.uses & (1 << addr) == 0 {
        return None;
    }
    // Operands are in ascending register order.
    let k = (o.uses & ((1u16 << addr) - 1)).count_ones() as usize;
    Some((k, raw.off as i64, raw.size() == crate::bpf::size::DW))
}

impl<'h> Provenance<'h> {
    pub fn compute(f: &Function<'h>, cfg: &Cfg<'h>, mag: &Magnitude<'h>, ctx: &Ctx<'_>) -> Result<Self> {
        let heap = f.heap();
        let mut p = Provenance {
            facts: IdxVec::filled(heap, f.insn_id_bound(), StackFact::Unseen)?,
            escaped: false,
        };
        let mut updates: IdxVec<'h, InsnId, u8> = IdxVec::filled(heap, f.insn_id_bound(), 0)?;
        let nb = f.block_id_bound();
        let mut out: IdxVec<'h, crate::ir::BlockId, SlotState<'h>> = IdxVec::new(heap);
        for _ in 0..nb {
            out.push(crate::mem::FVec::new(heap))?;
        }
        let mut changed = true;
        while changed {
            changed = false;
            for &b in cfg.rpo() {
                // Slot state at block entry: join of the predecessors.
                let mut st: SlotState<'h> = crate::mem::FVec::new(heap);
                for &pb in f.preds(b)? {
                    if cfg.is_reachable(pb) {
                        state_join_into(&mut st, out.at(pb)?)?;
                    }
                }
                for i in f.iter_block(b) {
                    ctx.tick()?;
                    let op = f.insn(i)?.op;
                    let mut new = match op {
                        // Reloading a spilled frame pointer.
                        Op::Load { size: crate::ir::Size::B8, off, .. } => reload(p.of(f.operand(i, 0)?), off as i64, &st, p.escaped),
                        // The same through the fetch of an atomic.
                        Op::Opaque(o) => match opaque_load(&o) {
                            Some((k, off, true)) => reload(p.of(f.operand(i, k)?), off, &st, p.escaped),
                            _ => p.transfer(f, i, mag)?,
                        },
                        _ => p.transfer(f, i, mag)?,
                    };
                    if let Op::Store { size, off } = op {
                        let val = p.of(f.operand(i, 1)?);
                        let base = p.of(f.operand(i, 0)?);
                        let len = size.bytes() as i64;
                        match base {
                            StackFact::Stack { lo, exact: true } => {
                                let at = lo.saturating_add(off as i64);
                                state_clobber(&mut st, at, len);
                                if size == crate::ir::Size::B8 && val.may_be_stack() && val != StackFact::Unseen {
                                    state_set(&mut st, at, val)?;
                                }
                            }
                            StackFact::Unseen => {}
                            _ => {
                                // Facts still being computed are revisited. A
                                // store narrower than 8 bytes cannot leave a
                                // usable frame pointer in memory.
                                if size == crate::ir::Size::B8
                                    && val.may_be_stack()
                                    && val != StackFact::Unseen
                                    && !p.escaped
                                {
                                    crate::ctx_log!(
                                        ctx,
                                        crate::Level::Debug,
                                        "provenance: frame pointer escapes at {:?} (base {:?}, value {:?})\n",
                                        f.insn(i)?.origin,
                                        base,
                                        val
                                    );
                                    p.escaped = true;
                                    changed = true;
                                }
                            }
                        }
                    }
                    let cur = *p.facts.at(i)?;
                    if cur == new {
                        continue;
                    }
                    if matches!(op, Op::Phi) {
                        let n = updates.at_mut(i)?;
                        *n = n.saturating_add(1);
                        if *n > WIDEN_AFTER {
                            new = StackFact::Unknown;
                        }
                    }
                    if cur != new {
                        *p.facts.at_mut(i)? = new;
                        changed = true;
                    }
                }
                let o = out.at_mut(b)?;
                if o.as_slice() != st.as_slice() {
                    *o = st;
                    changed = true;
                }
            }
        }
        Ok(p)
    }

    pub fn of(&self, v: Value) -> StackFact {
        match v {
            Value::FramePtr => StackFact::FP,
            Value::Insn(i) => self.facts.get(i).copied().unwrap_or(StackFact::Unknown),
            _ => StackFact::NotStack,
        }
    }

    fn transfer(&self, f: &Function<'_>, i: InsnId, mag: &Magnitude<'_>) -> Result<StackFact> {
        let d = f.insn(i)?;
        Ok(match d.op {
            Op::Bin { op, w } => {
                let (va, vb) = (f.operand(i, 0)?, f.operand(i, 1)?);
                let (x, y) = (self.of(va), self.of(vb));
                use StackFact::*;
                match (x, y) {
                    (Unseen, _) | (_, Unseen) => Unseen,
                    (NotStack, NotStack) => NotStack,
                    (Unknown, _) | (_, Unknown) => Unknown,
                    _ if w == Width::W32 => Unknown,
                    // A pointer difference is a scalar.
                    (Stack { .. }, Stack { .. }) if op == BinOp::Sub => NotStack,
                    (Stack { .. }, Stack { .. }) => Unknown,
                    (Stack { .. }, NotStack) => match (op, vb.as_const()) {
                        (BinOp::Add, Some(c)) => x.shift(c as i64, true),
                        (BinOp::Sub, Some(c)) => x.shift((c as i64).wrapping_neg(), true),
                        // Adding a provably non-negative value can only raise
                        // the offset.
                        (BinOp::Add, None) if mag.non_negative(vb) => x.shift(0, false),
                        _ => Unknown,
                    },
                    (NotStack, Stack { .. }) => match (op, va.as_const()) {
                        (BinOp::Add, Some(c)) => y.shift(c as i64, true),
                        (BinOp::Add, None) if mag.non_negative(va) => y.shift(0, false),
                        _ => Unknown,
                    },
                }
            }
            Op::Neg { .. } | Op::Ext { .. } | Op::Bswap { .. } => match self.of(f.operand(i, 0)?) {
                StackFact::NotStack => StackFact::NotStack,
                StackFact::Unseen => StackFact::Unseen,
                _ => StackFact::Unknown,
            },
            Op::Phi => {
                let mut acc = StackFact::Unseen;
                for (v, _) in f.phi_inputs(i) {
                    acc = acc.join(self.of(v));
                }
                acc
            }
            // Calls, symbols, slot reads, narrow loads and opaque results
            // other than 8-byte atomic fetches (handled with the loads) are
            // not frame pointers. Slot addresses are ePass's own.
            _ => StackFact::NotStack,
        })
    }
}

/// The part of the frame the original program can touch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    /// Lowest r10-relative byte offset accessed (<= 0).
    pub lowest: i64,
    /// A frame pointer escaped or had an unknown offset: assume the whole
    /// 512-byte frame is in use.
    pub unknown: bool,
}

/// Helpers that run a function of the program as a callback (`for_each_map_elem`,
/// `timer_set_callback`, `find_vma`, `loop`, `user_ringbuf_drain`).
const CALLBACK_HELPERS: [i32; 5] = [164, 170, 180, 181, 209];

/// Values that are function references: `ld_imm64` of a function and the
/// phis that merge them.
pub(crate) fn func_values<'h>(f: &Function<'h>, ctx: &Ctx<'_>) -> Result<IdxVec<'h, InsnId, bool>> {
    let mut fv: IdxVec<'h, InsnId, bool> = IdxVec::filled(f.heap(), f.insn_id_bound(), false)?;
    let mut work: crate::mem::FVec<'h, InsnId> = crate::mem::FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            if let Op::LdSym { kind: crate::ir::SymKind::Func, .. } = f.op(i)? {
                *fv.at_mut(i)? = true;
                work.push(i)?;
            }
        }
    }
    while let Some(d) = work.pop() {
        ctx.tick()?;
        for o in f.uses(d) {
            let u = f.opnd(o)?.user;
            if matches!(f.op(u)?, Op::Phi) && !*fv.at(u)? {
                *fv.at_mut(u)? = true;
                work.push(u)?;
            }
        }
    }
    Ok(fv)
}

/// Whether the call instruction `i` runs code of the program itself: a local
/// call, a helper that invokes a callback, or any call that also receives a
/// function reference (kfuncs that take a callback). `funcs` is
/// [`func_values`] of `f`. `stack_promote` treats a frame pointer handed to
/// such a call as exposing the whole frame (it does not use the frame-reach
/// summaries below).
pub(crate) fn call_runs_code<'h>(f: &Function<'h>, i: InsnId, callee: Callee, funcs: &IdxVec<'h, InsnId, bool>) -> Result<bool> {
    let mut runs_code = match callee {
        Callee::Local(_) => true,
        Callee::Helper(id) => CALLBACK_HELPERS.contains(&id),
        Callee::Kfunc { .. } => false,
    };
    for v in f.operands(i) {
        if let Value::Insn(x) = v {
            runs_code |= *funcs.at(x)?;
        }
    }
    Ok(runs_code)
}

// ------------------------------------------------------------ frame reach

/// What a function can reach in the frame a pointer argument points into
/// (its caller's frame, when the caller passes `r10 + c`).
///
/// `Bounded { lo, loads, derefs }`: every address the function, or anything
/// it hands the pointer to (callees, callbacks, helpers, kfuncs), derives
/// from the argument is at or above `argument + lo` (`lo <= 0`). An 8-byte
/// load through it is the only access that can read back a frame pointer the
/// caller spilled there (the verifier keeps spilled pointers typed): loads at
/// an exact offset `at` whose result the function goes on to use are in
/// `derefs`, with what the function reaches from the loaded pointer; all
/// other 8-byte loads are at offsets in `loads` (`i64::MAX` = unbounded
/// above). `Unknown`: no bound, the frame counts as fully used.
// A Copy value kept in small per-function tables (five per function), never
// boxed: allocation in epass-core is fallible and explicit.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    Bounded { lo: i64, loads: Option<(i64, i64)>, derefs: [Option<Deref>; MAX_DEREFS] },
    Unknown,
}

/// How many exact-offset loads of a pointer a summary tracks; more become
/// part of the coarse `loads` range.
pub const MAX_DEREFS: usize = 4;

/// An 8-byte load at `at` (relative to the argument) and what the function
/// reaches from the loaded value, should it be a pointer: at or above
/// `value + lo`, 8-byte loads through it at offsets in `loads` (no further
/// level is followed), or nothing known (`unknown`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deref {
    pub at: i64,
    pub lo: i64,
    pub loads: Option<(i64, i64)>,
    pub unknown: bool,
}

/// Per function of a program (by function index): [`Reach`] of each
/// parameter register r1..r5 (index 0 unused).
pub type ReachSummary = [Reach; 6];

fn range_union(a: Option<(i64, i64)>, b: Option<(i64, i64)>) -> Option<(i64, i64)> {
    match (a, b) {
        (Some((x0, x1)), Some((y0, y1))) => Some((x0.min(y0), x1.max(y1))),
        (x, None) => x,
        (None, y) => y,
    }
}

impl Reach {
    /// The pointer itself, accessed upward only (by helpers or kfuncs), or a
    /// register the function never reads.
    pub const NONE: Reach = Reach::Bounded { lo: 0, loads: None, derefs: [None; MAX_DEREFS] };
    /// Every parameter unknown: the summary of a function that was not
    /// analysed.
    pub const UNKNOWN_SUMMARY: ReachSummary = [Reach::Unknown; 6];

    pub fn join(self, o: Reach) -> Reach {
        let (Reach::Bounded { lo: a, loads: la, derefs: da }, Reach::Bounded { lo: b, loads: lb, derefs: db }) = (self, o) else {
            return Reach::Unknown;
        };
        let mut r = Reach::Bounded { lo: a.min(b), loads: range_union(la, lb), derefs: da };
        for d in db.iter().flatten() {
            r.add_deref(*d);
        }
        r
    }

    /// Merge a deref into the summary (same offset: join; no room: the
    /// offset becomes part of the coarse load range).
    fn add_deref(&mut self, d: Deref) {
        let Reach::Bounded { loads, derefs, .. } = self else { return };
        for x in derefs.iter_mut() {
            match x {
                Some(e) if e.at == d.at => {
                    e.lo = e.lo.min(d.lo);
                    e.loads = range_union(e.loads, d.loads);
                    e.unknown |= d.unknown;
                    return;
                }
                None => {
                    *x = Some(d);
                    return;
                }
                _ => {}
            }
        }
        *loads = range_union(*loads, Some((d.at, d.at)));
    }

    /// The same reach with every deref turned into a coarse load (for the
    /// pointer a load produced: no further level is followed).
    pub fn flattened(self) -> Reach {
        let Reach::Bounded { lo, mut loads, derefs } = self else { return Reach::Unknown };
        for d in derefs.iter().flatten() {
            loads = range_union(loads, Some((d.at, d.at)));
        }
        Reach::Bounded { lo, loads, derefs: [None; MAX_DEREFS] }
    }

    /// The reach of `self` applied to the pointer `arg + lo` (exactly, or
    /// anywhere at or above it when `!exact`; then the exact load offsets
    /// are lost and become coarse loads).
    pub fn shifted(self, lo: i64, exact: bool) -> Reach {
        let this = if exact { self } else { self.flattened() };
        let Reach::Bounded { lo: l, loads, derefs } = this else { return Reach::Unknown };
        let add = |a: i64| a.checked_add(lo).filter(|&v| v >= -(1 << 20));
        let Some(nl) = add(l) else { return Reach::Unknown };
        let loads = match loads {
            None => None,
            Some((a, b)) => {
                let Some(na) = add(a) else { return Reach::Unknown };
                let nb = if exact && b != i64::MAX { b.checked_add(lo).unwrap_or(i64::MAX) } else { i64::MAX };
                Some((na, nb))
            }
        };
        let mut nd = [None; MAX_DEREFS];
        for (x, d) in nd.iter_mut().zip(derefs.iter()) {
            if let Some(d) = d {
                let Some(at) = add(d.at) else { return Reach::Unknown };
                *x = Some(Deref { at, ..*d });
            }
        }
        Reach::Bounded { lo: nl, loads, derefs: nd }
    }

    /// `*self = self.join(*o)`, in place (a `Reach` is large and the kernel
    /// stack is small: no copies on the caller's stack).
    #[inline(never)]
    pub fn join_in(&mut self, o: &Reach) {
        let Reach::Bounded { lo: b, loads: lb, derefs: db } = o else {
            *self = Reach::Unknown;
            return;
        };
        if let Reach::Bounded { lo: a, loads: la, .. } = self {
            *a = (*a).min(*b);
            *la = range_union(*la, *lb);
        } else {
            return;
        }
        for d in db.iter().flatten() {
            self.add_deref(*d);
        }
    }

    /// `self.join_in(&o')` where `o'` is `o` (flattened when `flat`)
    /// shifted by `lo` (see [`Reach::shifted`]); the copy of `o` is in
    /// this frame, not in the caller's.
    #[inline(never)]
    pub fn join_shifted(&mut self, o: &Reach, flat: bool, lo: i64, exact: bool) {
        let mut s = *o;
        if flat {
            s.flatten();
        }
        s.shift(lo, exact);
        self.join_in(&s);
    }

    /// `*self = self.flattened()`, in place.
    pub fn flatten(&mut self) {
        if let Reach::Bounded { loads, derefs, .. } = self {
            for d in derefs.iter().flatten() {
                *loads = range_union(*loads, Some((d.at, d.at)));
            }
            *derefs = [None; MAX_DEREFS];
        }
    }

    /// `*self = self.shifted(lo, exact)`, in place.
    #[inline(never)]
    pub fn shift(&mut self, lo: i64, exact: bool) {
        if !exact {
            self.flatten();
        }
        let add = |a: i64| a.checked_add(lo).filter(|&v| v >= -(1 << 20));
        let ok = match self {
            Reach::Unknown => return,
            Reach::Bounded { lo: l, loads, derefs } => (|| {
                let nl = add(*l)?;
                let nloads = match *loads {
                    None => None,
                    Some((a, b)) => {
                        let na = add(a)?;
                        let nb = if exact && b != i64::MAX { b.checked_add(lo).unwrap_or(i64::MAX) } else { i64::MAX };
                        Some((na, nb))
                    }
                };
                for d in derefs.iter_mut().flatten() {
                    d.at = add(d.at)?;
                }
                *l = nl;
                *loads = nloads;
                Some(())
            })()
            .is_some(),
        };
        if !ok {
            *self = Reach::Unknown;
        }
    }

    fn note(&mut self, lo: i64) {
        if let Reach::Bounded { lo: l, .. } = self {
            *l = (*l).min(lo);
        }
    }

    fn note_load(&mut self, at: i64, exact: bool) {
        if let Reach::Bounded { loads, .. } = self {
            let hi = if exact { at } else { i64::MAX };
            *loads = range_union(*loads, Some((at, hi)));
        }
    }

    /// Whether an 8-byte load this reach may make (coarse or deref) can
    /// overlap the 8-byte slot at `s`.
    fn may_load(&self, s: i64) -> bool {
        match self {
            Reach::Unknown => true,
            Reach::Bounded { loads, derefs, .. } => {
                let hit = |a: i64, b: i64| a < s.saturating_add(8) && b > s.saturating_sub(8);
                loads.is_some_and(|(a, b)| hit(a, b)) || derefs.iter().flatten().any(|d| hit(d.at, d.at))
            }
        }
    }
}

/// For a helper that runs a callback with a context pointer of the caller:
/// `(operand of the callback, operand of the context, parameter of the
/// callback that receives the context)`. The callback's other parameters
/// are map, key, value, task, VMA or dynptr pointers, never the caller's
/// frame (the verifier builds them, see `set_*_callback_state`).
pub(crate) fn callback_ctx(id: i32) -> Option<(usize, usize, usize)> {
    match id {
        181 => Some((1, 2, 2)), // bpf_loop(nr, cb, ctx, flags): cb(index, ctx)
        164 => Some((1, 2, 4)), // for_each_map_elem(map, cb, ctx, flags): cb(map, key, value, ctx)
        180 => Some((2, 3, 3)), // find_vma(task, addr, cb, ctx, flags): cb(task, vma, ctx)
        209 => Some((1, 2, 2)), // user_ringbuf_drain(map, cb, ctx, flags): cb(dynptr, ctx)
        _ => None,
    }
}

/// The functions a function value may denote: `ld_imm64` of a function, or
/// phis of them. `None` if some input is not a function reference.
fn func_targets<'h>(f: &Function<'h>, v: Value, ctx: &Ctx<'_>) -> Result<Option<crate::mem::FVec<'h, u32>>> {
    let mut out: crate::mem::FVec<'h, u32> = crate::mem::FVec::new(f.heap());
    let mut seen: crate::mem::FVec<'h, InsnId> = crate::mem::FVec::new(f.heap());
    let mut work: crate::mem::FVec<'h, Value> = crate::mem::FVec::new(f.heap());
    work.push(v)?;
    while let Some(v) = work.pop() {
        ctx.tick()?;
        let Value::Insn(i) = v else { return Ok(None) };
        if seen.contains(&i) {
            continue;
        }
        seen.push(i)?;
        match f.op(i)? {
            Op::LdSym { kind: crate::ir::SymKind::Func, imm } => {
                out.push(u32::try_from(imm).map_err(|_| Error::internal("function index"))?)?;
            }
            Op::Phi => {
                for (x, _) in f.phi_inputs(i) {
                    work.push(x)?;
                }
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(out))
}

/// The reach of the given summary for operand `k` (register `k + 1`) of a
/// call to function `h`; `Unknown` if the summary is missing. By reference:
/// a `Reach` is large.
fn summary_ref(table: &[ReachSummary], h: u32, reg: usize) -> &Reach {
    const UNKNOWN: Reach = Reach::Unknown;
    table.get(h as usize).and_then(|s| s.get(reg)).unwrap_or(&UNKNOWN)
}

/// [`Reach`] of parameter `j` (1..=5) of `f`, given the summaries of the
/// functions it calls or passes as callbacks (`table`, by function index;
/// entries not yet known are `Unknown`).
///
/// First the reach of `%argj` itself (see [`value_reach`]); then, for each
/// 8-byte load through it at an exact offset (at most 32 of them), the
/// reach of the loaded value, which becomes a [`Deref`] (one level: what the
/// function does with a pointer loaded through *that* is a coarse load).
/// Written into `acc` (a `Reach` is large, the kernel stack small).
#[allow(clippy::too_many_arguments)]
pub fn param_reach(
    f: &Function<'_>,
    cfg: &Cfg<'_>,
    mag: &Magnitude<'_>,
    prov: &Provenance<'_>,
    j: u8,
    table: &[ReachSummary],
    ctx: &Ctx<'_>,
    acc: &mut Reach,
) -> Result<()> {
    let mut pending: crate::mem::FVec<'_, (InsnId, i64)> = crate::mem::FVec::new(f.heap());
    value_reach(f, cfg, mag, prov, Value::Param(j), table, Some(&mut pending), ctx, acc)?;
    let mut r = Reach::NONE;
    for (n, &(load, at)) in pending.iter().enumerate() {
        if *acc == Reach::Unknown {
            break;
        }
        if n >= 32 {
            acc.note_load(at, true);
            continue;
        }
        value_reach(f, cfg, mag, prov, Value::Insn(load), table, None, ctx, &mut r)?;
        acc.add_deref(match r {
            Reach::Bounded { lo, loads, .. } => Deref { at, lo, loads, unknown: false },
            Reach::Unknown => Deref { at, lo: 0, loads: None, unknown: true },
        });
    }
    Ok(())
}

/// [`reload`] for [`value_reach`]: what an 8-byte load (or atomic fetch)
/// from `addr + off` returns of the values derived from the root, given the
/// function's own frame pointer fact `addr` and the slot contents `st`. An
/// exact own slot gives what it may hold; an own-frame address that is not
/// exact (or not known) may read any slot (the verifier may know the offset
/// exactly), so the facts of all slots are merged ("may be derived, at
/// exactly `lo` if so", like the phis there). A load through anything else
/// (the argument itself: the caller's frame, covered by the `loads` of the
/// summary; a map or the context) returns no value derived from the root,
/// unless one was stored outside the own exact slots (`escaped`).
fn reach_reload(addr: StackFact, off: i64, st: &SlotState<'_>, escaped: bool) -> StackFact {
    match addr {
        StackFact::Stack { lo, exact: true } => state_get(st, lo.saturating_add(off)),
        _ if escaped => StackFact::Unknown,
        StackFact::NotStack => StackFact::NotStack,
        StackFact::Stack { .. } | StackFact::Unknown | StackFact::Unseen => st.iter().fold(StackFact::NotStack, |a, e| match (a, e.1) {
            (StackFact::NotStack, x) | (x, StackFact::NotStack) => x,
            (x, y) => x.join(y),
        }),
    }
}

/// What `f` (and everything it hands the value to) reaches from the SSA
/// value `root` (a parameter, or the result of a load).
///
/// A forward dataflow over the SSA values derived from `%argj` with a
/// constant lower bound on their offset (the lattice of [`StackFact`], with
/// `%argj` instead of r10 as the root), including spills of such values to
/// the function's own exact frame slots (recognised with the function's own
/// provenance `prov`) and their reloads. Then every use is accounted for:
/// loads and stores through the value, helper and kfunc arguments (upward
/// from the pointer), local calls and callback contexts (the callee's
/// summary, shifted). Every other way to make a new address out of the
/// value (unbounded arithmetic, a store of it anywhere but an own exact
/// slot, returning it, an opaque instruction, a kfunc that also receives a
/// function reference) gives `Unknown`.
/// With `derefs`, an 8-byte load through the value at an exact offset is
/// recorded there `(load, offset)` instead of in the coarse `loads`;
/// without, every 8-byte load is coarse, also those of callees (their
/// summaries are flattened).
#[allow(clippy::too_many_arguments)]
fn value_reach<'h>(
    f: &Function<'h>,
    cfg: &Cfg<'_>,
    mag: &Magnitude<'_>,
    prov: &Provenance<'_>,
    root: Value,
    table: &[ReachSummary],
    derefs: Option<&mut crate::mem::FVec<'h, (InsnId, i64)>>,
    ctx: &Ctx<'_>,
    result: &mut Reach,
) -> Result<()> {
    // The result is written into `result`, and the two phases run in
    // frames of their own: a `Reach` is large, and the kernel stack small.
    // The tables live here, so that they are allocated and freed when they
    // were before the phases had frames of their own.
    let heap = f.heap();
    let mut facts: IdxVec<'_, InsnId, StackFact> = IdxVec::filled(heap, f.insn_id_bound(), StackFact::Unseen)?;
    let mut updates: IdxVec<'_, InsnId, u8> = IdxVec::filled(heap, f.insn_id_bound(), 0)?;
    let mut out: IdxVec<'_, crate::ir::BlockId, SlotState<'_>> = IdxVec::new(heap);
    for _ in 0..f.block_id_bound() {
        out.push(crate::mem::FVec::new(heap))?;
    }
    if reach_dataflow(f, cfg, mag, prov, root, &mut facts, &mut updates, &mut out, ctx)? {
        *result = Reach::Unknown;
        return Ok(());
    }
    reach_uses(f, cfg, prov, root, &facts, table, derefs, ctx, result)
}

/// Whether code that receives the function's own frame pointer `fact`
/// with summary `r` may load one of `pslots` (out of line: it copies `r`).
#[inline(never)]
fn reach_leaks(pslots: &[i64], fact: StackFact, r: &Reach) -> bool {
    if pslots.is_empty() {
        return false;
    }
    match fact {
        StackFact::Stack { lo, exact } => {
            let mut r = *r;
            r.shift(lo, exact);
            pslots.iter().any(|&s| r.may_load(s))
        }
        _ => true,
    }
}

/// [`value_reach`]'s fact of `v` (the root is the base pointer).
fn root_fact(facts: &IdxVec<'_, InsnId, StackFact>, root: Value, v: Value) -> StackFact {
    if v == root {
        return StackFact::FP;
    }
    match v {
        Value::Insn(i) => facts.get(i).copied().unwrap_or(StackFact::Unknown),
        _ => StackFact::NotStack,
    }
}

/// The dataflow of [`value_reach`]: the facts of the values derived from
/// `root`, with spills to own exact slots. Returns whether such a value is
/// stored anywhere else (`escaped`: then the reach is unknown).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn reach_dataflow<'h>(
    f: &Function<'h>,
    cfg: &Cfg<'_>,
    mag: &Magnitude<'_>,
    prov: &Provenance<'_>,
    root: Value,
    facts: &mut IdxVec<'_, InsnId, StackFact>,
    updates: &mut IdxVec<'_, InsnId, u8>,
    out: &mut IdxVec<'h, crate::ir::BlockId, SlotState<'h>>,
    ctx: &Ctx<'_>,
) -> Result<bool> {
    let heap = f.heap();
    let of = |facts: &IdxVec<'_, InsnId, StackFact>, v: Value| -> StackFact { root_fact(facts, root, v) };
    // A value derived from the argument stored somewhere other than an own
    // exact slot: it can come back from anywhere.
    let mut escaped = false;
    let mut changed = true;
    while changed {
        changed = false;
        for &b in cfg.rpo() {
            let mut st: SlotState<'_> = crate::mem::FVec::new(heap);
            for &pb in f.preds(b)? {
                if cfg.is_reachable(pb) {
                    // "May be derived from the root, at exactly lo if so":
                    // a slot that holds something else on another path
                    // keeps the offset (see the phi below).
                    for &(k, v) in out.at(pb)?.iter() {
                        let j = match (state_get(&st, k), v) {
                            (StackFact::NotStack, x) | (x, StackFact::NotStack) => x,
                            (a, b) => a.join(b),
                        };
                        state_set(&mut st, k, j)?;
                    }
                }
            }
            for i in f.iter_block(b) {
                ctx.tick()?;
                let op = f.insn(i)?.op;
                let mut new = match op {
                    Op::Load { size: crate::ir::Size::B8, off, .. } => reach_reload(prov.of(f.operand(i, 0)?), off as i64, &st, escaped),
                    Op::Opaque(o) => match opaque_load(&o) {
                        Some((k, off, true)) => reach_reload(prov.of(f.operand(i, k)?), off, &st, escaped),
                        _ => StackFact::NotStack,
                    },
                    Op::Load { .. } => StackFact::NotStack,
                    Op::Bin { op: bop, w } => {
                        let (va, vb) = (f.operand(i, 0)?, f.operand(i, 1)?);
                        let (x, y) = (of(facts, va), of(facts, vb));
                        use StackFact::*;
                        match (x, y) {
                            (Unseen, _) | (_, Unseen) => Unseen,
                            (NotStack, NotStack) => NotStack,
                            (Unknown, _) | (_, Unknown) => Unknown,
                            _ if w == Width::W32 => Unknown,
                            (Stack { .. }, Stack { .. }) if bop == BinOp::Sub => NotStack,
                            (Stack { .. }, Stack { .. }) => Unknown,
                            (Stack { .. }, NotStack) => match (bop, vb.as_const()) {
                                (BinOp::Add, Some(c)) => x.shift(c as i64, true),
                                (BinOp::Sub, Some(c)) => x.shift((c as i64).wrapping_neg(), true),
                                (BinOp::Add, None) if mag.non_negative(vb) => x.shift(0, false),
                                _ => Unknown,
                            },
                            (NotStack, Stack { .. }) => match (bop, va.as_const()) {
                                (BinOp::Add, Some(c)) => y.shift(c as i64, true),
                                (BinOp::Add, None) if mag.non_negative(va) => y.shift(0, false),
                                _ => Unknown,
                            },
                        }
                    }
                    Op::Neg { .. } | Op::Ext { .. } | Op::Bswap { .. } => match of(facts, f.operand(i, 0)?) {
                        StackFact::NotStack => StackFact::NotStack,
                        StackFact::Unseen => StackFact::Unseen,
                        _ => StackFact::Unknown,
                    },
                    Op::Phi => {
                        // Here `exact` means "if derived from the root at
                        // all, then at exactly `lo`": a phi of the value
                        // and an unrelated one keeps the offset exact (the
                        // provenance analysis needs "definitely", this one
                        // only bounds where accesses through it can land).
                        let mut acc = StackFact::Unseen;
                        for (v, _) in f.phi_inputs(i) {
                            acc = match (acc, of(facts, v)) {
                                (StackFact::Stack { lo, exact }, StackFact::NotStack) | (StackFact::NotStack, StackFact::Stack { lo, exact }) => {
                                    StackFact::Stack { lo, exact }
                                }
                                (a, b) => a.join(b),
                            };
                        }
                        acc
                    }
                    _ => StackFact::NotStack,
                };
                if let Op::Store { size, off } = op {
                    let val = of(facts, f.operand(i, 1)?);
                    match prov.of(f.operand(i, 0)?) {
                        StackFact::Stack { lo, exact: true } => {
                            let at = lo.saturating_add(off as i64);
                            state_clobber(&mut st, at, size.bytes() as i64);
                            if size == crate::ir::Size::B8 && val.may_be_stack() && val != StackFact::Unseen {
                                state_set(&mut st, at, val)?;
                            }
                        }
                        _ => {
                            if val.may_be_stack() && val != StackFact::Unseen && !escaped {
                                escaped = true;
                                changed = true;
                            }
                        }
                    }
                }
                let cur = *facts.at(i)?;
                if cur == new {
                    continue;
                }
                if matches!(op, Op::Phi) {
                    let n = updates.at_mut(i)?;
                    *n = n.saturating_add(1);
                    if *n > WIDEN_AFTER {
                        new = StackFact::Unknown;
                    }
                }
                if cur != new {
                    *facts.at_mut(i)? = new;
                    changed = true;
                }
            }
            let o = out.at_mut(b)?;
            if o.as_slice() != st.as_slice() {
                *o = st;
                changed = true;
            }
        }
    }
    Ok(escaped)
}

/// The accounting of [`value_reach`]: every use of a value derived from
/// `root` (whose facts are `facts`), written into `acc`.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn reach_uses<'h>(
    f: &Function<'h>,
    cfg: &Cfg<'_>,
    prov: &Provenance<'_>,
    root: Value,
    facts: &IdxVec<'_, InsnId, StackFact>,
    table: &[ReachSummary],
    mut derefs: Option<&mut crate::mem::FVec<'h, (InsnId, i64)>>,
    ctx: &Ctx<'_>,
    acc: &mut Reach,
) -> Result<()> {
    let heap = f.heap();
    let level2 = derefs.is_some();
    let of = |facts: &IdxVec<'_, InsnId, StackFact>, v: Value| -> StackFact { root_fact(facts, root, v) };
    // Own exact frame slots that may hold a value derived from the argument
    // (spilled). Code that this function hands one of its own frame
    // pointers could load it from there: see `leaks` below.
    let mut pslots: crate::mem::FVec<'_, i64> = crate::mem::FVec::new(heap);
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            if let Op::Store { off, .. } = f.op(i)? {
                if let StackFact::Stack { lo, exact: true } = prov.of(f.operand(i, 0)?) {
                    if of(facts, f.operand(i, 1)?).may_be_stack() {
                        pslots.push(lo.saturating_add(off as i64))?;
                    }
                }
            }
        }
    }
    // Whether code that receives the function's own frame pointer `fact`
    // with summary `r` may load one of `pslots`.
    let leaks = |fact: StackFact, r: &Reach| -> bool { reach_leaks(&pslots, fact, r) };
    // Account for every use of a derived value.
    *acc = Reach::NONE;
    let funcs = func_values(f, ctx)?;
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            ctx.tick()?;
            let d = f.insn(i)?;
            let access = |fact: StackFact, off: i64, load8: bool, acc: &mut Reach| match fact {
                StackFact::Stack { lo, exact } => {
                    acc.note(lo.saturating_add(off));
                    if load8 {
                        acc.note_load(lo.saturating_add(off), exact);
                    }
                }
                StackFact::Unknown | StackFact::Unseen => *acc = Reach::Unknown,
                StackFact::NotStack => {}
            };
            match d.op {
                Op::Load { off, size, .. } => {
                    let fact = of(facts, f.operand(i, 0)?);
                    match (fact, derefs.as_deref_mut()) {
                        (StackFact::Stack { lo, exact: true }, Some(pend)) if size == crate::ir::Size::B8 => {
                            acc.note(lo.saturating_add(off as i64));
                            pend.push((i, lo.saturating_add(off as i64)))?;
                        }
                        _ => access(fact, off as i64, size == crate::ir::Size::B8, acc),
                    }
                }
                Op::Store { off, .. } => {
                    access(of(facts, f.operand(i, 0)?), off as i64, false, acc);
                }
                Op::Call { callee: callee_of_call, .. } => {
                    let mut has_func = false;
                    for v in f.operands(i) {
                        if let Value::Insn(x) = v {
                            has_func |= *funcs.at(x)?;
                        }
                    }
                    let cb = match callee_of_call {
                        Callee::Helper(id) => callback_ctx(id),
                        _ => None,
                    };
                    // One `Reach` for both loops: it is large.
                    let mut r: Reach;
                    // Own frame pointers handed to code of the program.
                    for (k, v) in f.operands(i).enumerate() {
                        let own = prov.of(v);
                        if !own.may_be_stack() {
                            continue;
                        }
                        let leak = match (callee_of_call, cb) {
                            (Callee::Local(h), _) => leaks(own, summary_ref(table, h.0, k + 1)),
                            (Callee::Helper(_), Some((cbi, ctxi, cbp))) if k == ctxi => match func_targets(f, f.operand(i, cbi)?, ctx)? {
                                Some(ts) => {
                                    r = Reach::NONE;
                                    for &t in ts.iter() {
                                        r.join_in(summary_ref(table, t, cbp));
                                    }
                                    leaks(own, &r)
                                }
                                None => leaks(own, &Reach::Unknown),
                            },
                            (Callee::Helper(id), _) if CALLBACK_HELPERS.contains(&id) || has_func => leaks(own, &Reach::Unknown),
                            (Callee::Kfunc { .. }, _) if has_func => leaks(own, &Reach::Unknown),
                            _ => false,
                        };
                        if leak {
                            *acc = Reach::Unknown;
                        }
                    }
                    for (k, v) in f.operands(i).enumerate() {
                        let fact = of(facts, v);
                        if !fact.may_be_stack() {
                            continue;
                        }
                        let StackFact::Stack { lo, exact } = fact else {
                            *acc = Reach::Unknown;
                            continue;
                        };
                        // Built in place: a `Reach` is large.
                        r = Reach::NONE;
                        match (callee_of_call, cb) {
                            (Callee::Local(h), _) => {
                                r = *summary_ref(table, h.0, k + 1);
                                if !level2 {
                                    r.flatten();
                                }
                                r.shift(lo, exact);
                            }
                            (Callee::Helper(_), Some((cbi, ctxi, cbp))) if k == ctxi => {
                                match func_targets(f, f.operand(i, cbi)?, ctx)? {
                                    Some(ts) => {
                                        r.shift(lo, exact);
                                        for &t in ts.iter() {
                                            r.join_shifted(summary_ref(table, t, cbp), !level2, lo, exact);
                                        }
                                    }
                                    None => r = Reach::Unknown,
                                }
                            }
                            // The callback position itself, a helper that
                            // runs code without a context argument, or a
                            // kfunc that also takes a function reference.
                            (Callee::Helper(id), _) if CALLBACK_HELPERS.contains(&id) || has_func => r = Reach::Unknown,
                            (Callee::Kfunc { .. }, _) if has_func => r = Reach::Unknown,
                            // Kernel functions access memory from the
                            // pointer upward.
                            _ => r.shift(lo, exact),
                        }
                        acc.join_in(&r);
                    }
                }
                Op::Ecall { .. } => {
                    for v in f.operands(i) {
                        access(of(facts, v), 0, false, acc);
                    }
                }
                Op::Opaque(o) => {
                    let raw = crate::bpf::BpfInsn::from_u64(o.raw);
                    let mut k = 0usize;
                    for r in 0..=10u8 {
                        if o.uses & (1 << r) == 0 {
                            continue;
                        }
                        let v = f.operand(i, k)?;
                        k += 1;
                        let fact = of(facts, v);
                        if raw.class() == crate::bpf::class::STX && r == raw.dst {
                            access(fact, raw.off as i64, true, acc);
                        } else if fact.may_be_stack() {
                            *acc = Reach::Unknown;
                        }
                    }
                }
                Op::SlotStore { .. } | Op::Ret if of(facts, f.operand(i, 0)?).may_be_stack() => {
                    *acc = Reach::Unknown;
                }
                _ => {}
            }
            if *acc == Reach::Unknown {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// The summary of `f` (see [`param_reach`]) for every parameter it has
/// (every `%argj` the lifted function uses); a register that is not a
/// parameter is never read, so it reaches nothing. Written into `out`: a
/// summary is large, and the kernel stack is small.
pub fn reach_summary(f: &Function<'_>, table: &[ReachSummary], ctx: &Ctx<'_>, out: &mut ReachSummary) -> Result<()> {
    let mut params = 0u16;
    for b in f.blocks() {
        for i in f.iter_block(b) {
            for v in f.operands(i) {
                if let Value::Param(r) = v {
                    if (1..=5).contains(&r) {
                        params |= 1 << r;
                    }
                }
            }
        }
    }
    let cfg = Cfg::compute(f, ctx)?;
    let mag = Magnitude::compute(f, &cfg, ctx)?;
    let prov = Provenance::compute(f, &cfg, &mag, ctx)?;
    for x in out.iter_mut() {
        *x = Reach::NONE;
    }
    for j in 1..=5u8 {
        if params & (1 << j) != 0 {
            if let Some(x) = out.get_mut(j as usize) {
                param_reach(f, &cfg, &mag, &prov, j, table, ctx, x)?;
            }
        }
    }
    Ok(())
}

/// Compute the original program's frame extent.
///
/// Accesses through a frame pointer `r10 + c` touch `[c + off, c + off +
/// size)`; helper memory arguments touch `[c, c + n)` upward, and the
/// verifier keeps both within `[-512, 0)`. So the lowest touched address is
/// the minimum of `c + off` over dereferences and of `c` over call arguments.
pub fn frame_extent(f: &Function<'_>, prov: &Provenance<'_>, cfg: &Cfg<'_>, ctx: &Ctx<'_>) -> Result<Extent> {
    frame_extent_with(f, prov, cfg, None, ctx)
}

/// [`frame_extent`], where a frame pointer handed to code of the program (a
/// local call, or the context of a callback) reaches what the callee's
/// [`ReachSummary`] in `reach` (by function index) says, instead of the
/// whole frame. Without `reach` such a pointer exposes the whole frame.
///
/// Callees may also load a frame pointer that this function spilled into
/// its frame (the verifier keeps spilled pointers typed); if one of their
/// 8-byte loads can hit such a slot, the extent is unknown.
pub fn frame_extent_with(
    f: &Function<'_>,
    prov: &Provenance<'_>,
    cfg: &Cfg<'_>,
    reach: Option<&[ReachSummary]>,
    ctx: &Ctx<'_>,
) -> Result<Extent> {
    // 8-byte load ranges (frame offsets) of callees through frame pointers.
    let mut loads: crate::mem::FVec<'_, (i64, i64)> = crate::mem::FVec::new(f.heap());
    // Exact-offset loads of callees (frame offsets) and their reach.
    let mut drefs: crate::mem::FVec<'_, Deref> = crate::mem::FVec::new(f.heap());
    let mut ext = Extent {
        lowest: 0,
        unknown: prov.escaped,
    };
    let note = |fact: StackFact, off: i64, ext: &mut Extent| match fact {
        StackFact::Stack { lo, .. } => ext.lowest = ext.lowest.min(lo.saturating_add(off)),
        StackFact::Unknown | StackFact::Unseen => ext.unknown = true,
        StackFact::NotStack => {}
    };
    let funcs = func_values(f, ctx)?;
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            ctx.tick()?;
            let d = f.insn(i)?;
            match d.op {
                Op::Load { off, .. } => note(prov.of(f.operand(i, 0)?), off as i64, &mut ext),
                Op::Store { off, .. } => {
                    // Stored frame pointers are tracked by `Provenance`.
                    note(prov.of(f.operand(i, 0)?), off as i64, &mut ext);
                }
                Op::Call { callee, .. } => {
                    // A helper or kfunc touches memory from the pointer
                    // upward by its signature. Code of the program itself
                    // (a local call, or a callback that a helper invokes)
                    // may also reach below a pointer into this frame, and
                    // ePass does not analyse it: such a pointer exposes the
                    // whole frame.
                    let mut has_func = false;
                    for v in f.operands(i) {
                        if let Value::Insn(x) = v {
                            has_func |= *funcs.at(x)?;
                        }
                    }
                    let runs_code = has_func
                        || match callee {
                            Callee::Local(_) => true,
                            Callee::Helper(id) => CALLBACK_HELPERS.contains(&id),
                            Callee::Kfunc { .. } => false,
                        };
                    let cb = match callee {
                        Callee::Helper(id) => callback_ctx(id),
                        _ => None,
                    };
                    for (k, v) in f.operands(i).enumerate() {
                        let fact = prov.of(v);
                        if !(runs_code && fact.may_be_stack()) {
                            note(fact, 0, &mut ext);
                            continue;
                        }
                        let Some(table) = reach else {
                            ext.unknown = true;
                            continue;
                        };
                        let StackFact::Stack { lo, exact } = fact else {
                            ext.unknown = true;
                            continue;
                        };
                        // Built in place: a `Reach` is large.
                        let mut r = Reach::NONE;
                        match (callee, cb) {
                            (Callee::Local(h), _) => {
                                r = *summary_ref(table, h.0, k + 1);
                                r.shift(lo, exact);
                            }
                            (Callee::Helper(_), Some((cbi, ctxi, cbp))) if k == ctxi => {
                                match func_targets(f, f.operand(i, cbi)?, ctx)? {
                                    Some(ts) => {
                                        r.shift(lo, exact);
                                        for &t in ts.iter() {
                                            r.join_shifted(summary_ref(table, t, cbp), false, lo, exact);
                                        }
                                    }
                                    None => r = Reach::Unknown,
                                }
                            }
                            // Another argument of a helper that runs a
                            // callback: the callback does not receive it,
                            // the helper reads upward (its prototype).
                            (Callee::Helper(_), Some((cbi, _, _))) if k != cbi && !has_func_other(f, i, cbi, &funcs)? => {
                                r.shift(lo, exact);
                            }
                            _ => r = Reach::Unknown,
                        }
                        match r {
                            Reach::Bounded { lo, loads: l, derefs } => {
                                ext.lowest = ext.lowest.min(lo);
                                if let Some(x) = l {
                                    loads.push(x)?;
                                }
                                for d in derefs.iter().flatten() {
                                    drefs.push(*d)?;
                                }
                            }
                            Reach::Unknown => ext.unknown = true,
                        }
                    }
                }
                Op::Ecall { .. } => {
                    for v in f.operands(i) {
                        note(prov.of(v), 0, &mut ext);
                    }
                }
                Op::Opaque(o) => {
                    // Operands in ascending register order; the address
                    // register is the raw dst for atomics.
                    let raw = crate::bpf::BpfInsn::from_u64(o.raw);
                    let mut k = 0usize;
                    for r in 0..=10u8 {
                        if o.uses & (1 << r) == 0 {
                            continue;
                        }
                        let v = f.operand(i, k)?;
                        k += 1;
                        let fact = prov.of(v);
                        if raw.class() == crate::bpf::class::STX && r == raw.dst {
                            note(fact, raw.off as i64, &mut ext);
                        } else if fact.may_be_stack() {
                            ext.unknown = true;
                        }
                    }
                }
                Op::SlotStore { .. } | Op::Ret if prov.of(f.operand(i, 0)?).may_be_stack() => {
                    ext.unknown = true;
                }
                _ => {}
            }
        }
    }
    if (!loads.is_empty() || !drefs.is_empty()) && !ext.unknown {
        // Frame slots that may hold a frame pointer of this function, with
        // what they may hold (every store of one, wherever it is).
        let mut fps: crate::mem::FVec<'_, (i64, StackFact)> = crate::mem::FVec::new(f.heap());
        for &b in cfg.rpo() {
            for i in f.iter_block(b) {
                ctx.tick()?;
                if let Op::Store { off, .. } = f.op(i)? {
                    if let StackFact::Stack { lo, exact: true } = prov.of(f.operand(i, 0)?) {
                        let v = prov.of(f.operand(i, 1)?);
                        if v.may_be_stack() {
                            let s = lo.saturating_add(off as i64);
                            match fps.iter_mut().find(|e| e.0 == s) {
                                Some(e) => e.1 = e.1.join(v),
                                None => fps.push((s, v))?,
                            }
                        }
                    }
                }
            }
        }
        let hit = |a: i64, b: i64, s: i64| a < s.saturating_add(8) && b > s.saturating_sub(8);
        for &(s, v) in fps.iter() {
            if loads.iter().any(|&(a, b)| hit(a, b, s)) {
                ext.unknown = true;
            }
            for d in drefs.iter() {
                if d.at == s {
                    // A callee loads this frame pointer back and uses it:
                    // what it reaches from there is in this frame too.
                    let StackFact::Stack { lo, exact } = v else {
                        ext.unknown = true;
                        continue;
                    };
                    if d.unknown {
                        ext.unknown = true;
                        continue;
                    }
                    let mut r = Reach::Bounded { lo: d.lo, loads: d.loads, derefs: [None; MAX_DEREFS] };
                    r.shift(lo, exact);
                    match r {
                        Reach::Bounded { lo: l, loads: l2, .. } => {
                            ext.lowest = ext.lowest.min(l);
                            // A second-level load could read another
                            // spilled frame pointer: not followed.
                            if l2.is_some_and(|(a, b)| fps.iter().any(|&(s2, _)| hit(a, b, s2))) {
                                ext.unknown = true;
                            }
                        }
                        Reach::Unknown => ext.unknown = true,
                    }
                } else if hit(d.at, d.at, s) {
                    ext.unknown = true;
                }
            }
        }
    }
    if ext.lowest < -512 {
        return Err(Error::invalid_input("stack access below the 512-byte frame"));
    }
    Ok(ext)
}

/// Whether call `i` receives a function reference in an operand other than
/// `cbi` (a second callback the helper's model does not cover).
fn has_func_other(f: &Function<'_>, i: InsnId, cbi: usize, funcs: &IdxVec<'_, InsnId, bool>) -> Result<bool> {
    for (k, v) in f.operands(i).enumerate() {
        if k == cbi {
            continue;
        }
        if let Value::Insn(x) = v {
            if *funcs.at(x)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

// -------------------------------------------------------------- magnitude

/// An upper bound on the number of significant bits of each value
/// (`value < 2^bits` as an unsigned 64-bit number). A value with at most 63
/// bits is non-negative as a signed number.
#[derive(Debug)]
pub struct Magnitude<'h> {
    bits: IdxVec<'h, InsnId, u8>,
    /// Bound from [`iv_range`] for counted-loop phis (64 = none).
    iv: IdxVec<'h, InsnId, u8>,
}

impl<'h> Magnitude<'h> {
    pub fn compute(f: &Function<'h>, cfg: &Cfg<'h>, ctx: &Ctx<'_>) -> Result<Self> {
        let heap = f.heap();
        // Optimistic for phis: start at 0 and only grow; widen loops.
        let mut m = Magnitude {
            bits: IdxVec::filled(heap, f.insn_id_bound(), 0)?,
            iv: IdxVec::filled(heap, f.insn_id_bound(), 64)?,
        };
        let dom = DomTree::compute(f, cfg, ctx)?;
        for &b in cfg.rpo() {
            for i in f.iter_block(b) {
                if !matches!(f.insn(i)?.op, Op::Phi) {
                    break;
                }
                ctx.tick()?;
                if let Some((lo, hi)) = iv_range(f, &dom, i)? {
                    if lo >= 0 {
                        *m.iv.at_mut(i)? = (64 - (hi as u64).leading_zeros()) as u8;
                    }
                }
            }
        }
        let mut updates: IdxVec<'h, InsnId, u8> = IdxVec::filled(heap, f.insn_id_bound(), 0)?;
        let mut changed = true;
        while changed {
            changed = false;
            for &b in cfg.rpo() {
                for i in f.iter_block(b) {
                    ctx.tick()?;
                    let mut new = m.transfer(f, i)?;
                    let cur = *m.bits.at(i)?;
                    if new <= cur {
                        continue;
                    }
                    if matches!(f.insn(i)?.op, Op::Phi) {
                        let n = updates.at_mut(i)?;
                        *n = n.saturating_add(1);
                        if *n > WIDEN_AFTER {
                            new = 64;
                        }
                    }
                    *m.bits.at_mut(i)? = new;
                    changed = true;
                }
            }
        }
        Ok(m)
    }

    pub fn bits(&self, v: Value) -> u8 {
        match v {
            Value::Const(c) => (64 - c.leading_zeros()) as u8,
            Value::Insn(i) => self.bits.get(i).copied().unwrap_or(64),
            _ => 64,
        }
    }

    pub fn non_negative(&self, v: Value) -> bool {
        self.bits(v) <= 63
    }

    fn transfer(&self, f: &Function<'_>, i: InsnId) -> Result<u8> {
        let d = f.insn(i)?;
        let b = |k: usize| f.operand(i, k).map(|v| self.bits(v));
        let shift_amount = |k: usize| f.operand(i, k).ok().and_then(Value::as_const);
        Ok(match d.op {
            Op::Bin { op, w } => {
                let (x, y) = (b(0)?, b(1)?);
                let r: u32 = match op {
                    BinOp::And => x.min(y) as u32,
                    BinOp::Or | BinOp::Xor => x.max(y) as u32,
                    BinOp::Add => x.max(y) as u32 + 1,
                    BinOp::Mul => x as u32 + y as u32,
                    BinOp::UDiv => x as u32,
                    // x % 0 = x (RFC 9669): the divisor only bounds the result when it is a nonzero constant.
                    BinOp::UMod => match shift_amount(1) {
                        Some(c) if c != 0 => x.min(y) as u32,
                        _ => x as u32,
                    },
                    BinOp::Shl => match shift_amount(1) {
                        Some(s) => x as u32 + (s & (w.bits() as u64 - 1)) as u32,
                        None => 64,
                    },
                    BinOp::LShr => match shift_amount(1) {
                        Some(s) => (x as u32).saturating_sub((s & (w.bits() as u64 - 1)) as u32),
                        None => x as u32,
                    },
                    BinOp::AShr if x <= 63 && w == Width::W64 => x as u32,
                    _ => 64,
                };
                let cap = if w == Width::W32 { 32 } else { 64 };
                r.min(cap) as u8
            }
            Op::Neg { w: Width::W32 } => 32,
            Op::Ext { from, signed: false, w } => {
                let cap = if w == Width::W32 { 32 } else { 64 };
                b(0)?.min(from).min(cap)
            }
            Op::Ext { from, signed: true, w } => {
                let x = b(0)?;
                let cap = if w == Width::W32 { 32 } else { 64 };
                if x < from {
                    x
                } else {
                    cap
                }
            }
            Op::Bswap { bits, .. } => bits,
            Op::Load { size, signed: false, .. } if size.bytes() < 8 => (size.bits()) as u8,
            Op::Opaque(o) => {
                let raw = crate::bpf::BpfInsn::from_u64(o.raw);
                match raw.class() {
                    crate::bpf::class::LD => 32,
                    crate::bpf::class::STX if raw.size() == crate::bpf::size::W => 32,
                    _ => 64,
                }
            }
            Op::Phi => {
                let mut acc = 0u8;
                for (v, _) in f.phi_inputs(i) {
                    if v != Value::Undef && v != Value::Insn(i) {
                        acc = acc.max(self.bits(v));
                    }
                }
                acc.min(self.iv.get(i).copied().unwrap_or(64))
            }
            _ => 64,
        })
    }
}

/// Signed range of a counted-loop induction variable.
///
/// Recognizes `p = phi(c0, n)` in a block `h`, where `n = p + s` (64-bit,
/// `s` constant) and the back edge carrying `n` is reached only through
/// the "not equal" edge of a 64-bit `g == e` / `g != e` test, with `g`
/// being `p` or `n` and `e` constant. Within one iteration `p` is fixed,
/// so the tested `n` is the one that flows back. If `e - c0` is an exact
/// positive multiple `k` of `s` (as integers), `p` walks from `c0` toward
/// `e` without wrapping and stops at `e` (`g = p`, `k >= 0`) or one step
/// before it (`g = n`, `k >= 1`).
fn iv_range(f: &Function<'_>, dom: &DomTree<'_>, p: InsnId) -> Result<Option<(i64, i64)>> {
    let h = f.insn(p)?.block();
    let mut init = None;
    let mut back = None;
    let mut count = 0;
    for (v, from) in f.phi_inputs(p) {
        count += 1;
        match v {
            Value::Const(c) => init = Some(c as i64),
            Value::Insn(n) => back = Some((n, from)),
            _ => return Ok(None),
        }
    }
    let (Some(c0), Some((n, latch)), 2) = (init, back, count) else {
        return Ok(None);
    };
    let s = match f.op(n)? {
        Op::Bin { op: BinOp::Add, w: Width::W64 } => match (f.operand(n, 0)?, f.operand(n, 1)?) {
            (Value::Insn(x), Value::Const(c)) | (Value::Const(c), Value::Insn(x)) if x == p => c as i64,
            _ => return Ok(None),
        },
        Op::Bin { op: BinOp::Sub, w: Width::W64 } => match (f.operand(n, 0)?, f.operand(n, 1)?) {
            (Value::Insn(x), Value::Const(c)) if x == p => (c as i64).wrapping_neg(),
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    if s == 0 {
        return Ok(None);
    }
    // The guard edge `g -> q` must dominate the back edge: either it is the
    // back edge itself, or `q` is entered only from `g` and dominates the
    // latch. Candidates for `q` are the latch's dominators below `h`.
    let guard = |g: BlockId, q: BlockId| -> Result<Option<(InsnId, i64)>> {
        let Some(t) = f.terminator(g)? else { return Ok(None) };
        let Op::CondBr { cond, w: Width::W64, t: bt, f: bf } = f.op(t)? else {
            return Ok(None);
        };
        let ne = match cond {
            Cond::Eq => bf,
            Cond::Ne => bt,
            _ => return Ok(None),
        };
        if bt == bf || ne != q {
            return Ok(None);
        }
        Ok(match (f.operand(t, 0)?, f.operand(t, 1)?) {
            (Value::Insn(x), Value::Const(e)) | (Value::Const(e), Value::Insn(x)) if x == p || x == n => {
                Some((x, e as i64))
            }
            _ => None,
        })
    };
    let mut found = guard(latch, h)?;
    let mut q = latch;
    let mut steps = 0u32;
    while found.is_none() && q != h && steps < 256 {
        steps += 1;
        if let [g] = f.preds(q)? {
            found = guard(*g, q)?;
        }
        match dom.idom(q) {
            Some(d) if d != q => q = d,
            _ => break,
        }
    }
    let Some((x, e)) = found else { return Ok(None) };
    // Exact integer arithmetic without i128 (the kernel has no 128-bit
    // division): give up whenever an i64 step would overflow.
    let (k_min, last) = if x == p { (0, Some(e)) } else { (1, e.checked_sub(s)) };
    let (Some(last), Some(span)) = (last, e.checked_sub(c0)) else {
        return Ok(None);
    };
    match (span.checked_rem(s), span.checked_div(s)) {
        (Some(0), Some(k)) if k >= k_min => Ok(Some((c0.min(last), c0.max(last)))),
        _ => Ok(None),
    }
}

// ------------------------------------------------------------ value class

/// Coarse value classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Unseen,
    Scalar,
    Ctx,
    Stack,
    Map,
    MapValue,
    Mem,
    /// A pointer of unknown kind, or possibly a pointer.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassFact {
    pub class: Class,
    pub nullable: bool,
}

impl ClassFact {
    const UNSEEN: ClassFact = ClassFact {
        class: Class::Unseen,
        nullable: false,
    };
    const SCALAR: ClassFact = ClassFact {
        class: Class::Scalar,
        nullable: false,
    };
    fn ptr(class: Class) -> ClassFact {
        ClassFact {
            class,
            nullable: false,
        }
    }
    fn join(self, o: ClassFact) -> ClassFact {
        match (self.class, o.class) {
            (Class::Unseen, _) => o,
            (_, Class::Unseen) => self,
            (a, b) if a == b => ClassFact {
                class: a,
                nullable: self.nullable || o.nullable,
            },
            _ => ClassFact {
                class: Class::Unknown,
                nullable: true,
            },
        }
    }
    pub fn is_pointer(self) -> bool {
        !matches!(self.class, Class::Scalar | Class::Unseen)
    }
}

/// Value class of every instruction result. `ret_class` maps a call to its
/// return class (from the host facts).
#[derive(Debug)]
pub struct Classes<'h> {
    facts: IdxVec<'h, InsnId, ClassFact>,
    /// The function is a subprogram: its parameters are arbitrary values
    /// supplied by a caller, and none of them is known to be the context.
    sub: bool,
}

impl<'h> Classes<'h> {
    pub fn compute(
        f: &Function<'h>,
        cfg: &Cfg<'h>,
        ctx: &Ctx<'_>,
        ret_class: &dyn Fn(&Op) -> RetClass,
    ) -> Result<Self> {
        let mut c = Classes {
            facts: IdxVec::filled(f.heap(), f.insn_id_bound(), ClassFact::UNSEEN)?,
            sub: f.is_sub(),
        };
        let mut changed = true;
        while changed {
            changed = false;
            for &b in cfg.rpo() {
                for i in f.iter_block(b) {
                    ctx.tick()?;
                    let new = c.transfer(f, i, ret_class)?;
                    let cur = c.facts.at_mut(i)?;
                    if *cur != new {
                        *cur = new;
                        changed = true;
                    }
                }
            }
        }
        Ok(c)
    }

    pub fn of(&self, v: Value) -> ClassFact {
        match v {
            Value::Insn(i) => self.facts.get(i).copied().unwrap_or(ClassFact {
                class: Class::Unknown,
                nullable: true,
            }),
            Value::Param(1) if !self.sub => ClassFact::ptr(Class::Ctx),
            Value::Param(_) if self.sub => ClassFact {
                class: Class::Unknown,
                nullable: true,
            },
            Value::FramePtr => ClassFact::ptr(Class::Stack),
            _ => ClassFact::SCALAR,
        }
    }

    fn transfer(&self, f: &Function<'_>, i: InsnId, ret_class: &dyn Fn(&Op) -> RetClass) -> Result<ClassFact> {
        let d = f.insn(i)?;
        Ok(match d.op {
            Op::Bin { op, w } => {
                let x = self.of(f.operand(i, 0)?);
                let y = self.of(f.operand(i, 1)?);
                if x.class == Class::Unseen || y.class == Class::Unseen {
                    ClassFact::UNSEEN
                } else if w == Width::W32 {
                    ClassFact::SCALAR
                } else {
                    match (x.is_pointer(), y.is_pointer(), op) {
                        (false, false, _) => ClassFact::SCALAR,
                        (true, false, BinOp::Add | BinOp::Sub) => x,
                        (false, true, BinOp::Add) => y,
                        (true, true, BinOp::Sub) => ClassFact::SCALAR,
                        _ => ClassFact {
                            class: Class::Unknown,
                            nullable: true,
                        },
                    }
                }
            }
            Op::Neg { .. } | Op::Ext { .. } | Op::Bswap { .. } => ClassFact::SCALAR,
            Op::LdSym { kind, .. } => match kind {
                crate::ir::SymKind::MapFd | crate::ir::SymKind::MapIdx => ClassFact::ptr(Class::Map),
                crate::ir::SymKind::MapValueFd | crate::ir::SymKind::MapValueIdx => {
                    ClassFact::ptr(Class::MapValue)
                }
                _ => ClassFact {
                    class: Class::Unknown,
                    nullable: false,
                },
            },
            Op::SlotAddr { .. } => ClassFact::ptr(Class::Stack),
            // A load can yield a pointer (e.g. skb->data from the context).
            Op::Load { .. } | Op::SlotLoad { .. } | Op::Opaque(_) => ClassFact {
                class: Class::Unknown,
                nullable: true,
            },
            Op::Call { .. } | Op::Ecall { .. } => match ret_class(&d.op) {
                RetClass::Scalar => ClassFact::SCALAR,
                RetClass::MapValueOrNull => ClassFact {
                    class: Class::MapValue,
                    nullable: true,
                },
                RetClass::MemOrNull => ClassFact {
                    class: Class::Mem,
                    nullable: true,
                },
                RetClass::Ptr => ClassFact {
                    class: Class::Unknown,
                    nullable: true,
                },
                // r0 is undefined after the call, nothing reads it
                RetClass::Void => ClassFact::SCALAR,
            },
            Op::Phi => {
                let mut acc = ClassFact::UNSEEN;
                for (v, _) in f.phi_inputs(i) {
                    acc = acc.join(self.of(v));
                }
                acc
            }
            _ => ClassFact::SCALAR,
        })
    }
}

// ------------------------------------------------------ known zero-extend

/// Which values are known to have their upper 32 bits zero.
#[derive(Debug)]
pub struct UpperZero<'h> {
    facts: IdxVec<'h, InsnId, bool>,
}

impl<'h> UpperZero<'h> {
    pub fn compute(f: &Function<'h>, cfg: &Cfg<'h>, ctx: &Ctx<'_>) -> Result<Self> {
        // Optimistic for phis (start true), so loops of zero-extended values
        // are recognized; the iteration only ever lowers facts to false.
        let mut z = UpperZero {
            facts: IdxVec::filled(f.heap(), f.insn_id_bound(), true)?,
        };
        let mut changed = true;
        while changed {
            changed = false;
            for &b in cfg.rpo() {
                for i in f.iter_block(b) {
                    ctx.tick()?;
                    let new = z.transfer(f, i)?;
                    let cur = z.facts.at_mut(i)?;
                    if *cur && !new {
                        *cur = false;
                        changed = true;
                    }
                }
            }
        }
        Ok(z)
    }

    pub fn of(&self, v: Value) -> bool {
        match v {
            Value::Const(c) => c >> 32 == 0,
            Value::Insn(i) => self.facts.get(i).copied().unwrap_or(false),
            _ => false,
        }
    }

    fn transfer(&self, f: &Function<'_>, i: InsnId) -> Result<bool> {
        let d = f.insn(i)?;
        Ok(match d.op {
            Op::Bin { w: Width::W32, .. } | Op::Neg { w: Width::W32 } => true,
            Op::Ext { w: Width::W32, .. } => true,
            Op::Ext { signed: false, from, .. } => from <= 32,
            Op::Bswap { bits, .. } => bits <= 32,
            Op::Load { size, signed: false, .. } => size.bytes() <= 4,
            Op::Opaque(o) => {
                // LD_ABS/IND load at most 4 bytes; 32-bit atomics fetch a
                // zero-extended old value.
                let raw = crate::bpf::BpfInsn::from_u64(o.raw);
                match raw.class() {
                    crate::bpf::class::LD => raw.size() != crate::bpf::size::DW,
                    crate::bpf::class::STX => raw.size() == crate::bpf::size::W,
                    _ => false,
                }
            }
            Op::Phi => f.phi_inputs(i).all(|(v, _)| v == Value::Undef || self.of(v)),
            _ => false,
        })
    }
}

#[cfg(test)]
mod reach_tests {
    //! The in-place `Reach` operations (used where a copy would sit on the
    //! kernel stack) against the value operations they replace.
    use super::*;

    fn samples() -> std::vec::Vec<Reach> {
        let mut out = std::vec![Reach::Unknown, Reach::NONE];
        let offs = [i64::MIN, -(1 << 20) - 8, -(1 << 20), -512, -8, 0, 8, 4096, i64::MAX - 4, i64::MAX];
        let loads = [None, Some((-16, 8)), Some((0, i64::MAX)), Some((i64::MAX - 2, i64::MAX))];
        let mut k = 0usize;
        for &lo in &offs {
            for &l in &loads {
                let mut derefs = [None; MAX_DEREFS];
                for (j, d) in derefs.iter_mut().enumerate().take(k % (MAX_DEREFS + 1)) {
                    let at = offs[(k + j) % offs.len()];
                    *d = Some(Deref { at, lo: -8 * j as i64, loads: loads[(k + j) % loads.len()], unknown: j % 2 == 1 });
                }
                out.push(Reach::Bounded { lo: lo.min(0), loads: l, derefs });
                k += 1;
            }
        }
        out
    }

    #[test]
    fn in_place_operations_equal_the_value_operations() {
        let s = samples();
        let shifts = [i64::MIN, -(1 << 20), -520, -8, 0, 16, 1 << 20, i64::MAX];
        for a in &s {
            let mut f = *a;
            f.flatten();
            assert_eq!(f, a.flattened());
            for &lo in &shifts {
                for exact in [false, true] {
                    let mut x = *a;
                    x.shift(lo, exact);
                    assert_eq!(x, a.shifted(lo, exact), "shift {a:?} {lo} {exact}");
                }
            }
            for b in &s {
                let mut x = *a;
                x.join_in(b);
                assert_eq!(x, a.join(*b), "join {a:?} {b:?}");
                for &lo in &shifts[2..6] {
                    for flat in [false, true] {
                        let mut y = *a;
                        y.join_shifted(b, flat, lo, true);
                        let o = if flat { b.flattened() } else { *b };
                        assert_eq!(y, a.join(o.shifted(lo, true)), "join_shifted {a:?} {b:?} {lo} {flat}");
                    }
                }
            }
        }
    }
}
