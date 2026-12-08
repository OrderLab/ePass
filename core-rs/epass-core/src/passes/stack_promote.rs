//! `stack_promote` (Canonicalize): keep values that the program parks in
//! stack slots in SSA values.
//!
//! Compilers that do not run mem2reg (clang `-O0`, gcc's partial fills of
//! spilled values) route constants and checked values through frame slots:
//! `*(u32 *)(r10 - 4) = 4; r1 = *(s32 *)(r10 - 4)`. The verifier tracks a
//! 4-byte immediate store followed by a signed 4-byte reload as an unbounded
//! scalar, and a copy of a checked value reloaded from memory as a fresh value.
//! This pass forwards the stored value to the loads (a small SSA construction
//! over the dominator tree, pruned by liveness) and deletes the memory
//! traffic, so `const_prop`, `phi` and `zext_elim` see the real dataflow.
//!
//! What is promoted. A *region* is a set of overlapping constant-offset
//! accesses `[r10 + c, +size)`. It is promoted only if
//!
//! * no pointer into it escapes (frame addresses that reach a call argument
//!   are assigned the bytes the callee may touch: from the helper's size
//!   argument when it is a constant, else everything above the pointer; a
//!   frame address handed to a local call, a callback-taking helper or a call
//!   that also receives a function reference exposes the whole frame: unlike
//!   `analysis::frame_extent_with`, this pass does not use the frame-reach
//!   summaries of the callees);
//! * every store has the same offset and size `W`, at least one exists, and
//!   every load starts at that offset with size `<= W` (a narrower load is the
//!   zero or sign extension of the low bytes, little-endian only);
//! * the function never stores a frame address to memory, never computes a
//!   frame address with a variable offset or in 32-bit arithmetic, and never
//!   passes one to an opaque instruction (the whole function is left alone
//!   in those cases).
//!
//! A load that no store reaches reads uninitialised stack in the original; it
//! gets the value `0` (any value is a valid refinement of an unspecified one,
//! and `0` keeps the verifier from seeing an uninitialised register).
//!
//! The pass never changes control flow and adds no memory operations.

use crate::analysis::facts::{call_runs_code, func_values};
use crate::analysis::{Cfg, DomTree};
use crate::error::{Error, Result};
use crate::ir::cleanup::remove_unreachable;
use crate::ir::func::At;
use crate::ir::{eval, BinOp, BlockId, Callee, Function, InsnId, Op, Size, Value, Width};
use crate::mem::{BitSet, FVec, Idx, IdxVec};
use crate::passes::helper_args::arg_kinds;
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "stack_promote",
    phase: Phase::Canonicalize,
    after: &[],
    before: &[],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run,
};

/// BPF frame size in bytes.
const FRAME: i64 = 512;
const NONE: u32 = u32::MAX;

/// Frame-pointer provenance of an SSA value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fp {
    /// Not computed yet (bottom).
    Unseen,
    Plain,
    /// Exactly `r10 + c`.
    Exact(i64),
    /// May be derived from `r10` at an unknown offset.
    Unknown,
}

impl Fp {
    fn join(self, o: Fp) -> Fp {
        match (self, o) {
            (Fp::Unseen, x) | (x, Fp::Unseen) => x,
            (Fp::Plain, Fp::Plain) => Fp::Plain,
            (Fp::Exact(a), Fp::Exact(b)) if a == b => Fp::Exact(a),
            _ => Fp::Unknown,
        }
    }
}

fn fp_of(t: &IdxVec<'_, InsnId, Fp>, v: Value) -> Fp {
    match v {
        Value::FramePtr => Fp::Exact(0),
        Value::Insn(i) => t.get(i).copied().unwrap_or(Fp::Plain),
        _ => Fp::Plain,
    }
}

fn is_fp(x: Fp) -> bool {
    matches!(x, Fp::Exact(_) | Fp::Unknown)
}

/// Frame bytes that hold values: `(offset, join of the stored values' provenance)`,
/// sorted by offset. A store whose value is derived from the frame pointer makes
/// every load of that cell derived too (flow-insensitively).
type Cells<'h> = FVec<'h, (i64, Fp)>;

fn cell_get(cells: &Cells<'_>, lo: i64) -> Fp {
    match cells.binary_search_by_key(&lo, |c| c.0) {
        Ok(k) => cells.get(k).map_or(Fp::Plain, |c| if c.1 == Fp::Unseen { Fp::Plain } else { c.1 }),
        Err(_) => Fp::Plain,
    }
}

fn cell_join(cells: &mut Cells<'_>, lo: i64, v: Fp) -> Result<()> {
    match cells.binary_search_by_key(&lo, |c| c.0) {
        Ok(k) => {
            if let Some(c) = cells.get_mut(k) {
                c.1 = c.1.join(v);
            }
            Ok(())
        }
        Err(k) => cells.insert(k, (lo, v)),
    }
}

fn transfer(f: &Function<'_>, t: &IdxVec<'_, InsnId, Fp>, cells: &Cells<'_>, i: InsnId) -> Result<Fp> {
    let op = f.op(i)?;
    Ok(match op {
        Op::Load { off, .. } => match fp_of(t, f.operand(i, 0)?) {
            Fp::Exact(x) => cell_get(cells, x.saturating_add(i64::from(off))),
            Fp::Unknown => Fp::Unknown,
            _ => Fp::Plain,
        },
        Op::Phi => {
            let mut acc = Fp::Unseen;
            for (v, _) in f.phi_inputs(i) {
                if v != Value::Undef {
                    acc = acc.join(fp_of(t, v));
                }
            }
            if acc == Fp::Unseen {
                Fp::Plain
            } else {
                acc
            }
        }
        Op::Bin { op: bop @ (BinOp::Add | BinOp::Sub), w: Width::W64 } => {
            let (a, b) = (f.operand(i, 0)?, f.operand(i, 1)?);
            match (fp_of(t, a), fp_of(t, b)) {
                (Fp::Plain, Fp::Plain) => Fp::Plain,
                (Fp::Exact(x), Fp::Plain) => match b.as_const() {
                    Some(c) => {
                        let c = c as i64;
                        let r = if bop == BinOp::Add { x.checked_add(c) } else { x.checked_sub(c) };
                        r.map_or(Fp::Unknown, Fp::Exact)
                    }
                    None => Fp::Unknown,
                },
                (Fp::Plain, Fp::Exact(x)) if bop == BinOp::Add => match a.as_const() {
                    Some(c) => (c as i64).checked_add(x).map_or(Fp::Unknown, Fp::Exact),
                    None => Fp::Unknown,
                },
                // a difference of two frame addresses is a scalar (as in `analysis::Provenance`)
                (x, y) if bop == BinOp::Sub && is_fp(x) && is_fp(y) => Fp::Plain,
                _ => Fp::Unknown,
            }
        }
        Op::Bin { .. } | Op::Neg { .. } | Op::Ext { .. } | Op::Bswap { .. } => {
            let mut any = false;
            for v in f.operands(i) {
                any |= is_fp(fp_of(t, v));
            }
            if any {
                Fp::Unknown
            } else {
                Fp::Plain
            }
        }
        _ => Fp::Plain,
    })
}

/// What a callee may do through a pointer passed as argument `arg`: how many
/// bytes above it (`None` = unbounded, to the frame top) and whether it may
/// write them (read-only observers cannot change a slot, so loads can still be
/// forwarded; only the stores have to stay).
///
/// The argument kinds come from the helper prototypes (`helper_args`): a memory
/// pointer is followed by its size argument; `ARG_PTR_TO_LONG/INT/DYNPTR` have
/// fixed sizes; map keys and values are as large as the map says (unknown here).
/// Kfuncs and unknown helpers may write everything above the pointer.
fn call_reach(callee: Callee, arg: usize, args: &[Value]) -> (Option<i64>, bool) {
    let Callee::Helper(id) = callee else { return (None, true) };
    let kinds = arg_kinds(id);
    let sized = |writes: bool| {
        if kinds.get(arg + 1) == Some(&b'S') {
            match args.get(arg + 1) {
                Some(Value::Const(n)) if *n <= FRAME as u64 => (Some(*n as i64), writes),
                _ => (None, writes),
            }
        } else {
            (None, writes)
        }
    };
    match kinds.get(arg).copied() {
        Some(b'M') => sized(true),
        Some(b'R') => sized(false),
        Some(b'K' | b'V') => (None, false),
        Some(b'L') => (Some(8), true),
        Some(b'I') => (Some(4), true),
        Some(b'D') => (Some(16), true),
        _ => (None, true),
    }
}

/// One constant-offset access.
#[derive(Clone, Copy, Debug)]
struct Acc {
    insn: InsnId,
    lo: i64,
    size: Size,
    store: bool,
    /// The stored value is a frame address (it is tracked through the slot).
    ptr: bool,
}

fn bail(cx: &PassCx<'_, '_>, why: &str) -> Result<bool> {
    crate::ctx_log!(cx.ctx, crate::Level::Info, "stack_promote: skipped: {}\n", why);
    Ok(false)
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    if cx.opts.big_endian {
        return Ok(());
    }
    // A second round sees the call sizes and pointers the first one folded.
    for _ in 0..2 {
        if !run_once(f, cx)? {
            break;
        }
        crate::passes::const_prop::run_on(f, cx)?;
        crate::passes::phi::run_on(f, cx)?;
    }
    Ok(())
}

/// One promotion round; returns whether the function changed.
fn run_once<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>) -> Result<bool> {
    let heap = f.heap();
    remove_unreachable(f, cx.ctx)?;
    let cfg = Cfg::compute(f, cx.ctx)?;

    // ---- 1. frame-pointer provenance, through the slots that hold pointers ----
    let mut fp: IdxVec<'h, InsnId, Fp> = IdxVec::filled(heap, f.insn_id_bound(), Fp::Unseen)?;
    let mut cells: Cells<'h> = FVec::new(heap);
    let mut rounds = 0;
    loop {
        let mut sweeps = 0;
        loop {
            let mut changed = false;
            for &b in cfg.rpo() {
                for i in f.iter_block(b) {
                    cx.ctx.tick()?;
                    let n = transfer(f, &fp, &cells, i)?;
                    let cur = fp.at_mut(i)?;
                    if *cur != n {
                        *cur = n;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
            sweeps += 1;
            if sweeps > 32 {
                return bail(cx, "provenance sweeps did not converge");
            }
        }
        let mut next: Cells<'h> = FVec::new(heap);
        for &b in cfg.rpo() {
            for i in f.iter_block(b) {
                if let Op::Store { off, .. } = f.op(i)? {
                    if let Fp::Exact(x) = fp_of(&fp, f.operand(i, 0)?) {
                        cell_join(&mut next, x.saturating_add(i64::from(off)), fp_of(&fp, f.operand(i, 1)?))?;
                    }
                }
            }
        }
        if next.as_slice() == cells.as_slice() {
            break;
        }
        cells = next;
        rounds += 1;
        if rounds > 16 {
            return bail(cx, "provenance rounds did not converge");
        }
    }

    // ---- 2. accesses and escapes ----
    let funcs = func_values(f, cx.ctx)?;
    let mut accs: FVec<'h, Acc> = FVec::new(heap);
    let mut esc = BitSet::new(heap, FRAME as usize)?;
    let mut esc_ro = BitSet::new(heap, FRAME as usize)?;
    let mark = |esc: &mut BitSet<'h>, lo: i64, hi: i64| -> Result<()> {
        let (lo, hi) = (lo.max(-FRAME), hi.min(0));
        let mut k = lo;
        while k < hi {
            esc.insert((k + FRAME) as usize)?;
            k += 1;
        }
        Ok(())
    };
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            match f.op(i)? {
                Op::Load { size, off, .. } => match fp_of(&fp, f.operand(i, 0)?) {
                    Fp::Exact(x) => accs.push(Acc { insn: i, lo: x + i64::from(off), size, store: false, ptr: false })?,
                    Fp::Unknown => return bail(cx, "load through a frame address of unknown offset"),
                    _ => {}
                },
                Op::Store { size, off } => {
                    let v = fp_of(&fp, f.operand(i, 1)?);
                    match fp_of(&fp, f.operand(i, 0)?) {
                        Fp::Exact(x) => {
                            if v == Fp::Unknown {
                                return bail(cx, "unknown-provenance value stored into the frame");
                            }
                            accs.push(Acc {
                                insn: i,
                                lo: x + i64::from(off),
                                size,
                                store: true,
                                ptr: matches!(v, Fp::Exact(_)),
                            })?
                        }
                        Fp::Unknown => return bail(cx, "store through a frame address of unknown offset"),
                        // a frame address stored into other memory is lost to the analysis
                        _ if is_fp(v) => return bail(cx, "frame address stored to non-frame memory"),
                        _ => {}
                    }
                }
                Op::Call { callee, .. } => {
                    let n = f.operand_count(i)?;
                    let mut args: [Value; 5] = [Value::Undef; 5];
                    for (k, a) in args.iter_mut().enumerate().take(n.min(5)) {
                        *a = f.operand(i, k)?;
                    }
                    // Code of the program itself (a local call, a callback a
                    // helper invokes, a call that also gets a function
                    // reference) may access the frame below the pointer it
                    // was given; this pass does not consult the frame-reach
                    // summaries, so such a pointer exposes the whole frame.
                    let runs_code = call_runs_code(f, i, callee, &funcs)?;
                    for k in 0..n.min(5) {
                        match fp_of(&fp, args.get(k).copied().unwrap_or(Value::Undef)) {
                            Fp::Exact(_) if runs_code => mark(&mut esc, -FRAME, 0)?,
                            Fp::Exact(x) => {
                                let (reach, writes) = call_reach(callee, k, &args);
                                let hi = reach.map_or(0, |n| x.saturating_add(n));
                                mark(if writes { &mut esc } else { &mut esc_ro }, x, hi)?;
                            }
                            Fp::Unknown => return bail(cx, "call argument with unknown frame offset"),
                            _ => {}
                        }
                    }
                }
                Op::Opaque(_) | Op::Ret | Op::Ecall { .. } => {
                    for v in f.operands(i) {
                        if is_fp(fp_of(&fp, v)) {
                            return bail(cx, "frame address used by an opaque instruction/ret");
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if accs.is_empty() {
        return bail(cx, "no frame accesses");
    }

    // ---- 3. regions ----
    crate::mem::heap_sort_by_key(accs.as_mut_slice(), |a| (a.lo, a.insn.to_u32()));
    let mut regions: FVec<'h, bool> = FVec::new(heap);
    // region index of every access instruction
    let mut region_of: IdxVec<'h, InsnId, u32> = IdxVec::filled(heap, f.insn_id_bound(), NONE)?;
    {
        let s = accs.as_slice();
        let mut k = 0;
        while k < s.len() {
            cx.ctx.tick()?;
            let first = s.get(k).ok_or(Error::internal("stack_promote: region"))?;
            let rlo = first.lo;
            let mut rhi = first.lo + i64::from(first.size.bytes());
            let mut e = k + 1;
            while let Some(a) = s.get(e) {
                if a.lo >= rhi {
                    break;
                }
                rhi = rhi.max(a.lo + i64::from(a.size.bytes()));
                e += 1;
            }
            // judge [k, e)
            let group = s.get(k..e).unwrap_or(&[]);
            let mut ok = rlo >= -FRAME && rhi <= 0;
            let mut store_shape: Option<(i64, Size)> = None;
            for a in group {
                if a.store {
                    match store_shape {
                        None => store_shape = Some((a.lo, a.size)),
                        Some((l, sz)) if l == a.lo && sz == a.size => {}
                        Some(_) => ok = false,
                    }
                }
            }
            let has_ptr_store = group.iter().any(|a| a.store && a.ptr);
            if store_shape.is_none() && has_ptr_store {
                return bail(cx, "pointer stored into a region that is not promotable (no store shape)");
            }
            if let Some((l, w)) = store_shape {
                for a in group {
                    if !a.store && (a.lo != l || a.size.bytes() > w.bytes()) {
                        ok = false;
                    }
                }
                let mut keep = false;
                if ok {
                    let (mut hit, mut seen) = (false, false);
                    let mut b = rlo;
                    while b < rhi {
                        hit |= esc.contains((b + FRAME) as usize);
                        seen |= esc_ro.contains((b + FRAME) as usize);
                        b += 1;
                    }
                    ok = !hit;
                    keep = seen;
                }
                if ok {
                    let id = regions.len() as u32;
                    regions.push(keep)?;
                    for a in group {
                        *region_of.at_mut(a.insn)? = id;
                    }
                } else if has_ptr_store {
                    // a frame address would stay in memory that other code can reach
                    crate::ctx_log!(cx.ctx, crate::Level::Info, "stack_promote: pointer slot [{}, {}) not promotable\n", rlo, rhi);
                    return bail(cx, "pointer stored into a non-promotable region");
                }
            }
            k = e;
        }
    }
    let nreg = regions.len();
    if nreg == 0 {
        return bail(cx, "no promotable region");
    }

    // ---- 4. liveness of every region at block boundaries ----
    let nb = f.block_id_bound();
    let mut ue: IdxVec<'h, BlockId, BitSet<'h>> = IdxVec::new(heap);
    let mut def: IdxVec<'h, BlockId, BitSet<'h>> = IdxVec::new(heap);
    let mut live_in: IdxVec<'h, BlockId, BitSet<'h>> = IdxVec::new(heap);
    for _ in 0..nb {
        ue.push(BitSet::new(heap, nreg)?)?;
        def.push(BitSet::new(heap, nreg)?)?;
        live_in.push(BitSet::new(heap, nreg)?)?;
    }
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let r = *region_of.at(i)?;
            if r == NONE {
                continue;
            }
            if matches!(f.op(i)?, Op::Store { .. }) {
                def.at_mut(b)?.insert(r as usize)?;
            } else if !def.at(b)?.contains(r as usize) {
                ue.at_mut(b)?.insert(r as usize)?;
            }
        }
        let li = live_in.at_mut(b)?;
        li.copy_from(ue.at(b)?)?;
    }
    let mut changed = true;
    while changed {
        changed = false;
        for &b in cfg.rpo().iter().rev() {
            cx.ctx.tick()?;
            let mut out: FVec<'h, u32> = FVec::new(heap);
            for &s in f.successors(b)?.as_slice() {
                for r in live_in.at(s)?.iter() {
                    out.push(r as u32)?;
                }
            }
            for &r in out.iter() {
                if !def.at(b)?.contains(r as usize) && live_in.at_mut(b)?.insert(r as usize)? {
                    changed = true;
                }
            }
        }
    }

    // ---- 5. phi placement (iterated dominance frontier, pruned) ----
    let dom = DomTree::compute(f, &cfg, cx.ctx)?;
    let mut df: IdxVec<'h, BlockId, FVec<'h, BlockId>> = IdxVec::new(heap);
    for _ in 0..nb {
        df.push(FVec::new(heap))?;
    }
    for &b in cfg.rpo() {
        let preds = f.preds(b)?;
        if preds.len() < 2 {
            continue;
        }
        let idom = dom.idom(b).ok_or(Error::internal("stack_promote: idom"))?;
        for &p in preds {
            if !cfg.is_reachable(p) {
                continue;
            }
            let mut runner = p;
            while runner != idom {
                cx.ctx.tick()?;
                df.at_mut(runner)?.push_unique(b)?;
                if runner == f.entry() {
                    return Err(Error::internal("stack_promote: dominance frontier walk"));
                }
                runner = dom.idom(runner).ok_or(Error::internal("stack_promote: idom"))?;
            }
        }
    }
    // phis[block] = list of (region, phi)
    let mut phis: IdxVec<'h, BlockId, FVec<'h, (u32, InsnId)>> = IdxVec::new(heap);
    for _ in 0..nb {
        phis.push(FVec::new(heap))?;
    }
    let mut placed: IdxVec<'h, BlockId, bool> = IdxVec::filled(heap, nb, false)?;
    let mut queued: IdxVec<'h, BlockId, bool> = IdxVec::filled(heap, nb, false)?;
    for r in 0..nreg {
        for b in f.blocks() {
            *placed.at_mut(b)? = false;
            *queued.at_mut(b)? = false;
        }
        let mut wl: FVec<'h, BlockId> = FVec::new(heap);
        for &b in cfg.rpo() {
            if def.at(b)?.contains(r) {
                wl.push(b)?;
                *queued.at_mut(b)? = true;
            }
        }
        while let Some(x) = wl.pop() {
            cx.ctx.tick()?;
            let frontier = df.at(x)?.try_clone()?;
            for &y in frontier.iter() {
                if *placed.at(y)? || !live_in.at(y)?.contains(r) {
                    continue;
                }
                *placed.at_mut(y)? = true;
                let mut inputs: FVec<'h, (Value, BlockId)> = FVec::new(heap);
                for &p in f.preds(y)? {
                    inputs.push((Value::Const(0), p))?;
                }
                let phi = f.insert_phi(y, inputs.as_slice())?;
                f.set_origin(phi, f.block(y)?.origin)?;
                phis.at_mut(y)?.push((r as u32, phi))?;
                if !*queued.at(y)? {
                    *queued.at_mut(y)? = true;
                    wl.push(y)?;
                }
            }
        }
    }

    // ---- 6. renaming over the dominator tree ----
    let mut kids: IdxVec<'h, BlockId, FVec<'h, BlockId>> = IdxVec::new(heap);
    for _ in 0..nb {
        kids.push(FVec::new(heap))?;
    }
    for &b in cfg.rpo().iter().skip(1) {
        let d = dom.idom(b).ok_or(Error::internal("stack_promote: idom"))?;
        kids.at_mut(d)?.push(b)?;
    }
    let mut stacks: FVec<'h, FVec<'h, Value>> = FVec::new(heap);
    for _ in 0..nreg {
        stacks.push(FVec::new(heap))?;
    }
    // undo log: region whose stack got a push in the current block chain
    let mut undo: FVec<'h, u32> = FVec::new(heap);
    // (block, entered, undo length at entry)
    let mut walk: FVec<'h, (BlockId, bool, u32)> = FVec::new(heap);
    walk.push((f.entry(), false, 0))?;
    let mut dead: FVec<'h, InsnId> = FVec::new(heap);
    while let Some(&(b, entered, mark_at)) = walk.last() {
        cx.ctx.tick()?;
        if entered {
            walk.pop();
            while undo.len() as u32 > mark_at {
                if let Some(r) = undo.pop() {
                    stacks.get_mut(r as usize).ok_or(Error::internal("stack_promote: stack"))?.pop();
                }
            }
            continue;
        }
        if let Some(top) = walk.last_mut() {
            *top = (b, true, undo.len() as u32);
        }
        for &(r, phi) in phis.at(b)?.iter() {
            stacks.get_mut(r as usize).ok_or(Error::internal("stack_promote: stack"))?.push(Value::Insn(phi))?;
            undo.push(r)?;
        }
        for i in f.block_insns(b)?.iter().copied() {
            let r = region_of.get(i).copied().unwrap_or(NONE);
            if r == NONE {
                continue;
            }
            let cur = stacks
                .get(r as usize)
                .ok_or(Error::internal("stack_promote: stack"))?
                .last()
                .copied()
                .unwrap_or(Value::Const(0));
            match f.op(i)? {
                Op::Load { size, signed, .. } => {
                    let v = if size == Size::B8 {
                        cur
                    } else {
                        match cur {
                            Value::Const(c) => Value::Const(eval::ext(size.bits() as u8, signed, Width::W64, c)),
                            _ => {
                                let e = f.insert(
                                    At::Before(i),
                                    Op::Ext { from: size.bits() as u8, signed, w: Width::W64 },
                                    &[cur],
                                )?;
                                let (o, h) = (f.insn(i)?.origin, f.insn(i)?.hint);
                                f.set_origin(e, o)?;
                                f.set_hint(e, h)?;
                                Value::Insn(e)
                            }
                        }
                    };
                    f.replace_all_uses(i, v)?;
                    dead.push(i)?;
                }
                Op::Store { .. } => {
                    let v = f.operand(i, 1)?;
                    stacks.get_mut(r as usize).ok_or(Error::internal("stack_promote: stack"))?.push(v)?;
                    undo.push(r)?;
                    // a callee that only reads the slot still needs the store
                    if !regions.get(r as usize).copied().unwrap_or(false) {
                        dead.push(i)?;
                    }
                }
                _ => {}
            }
        }
        for &s in f.successors(b)?.as_slice() {
            for &(r, phi) in phis.at(s)?.iter() {
                let v = stacks
                    .get(r as usize)
                    .ok_or(Error::internal("stack_promote: stack"))?
                    .last()
                    .copied()
                    .unwrap_or(Value::Const(0));
                let mut idx = None;
                for (j, o) in f.operand_ids(phi)?.enumerate() {
                    if f.opnd(o)?.block == Some(b) {
                        idx = Some(j);
                        break;
                    }
                }
                let j = idx.ok_or(Error::internal("stack_promote: phi edge"))?;
                f.set_operand(phi, j, v)?;
            }
        }
        for &c in kids.at(b)?.iter().rev() {
            walk.push((c, false, 0))?;
        }
    }
    for &i in dead.iter() {
        f.remove(i)?;
    }
    if dead.is_empty() {
        return Ok(false);
    }
    ctx_note(cx, nreg, dead.len());
    Ok(true)
}

fn ctx_note(cx: &PassCx<'_, '_>, regions: usize, accesses: usize) {
    crate::ctx_log!(
        cx.ctx,
        crate::Level::Info,
        "stack_promote: {} slots promoted, {} loads/stores removed\n",
        regions,
        accesses
    );
}
