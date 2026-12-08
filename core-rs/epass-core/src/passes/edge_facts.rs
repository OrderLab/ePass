//! Facts that a compiler used but the verifier cannot derive.
//!
//! `edge_eq` (Optimize): after `if x == C` (or the false edge of `x != C`)
//! every value computed purely from `x` is a known constant on that edge:
//! `w7 = w6; if w6 == 0 ...; r0 += r7` adds 0, `r7 = (s32)r0` after
//! `if w0 == 0` is 0. The verifier learns the equality for `x` itself (and for
//! 64-bit copies of it that share its scalar id) but not for a 32-bit copy,
//! an extension or a shifted copy made before the branch. The pass folds such
//! derived values to constants in the region dominated by the edge (a block
//! whose only predecessor is the compare). Only values the compare proves
//! exactly are folded: a 32-bit compare fixes the low 32 bits of `x`, so only
//! operations that read nothing else (32-bit ALU, extensions from at most 32
//! bits) are evaluated from it; `x` itself is never replaced (it may be a
//! pointer), except as the operand of an equality compare of the region
//! (`if p == x` becomes `if p == C`: gcc compares a pointer against a register
//! it knows to be 0, which the 6.12 verifier does not accept as a null check).
//!
//! `ctx_cse` (Optimize): two loads of the same context field. clang `-O0`
//! reads `ctx->data` again for every use; the verifier gives every load of a
//! packet pointer a fresh identity, so a bound check on the first pointer says
//! nothing about the second (`invalid access to packet, R2(id=0,off=23,r=0)`).
//! Identical context loads are merged into the dominating one when no helper
//! that can move packet data (`bpf_helper_changes_pkt_data`, tail calls, kfuncs,
//! opaque instructions) and no store through the context can execute between them.
//!
//! `ext_cse` (Optimize): `x << 32 >> 32` computed twice from the same `x`: the
//! compiler (clang -mcpu=v1/v2, which has no 32-bit jumps) bounds one copy and
//! uses the other. Extensions and constant shifts/masks with identical operands
//! are merged into the dominating one, so the checked value is the used value.
//! No instruction is added.

use crate::analysis::{Cfg, DomTree};
use crate::error::Result;
use crate::ir::{eval, BinOp, BlockId, Cond, Function, InsnId, Op, Value, Width};
use crate::mem::{FVec, IdxVec};
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const EDGE_EQ: PassInfo = PassInfo {
    name: "edge_eq",
    phase: Phase::Optimize,
    after: &["const_prop", "phi", "zext_elim"],
    before: &["dce"],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run: run_edge_eq,
};

pub const EXT_CSE: PassInfo = PassInfo {
    name: "ext_cse",
    phase: Phase::Optimize,
    after: &["const_prop", "phi", "zext_elim"],
    before: &["dce"],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run: run_ext_cse,
};

pub const CTX_CSE: PassInfo = PassInfo {
    name: "ctx_cse",
    phase: Phase::Optimize,
    after: &["const_prop", "phi", "zext_elim"],
    before: &["dce"],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run: run_ctx_cse,
};

/// How much of `x` the compare proved.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Known {
    Low32,
    Full,
}

/// Maximum number of derived values folded per fact.
const MAX_DERIVED: usize = 64;
/// Maximum number of sibling uses `ext_cse` inspects per instruction (keeps the pass linear).
const MAX_SIBLINGS: usize = 32;
/// Maximum number of loads `ctx_cse` checks against clobbers per function.
const MAX_CLOBBER_CHECKS: usize = 256;

struct Fact {
    x: Value,
    kind: Known,
    c: u64,
    /// The compare's block and the block entered through the proving edge.
    from: BlockId,
    target: BlockId,
    /// The target has the compare as its only predecessor: everything it
    /// dominates is covered. Otherwise only the phi inputs of the edge itself.
    single: bool,
}

impl Fact {
    /// Whether the use `o` (operand slot of `user`) happens under the fact.
    fn covers(&self, f: &Function<'_>, dom: &DomTree<'_>, o: crate::ir::OpndId, user: InsnId) -> Result<bool> {
        if matches!(f.op(user)?, Op::Phi) {
            let Some(pb) = f.opnd(o)?.block else { return Ok(false) };
            if f.insn(user)?.block() == self.target && pb == self.from {
                return Ok(true);
            }
            return Ok(self.single && dom.dominates(self.target, pb));
        }
        Ok(self.single && dom.dominates(self.target, f.insn(user)?.block()))
    }
}

fn collect_facts<'h>(f: &Function<'h>, cfg: &Cfg<'h>, cx: &PassCx<'_, 'h>) -> Result<FVec<'h, Fact>> {
    let mut out = FVec::new(f.heap());
    for &b in cfg.rpo() {
        cx.ctx.tick()?;
        let Some(t) = f.terminator(b)? else { continue };
        let Op::CondBr { cond, w, t: bt, f: bf } = f.op(t)? else { continue };
        let target = match cond {
            Cond::Eq => bt,
            Cond::Ne => bf,
            _ => continue,
        };
        if bt == bf {
            continue;
        }
        let single = f.preds(target)?.len() == 1;
        let (a, c) = (f.operand(t, 0)?, f.operand(t, 1)?);
        let (x, k) = match (a, c) {
            (x, Value::Const(k)) if !matches!(x, Value::Const(_)) => (x, k),
            (Value::Const(k), x) if !matches!(x, Value::Const(_)) => (x, k),
            _ => continue,
        };
        if !matches!(x, Value::Insn(_)) {
            continue;
        }
        let (kind, c) = match w {
            Width::W32 => (Known::Low32, k & 0xffff_ffff),
            Width::W64 => (Known::Full, k),
        };
        out.push(Fact { x, kind, c, from: b, target, single })?;
    }
    Ok(out)
}

/// The value of `v` under the fact, if the fact determines it.
fn known(derived: &FVec<'_, (InsnId, u64)>, fact: &Fact, v: Value) -> Option<(u64, Known)> {
    if v == fact.x {
        return Some((fact.c, fact.kind));
    }
    match v {
        Value::Const(c) => Some((c, Known::Full)),
        Value::Insn(i) => derived.iter().find(|(d, _)| *d == i).map(|(_, c)| (*c, Known::Full)),
        _ => None,
    }
}

/// Fold the instruction `u` if the fact determines it.
fn fold(f: &Function<'_>, derived: &FVec<'_, (InsnId, u64)>, fact: &Fact, u: InsnId, big_endian: bool) -> Result<Option<u64>> {
    let kv = |k: usize| -> Result<Option<(u64, Known)>> { Ok(known(derived, fact, f.operand(u, k)?)) };
    let low = |x: Option<(u64, Known)>| x.map(|(c, _)| c);
    let full = |x: Option<(u64, Known)>| x.and_then(|(c, k)| (k == Known::Full).then_some(c));
    Ok(match f.op(u)? {
        Op::Ext { from, signed, w } => {
            let a = kv(0)?;
            if from <= 32 {
                low(a).map(|c| eval::ext(from, signed, w, c))
            } else {
                full(a).map(|c| eval::ext(from, signed, w, c))
            }
        }
        Op::Neg { w } => match w {
            Width::W32 => low(kv(0)?).map(|c| eval::neg(w, c)),
            Width::W64 => full(kv(0)?).map(|c| eval::neg(w, c)),
        },
        Op::Bin { op, w } => {
            let (a, b) = (kv(0)?, kv(1)?);
            match w {
                Width::W32 => match (low(a), low(b)) {
                    (Some(x), Some(y)) => Some(eval::bin(op, w, x, y)),
                    _ => None,
                },
                Width::W64 => match (full(a), full(b)) {
                    (Some(x), Some(y)) => Some(eval::bin(op, w, x, y)),
                    _ => None,
                },
            }
        }
        Op::Bswap { bits, kind } => {
            let a = kv(0)?;
            if bits <= 32 {
                low(a).map(|c| eval::bswap(bits, kind, big_endian, c))
            } else {
                full(a).map(|c| eval::bswap(bits, kind, big_endian, c))
            }
        }
        _ => None,
    })
}

/// A use that may take a constant instead of a computed scalar (not a memory
/// base, not an opaque instruction).
fn const_ok(f: &Function<'_>, user: InsnId, k: usize) -> Result<bool> {
    Ok(match f.op(user)? {
        Op::Load { .. } | Op::Opaque(_) | Op::Ecall { .. } => false,
        Op::Store { .. } => k == 1,
        _ => true,
    })
}

fn run_edge_eq<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    let mut any = false;
    let cfg = Cfg::compute(f, cx.ctx)?;
    let dom = DomTree::compute(f, &cfg, cx.ctx)?;
    let facts = collect_facts(f, &cfg, cx)?;
    for fact in facts.iter() {
        cx.ctx.tick()?;
        // 1. derived values, by forward closure over the users
        let mut derived: FVec<'h, (InsnId, u64)> = FVec::new(f.heap());
        let mut work: FVec<'h, Value> = FVec::new(f.heap());
        work.push(fact.x)?;
        while let Some(src) = work.pop() {
            let (Value::Insn(_) | Value::Param(_)) = src else { continue };
            let users = collect_users(f, src)?;
            for &u in users.iter() {
                if derived.len() >= MAX_DERIVED || derived.iter().any(|(d, _)| *d == u) {
                    continue;
                }
                if let Some(v) = fold(f, &derived, fact, u, cx.opts.big_endian)? {
                    derived.push((u, v))?;
                    work.push(Value::Insn(u))?;
                }
            }
        }
        // 2. replace the uses inside the region
        for &(y, v) in derived.iter() {
            if !f.is_insn(y) {
                continue;
            }
            let mut uses: FVec<'h, (InsnId, usize)> = FVec::new(f.heap());
            for o in f.uses(y) {
                let (user, k) = f.locate_opnd(o)?;
                let inside = fact.covers(f, &dom, o, user)?;
                if inside && const_ok(f, user, k)? {
                    uses.push((user, k))?;
                }
            }
            for &(user, k) in uses.iter() {
                f.set_operand(user, k, Value::Const(v))?;
                any = true;
            }
        }
        // 3. `x` itself, as the operand of an equality compare: `if p == rX`
        //    where rX is `x`, known to be `c` on this edge. The compare then
        //    carries the constant (`if p == 0`), which Linux 6.12 needs to
        //    treat it as a null check (it only does for the immediate form).
        //    Only the compare operand changes; every other use of `x` stays,
        //    and the result is exact whatever `x` is: on the edge `x == c`.
        if fact.kind == Known::Full {
            if let Value::Insn(xi) = fact.x {
                let mut uses: FVec<'h, (InsnId, usize)> = FVec::new(f.heap());
                for o in f.uses(xi) {
                    let (user, k) = f.locate_opnd(o)?;
                    if matches!(f.op(user)?, Op::CondBr { cond: Cond::Eq | Cond::Ne, .. })
                        && !matches!(f.operand(user, 1 - k)?, Value::Const(_))
                        && fact.covers(f, &dom, o, user)?
                    {
                        uses.push((user, k))?;
                    }
                }
                for &(user, k) in uses.iter() {
                    f.set_operand(user, k, Value::Const(fact.c))?;
                    any = true;
                }
            }
        }
    }
    if any {
        for _ in 0..4 {
            let a = crate::passes::phi::run_on(f, cx)?;
            let b = crate::passes::const_prop::run_on(f, cx)?;
            if !a && !b {
                break;
            }
        }
        crate::ctx_log!(cx.ctx, crate::Level::Info, "edge_eq: derived values folded on equality edges\n");
    }
    Ok(())
}

/// Distinct instructions using `v`.
fn collect_users<'h>(f: &Function<'h>, v: Value) -> Result<FVec<'h, InsnId>> {
    let mut out: FVec<'h, InsnId> = FVec::new(f.heap());
    match v {
        Value::Insn(i) => {
            for o in f.uses(i) {
                out.push_unique(f.opnd(o)?.user)?;
            }
        }
        Value::Param(_) => {
            // parameters have no use list; scan the function once per fact
            for b in f.blocks() {
                for i in f.iter_block(b) {
                    if f.operands(i).any(|x| x == v) {
                        out.push_unique(i)?;
                    }
                }
            }
        }
        _ => {}
    }
    Ok(out)
}

// ------------------------------------------------------------------ ext_cse

/// Whether the instruction is a pure extension / constant shift / constant mask.
fn cse_key(f: &Function<'_>, i: InsnId) -> Result<Option<(Op, Value, Option<u64>)>> {
    let op = f.op(i)?;
    Ok(match op {
        Op::Ext { .. } => Some((op, f.operand(i, 0)?, None)),
        Op::Bin { op: BinOp::Shl | BinOp::LShr | BinOp::AShr | BinOp::And, .. } => {
            let a = f.operand(i, 0)?;
            f.operand(i, 1)?.as_const().map(|c| (op, a, Some(c)))
        }
        _ => None,
    })
}

fn run_ext_cse<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    let cfg = Cfg::compute(f, cx.ctx)?;
    let dom = DomTree::compute(f, &cfg, cx.ctx)?;
    // position of every instruction inside its block (program order)
    let mut pos: IdxVec<'h, InsnId, u32> = IdxVec::filled(f.heap(), f.insn_id_bound(), 0)?;
    for &b in cfg.rpo() {
        for (n, i) in f.iter_block(b).enumerate() {
            *pos.at_mut(i)? = n as u32;
        }
    }
    let mut merged = 0usize;
    for &b in cfg.rpo() {
        for z in f.block_insns(b)?.iter().copied() {
            cx.ctx.tick()?;
            if !f.is_insn(z) {
                continue;
            }
            let Some(kz) = cse_key(f, z)? else { continue };
            let Value::Insn(a) = kz.1 else { continue };
            // siblings: other instructions using the same first operand
            let mut best: Option<InsnId> = None;
            for o in f.uses(a).take(MAX_SIBLINGS) {
                let y = f.opnd(o)?.user;
                if y == z || !f.is_insn(y) {
                    continue;
                }
                if cse_key(f, y)? != Some(kz) {
                    continue;
                }
                let (by, bz) = (f.insn(y)?.block(), f.insn(z)?.block());
                let before = if by == bz { pos.get(y) < pos.get(z) } else { dom.dominates(by, bz) };
                if before {
                    best = Some(y);
                    break;
                }
            }
            if let Some(y) = best {
                f.replace_all_uses(z, Value::Insn(y))?;
                merged += 1;
            }
        }
    }
    if merged > 0 {
        crate::passes::dce::run_on(f, cx)?;
        crate::ctx_log!(cx.ctx, crate::Level::Info, "ext_cse: {} duplicate extensions/shifts merged\n", merged);
    }
    Ok(())
}

// ------------------------------------------------------------------ ctx_cse

/// Helpers that can move or invalidate packet data (`bpf_helper_changes_pkt_data`).
const PKT_CHANGING: [i32; 23] = [9, 10, 11, 12, 13, 18, 19, 31, 38, 39, 43, 44, 50, 54, 63, 65, 73, 74, 75, 76, 90, 91, 143];

/// `ctx` itself or the context plus a constant.
fn ctx_derived(f: &Function<'_>, v: Value, depth: u8) -> Result<bool> {
    match v {
        Value::Param(1) => Ok(true),
        Value::Insn(_) if depth > 0 => match const_offset_base(f, v)? {
            Some(base) => ctx_derived(f, base, depth - 1),
            None => Ok(false),
        },
        _ => Ok(false),
    }
}

/// `a` if the instruction `v` is the 64-bit `a + c` or `a - c` with a
/// constant `c` (examined out of line: [`ctx_derived`] recurses).
#[inline(never)]
fn const_offset_base(f: &Function<'_>, v: Value) -> Result<Option<Value>> {
    let Value::Insn(i) = v else { return Ok(None) };
    let Op::Bin { op: BinOp::Add | BinOp::Sub, w: Width::W64 } = f.op(i)? else { return Ok(None) };
    if f.operand(i, 1)?.as_const().is_none() {
        return Ok(None);
    }
    Ok(Some(f.operand(i, 0)?))
}

/// An instruction that may move packet data or write the context.
fn is_clobber(f: &Function<'_>, i: InsnId) -> Result<bool> {
    Ok(match f.op(i)? {
        Op::Call { callee: crate::ir::Callee::Helper(id), .. } => PKT_CHANGING.contains(&id),
        Op::Call { .. } | Op::Opaque(_) | Op::Ecall { .. } => true,
        Op::Store { .. } => ctx_derived(f, f.operand(i, 0)?, 4)?,
        _ => false,
    })
}

/// Whether some clobber can execute on a path from `y` to `z` (`y` dominates `z`).
fn clobber_between<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, y: InsnId, z: InsnId) -> Result<bool> {
    let (by, bz) = (f.insn(y)?.block(), f.insn(z)?.block());
    if by == bz {
        let mut seen = false;
        for i in f.iter_block(by) {
            if i == z {
                break;
            }
            if seen && is_clobber(f, i)? {
                return Ok(true);
            }
            if i == y {
                seen = true;
            }
        }
        return Ok(false);
    }
    let heap = f.heap();
    let nb = f.block_id_bound();
    // forward from the successors of by, never re-entering by
    let mut fwd: IdxVec<'h, BlockId, bool> = IdxVec::filled(heap, nb, false)?;
    let mut work: FVec<'h, BlockId> = FVec::new(heap);
    for &s in f.successors(by)?.as_slice() {
        if s != by && !*fwd.at(s)? {
            *fwd.at_mut(s)? = true;
            work.push(s)?;
        }
    }
    while let Some(b) = work.pop() {
        cx.ctx.tick()?;
        for &s in f.successors(b)?.as_slice() {
            if s != by && !*fwd.at(s)? {
                *fwd.at_mut(s)? = true;
                work.push(s)?;
            }
        }
    }
    // backward from bz
    let mut bwd: IdxVec<'h, BlockId, bool> = IdxVec::filled(heap, nb, false)?;
    *bwd.at_mut(bz)? = true;
    work.push(bz)?;
    while let Some(b) = work.pop() {
        cx.ctx.tick()?;
        for &p in f.preds(b)? {
            if !*bwd.at(p)? {
                *bwd.at_mut(p)? = true;
                work.push(p)?;
            }
        }
    }
    // bz is in a cycle avoiding by: a clobber after z reaches z again
    let mut bz_cycle = false;
    for &s in f.successors(bz)?.as_slice() {
        if *bwd.at(s)? && *fwd.at(s)? && s != by {
            bz_cycle = true;
        }
    }
    for b in f.blocks() {
        if b == by {
            let mut seen = false;
            for i in f.iter_block(by) {
                if seen && is_clobber(f, i)? {
                    return Ok(true);
                }
                if i == y {
                    seen = true;
                }
            }
        } else if b == bz {
            if !*fwd.at(b)? {
                continue;
            }
            for i in f.iter_block(b) {
                if i == z && !bz_cycle {
                    break;
                }
                if is_clobber(f, i)? {
                    return Ok(true);
                }
            }
        } else if *fwd.at(b)? && *bwd.at(b)? {
            for i in f.iter_block(b) {
                if is_clobber(f, i)? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn run_ctx_cse<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    let cfg = Cfg::compute(f, cx.ctx)?;
    // (key, load) of every context load, in reverse postorder; whether anything can clobber
    let mut loads: FVec<'h, (u32, InsnId)> = FVec::new(f.heap());
    let mut clobbers = false;
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if let Op::Load { size, signed, off } = f.op(i)? {
                if f.operand(i, 0)? == Value::Param(1) {
                    let key = ((off as u16 as u32) << 8) | (size.bytes() << 1) | u32::from(signed);
                    loads.push((key, i))?;
                }
            }
            clobbers |= is_clobber(f, i)?;
        }
    }
    // group by key, keeping the program order inside a group
    let mut order: FVec<'h, (u32, u32, InsnId)> = FVec::new(f.heap());
    for (n, &(k, i)) in loads.iter().enumerate() {
        order.push((k, n as u32, i))?;
    }
    crate::mem::heap_sort_by_key(order.as_mut_slice(), |e| (e.0, e.1));
    let dom = DomTree::compute(f, &cfg, cx.ctx)?;
    let mut merged = 0usize;
    let mut checks = 0usize;
    let mut start = 0usize;
    while start < order.len() {
        let key = order.get(start).map_or(0, |e| e.0);
        let mut end = start;
        while order.get(end).is_some_and(|e| e.0 == key) {
            end += 1;
        }
        // loads of this group that survive (candidates to merge later ones into)
        let mut keep: FVec<'h, InsnId> = FVec::new(f.heap());
        for k in start..end {
            cx.ctx.tick()?;
            let z = order.get(k).map(|e| e.2).ok_or(crate::error::Error::internal("ctx_cse"))?;
            let bz = f.insn(z)?.block();
            let mut target = None;
            for &y in keep.iter().take(64) {
                let by = f.insn(y)?.block();
                let before = if by == bz {
                    // y precedes z in program order within the group (same block)
                    true
                } else {
                    dom.dominates(by, bz)
                };
                if !before {
                    continue;
                }
                if clobbers {
                    if checks >= MAX_CLOBBER_CHECKS {
                        continue;
                    }
                    checks += 1;
                    if clobber_between(f, cx, y, z)? {
                        continue;
                    }
                }
                target = Some(y);
                break;
            }
            match target {
                Some(y) => {
                    f.replace_all_uses(z, Value::Insn(y))?;
                    f.remove(z)?;
                    merged += 1;
                }
                None => keep.push(z)?,
            }
        }
        start = end;
    }
    if merged > 0 {
        crate::ctx_log!(cx.ctx, crate::Level::Info, "ctx_cse: {} repeated context loads merged\n", merged);
    }
    Ok(())
}
