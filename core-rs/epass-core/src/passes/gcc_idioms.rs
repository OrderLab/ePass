//! gcc idioms the verifier does not accept.
//!
//! `frame_align` (Canonicalize): gcc over-aligns a local by masking the frame
//! pointer, `p = (r10 + c) & -2^k`; the verifier forbids `&=` on a pointer
//! and the BPF frame is only 8-byte aligned anyway.
//!
//! The rewrite replaces `p` by the one address the original program can
//! compute when `r10` happens to be a multiple of `2^k`: `r10 + (c & -2^k)`.
//! That is a legal run of the original program, so the rewritten program
//! behaves as the original does on such a frame. Behaviour is identical for
//! every frame alignment exactly under this assumption: **the program does
//! not observe the absolute value of `p` or rely on an alignment above 8**
//! (no printing or comparing the address, no `p & (A-1)`, no stores of `p`).
//! The pass checks the first part: every use of `p` must be the base of a
//! load/store, a constant offset added to such a value, or a call argument;
//! anything else leaves the program untouched. A masked address is never
//! lower than `r10 + c - (2^k - 1)`, so the new address is inside the region
//! the compiler reserved.
//!
//! `ptr_bool` (Optimize): gcc computes `p != NULL` without a branch as
//! `(p | -p) >> 63`; the verifier rejects arithmetic on a pointer that has not
//! been null-checked (`sock_or_null`). The idiom is replaced by a branch on
//! `p == 0` that produces 1 or 0 through a phi. The value is identical for
//! every 64-bit `p`.

use crate::analysis::Cfg;
use crate::error::Result;
use crate::ir::func::At;
use crate::ir::{BinOp, Cond, Function, InsnId, Op, Size, Value, Width};
use crate::mem::FVec;
use crate::passes::util::{split_before, sweep_dead};
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const ALIGN: PassInfo = PassInfo {
    name: "frame_align",
    phase: Phase::Canonicalize,
    after: &[],
    before: &["stack_promote"],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run: run_align,
};

pub const BOOL: PassInfo = PassInfo {
    name: "ptr_bool",
    phase: Phase::Optimize,
    after: &["const_prop", "phi", "zext_elim"],
    before: &["dce"],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run: run_bool,
};

/// `Some(c)` if `v` is `r10 + c` built from constant adds.
fn frame_offset(f: &Function<'_>, v: Value, depth: u8) -> Result<Option<i64>> {
    match v {
        Value::FramePtr => Ok(Some(0)),
        Value::Insn(i) if depth > 0 => {
            let Op::Bin { op, w: Width::W64 } = f.op(i)? else { return Ok(None) };
            let (a, b) = (f.operand(i, 0)?, f.operand(i, 1)?);
            match (op, b.as_const()) {
                (BinOp::Add, Some(c)) => Ok(frame_offset(f, a, depth - 1)?.and_then(|x| x.checked_add(c as i64))),
                (BinOp::Sub, Some(c)) => Ok(frame_offset(f, a, depth - 1)?.and_then(|x| x.checked_sub(c as i64))),
                _ => Ok(None),
            }
        }
        _ => Ok(None),
    }
}

/// Every use of `def` only needs the address: memory base, constant offset
/// of such a value, or call argument (never the value itself). A spill to a
/// constant frame slot is followed to the loads of that slot.
fn address_only(f: &Function<'_>, def: InsnId, depth: u8) -> Result<bool> {
    for o in f.uses(def) {
        let user = f.opnd(o)?.user;
        let (_, k) = f.locate_opnd(o)?;
        let ok = match f.op(user)? {
            Op::Load { .. } => k == 0,
            Op::Store { size: Size::B8, off } if k == 1 => match frame_offset(f, f.operand(user, 0)?, 8)? {
                Some(c) if depth > 0 => reloads_address_only(f, c + i64::from(off), depth - 1)?,
                _ => false,
            },
            Op::Store { .. } => k == 0,
            Op::Call { .. } => true,
            Op::Bin { op: BinOp::Add | BinOp::Sub, w: Width::W64 } => {
                depth > 0 && f.operand(user, 1)?.as_const().is_some() && k == 0 && address_only(f, user, depth - 1)?
            }
            _ => false,
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

/// All 8-byte loads of the frame cell `lo` use their result only as an address.
fn reloads_address_only(f: &Function<'_>, lo: i64, depth: u8) -> Result<bool> {
    for b in f.blocks() {
        for i in f.iter_block(b) {
            let Op::Load { size, off, .. } = f.op(i)? else { continue };
            let Some(c) = frame_offset(f, f.operand(i, 0)?, 8)? else { continue };
            let at = c + i64::from(off);
            // any overlapping access that is not the whole cell: give up
            let overlaps = at < lo + 8 && lo < at + i64::from(size.bytes());
            if !overlaps {
                continue;
            }
            if at != lo || size != Size::B8 || !address_only(f, i, depth)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn run_align<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    let cfg = Cfg::compute(f, cx.ctx)?;
    let mut todo: FVec<'h, (InsnId, i64)> = FVec::new(f.heap());
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let Op::Bin { op: BinOp::And, w: Width::W64 } = f.op(i)? else { continue };
            let (a, m) = (f.operand(i, 0)?, f.operand(i, 1)?);
            let Some(m) = m.as_const() else { continue };
            let mask = m as i64;
            // -2^k with k >= 4 (over-alignment; alignments up to 8 are native)
            if mask >= -8 || mask.wrapping_neg() & (mask.wrapping_neg() - 1) != 0 {
                continue;
            }
            let Some(c) = frame_offset(f, a, 8)? else { continue };
            let d0 = c & mask;
            if d0 < -512 || !address_only(f, i, 6)? {
                continue;
            }
            todo.push((i, d0))?;
        }
    }
    for &(i, d0) in todo.iter() {
        let origin = f.insn(i)?.origin;
        let n = f.insert(At::Before(i), Op::Bin { op: BinOp::Add, w: Width::W64 }, &[Value::FramePtr, Value::Const(d0 as u64)])?;
        f.set_origin(n, origin)?;
        f.replace_all_uses(i, Value::Insn(n))?;
        let a = f.operand(i, 0)?;
        f.set_operand(i, 0, Value::Undef)?;
        f.remove(i)?;
        sweep_dead(f, a)?;
    }
    if !todo.is_empty() {
        crate::ctx_log!(cx.ctx, crate::Level::Info, "frame_align: {} masked frame addresses fixed\n", todo.len());
    }
    Ok(())
}

/// `x = (p | -p) >> 63`: the pointer `p`, if `v` has that shape.
fn bool_idiom(f: &Function<'_>, s: InsnId) -> Result<Option<Value>> {
    let Op::Bin { op: BinOp::LShr, w: Width::W64 } = f.op(s)? else { return Ok(None) };
    if f.operand(s, 1)?.as_const() != Some(63) {
        return Ok(None);
    }
    let Value::Insn(o) = f.operand(s, 0)? else { return Ok(None) };
    let Op::Bin { op: BinOp::Or, w: Width::W64 } = f.op(o)? else { return Ok(None) };
    let (a, b) = (f.operand(o, 0)?, f.operand(o, 1)?);
    let neg_of = |v: Value, p: Value| -> Result<bool> {
        let Value::Insn(n) = v else { return Ok(false) };
        Ok(matches!(f.op(n)?, Op::Neg { w: Width::W64 }) && f.operand(n, 0)? == p)
    };
    if neg_of(b, a)? {
        return Ok(Some(a));
    }
    if neg_of(a, b)? {
        return Ok(Some(b));
    }
    Ok(None)
}

fn run_bool<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    let cfg = Cfg::compute(f, cx.ctx)?;
    let mut todo: FVec<'h, (InsnId, Value)> = FVec::new(f.heap());
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if let Some(p) = bool_idiom(f, i)? {
                todo.push((i, p))?;
            }
        }
    }
    for &(s, p) in todo.iter() {
        if !f.is_insn(s) {
            continue;
        }
        let origin = f.insn(s)?.origin;
        let (head, tail) = split_before(f, s)?;
        let zero = f.add_block()?;
        let nonzero = f.add_block()?;
        let cb = f.insert(At::End(head), Op::CondBr { cond: Cond::Eq, w: Width::W64, t: zero, f: nonzero }, &[p, Value::Const(0)])?;
        f.set_origin(cb, origin)?;
        for b in [zero, nonzero] {
            let br = f.insert(At::End(b), Op::Br { target: tail }, &[])?;
            f.set_origin(br, origin)?;
        }
        let phi = f.insert_phi(tail, &[(Value::Const(0), zero), (Value::Const(1), nonzero)])?;
        f.set_origin(phi, origin)?;
        // the shift's old value is the phi's
        f.replace_all_uses(s, Value::Insn(phi))?;
        let (a, b) = (f.operand(s, 0)?, f.operand(s, 1)?);
        f.set_operand(s, 0, Value::Undef)?;
        f.set_operand(s, 1, Value::Undef)?;
        f.remove(s)?;
        sweep_dead(f, a)?;
        sweep_dead(f, b)?;
    }
    if !todo.is_empty() {
        crate::ctx_log!(cx.ctx, crate::Level::Info, "ptr_bool: {} (p | -p) >> 63 idioms rewritten\n", todo.len());
    }
    Ok(())
}
