//! `remat` (Optimize): recompute a value the verifier cannot bound from a
//! value it can, at zero runtime cost.
//!
//! The verifier tracks ranges per register. clang often computes the value
//! it later uses (an index, a scaled offset, a length) *before* the bounds
//! check, or checks a different but equivalent value (the low 32 bits, `x-1`
//! for the range `1..=N`). On the checked path the use then still carries the
//! unbounded range. `remat` re-derives the use from the checked value, right
//! before the use, with exactly the same arithmetic:
//!
//! * the same SSA value, or its low 32 bits, when a dominating branch compared
//!   it (`w1 = w0` after `if w0 > 31`);
//! * the checked value plus a constant (`x = (x-1)+1` after `if (x-1) > 30`);
//! * followed by the original scale/shift/and chain on top.
//!
//! The new instructions replace the old ones (which `dce` then deletes), so
//! the program does not grow and nothing executes that did not execute before:
//! the pass is semantics-preserving. It does not need to know the range; if the
//! recomputed value is still not accepted, the verifier says so and the repair
//! loop escalates to `clamp`.
//!
//! Directive: `remat(AT:OPND;...)`, with AT the original bytecode index the
//! verifier rejected and OPND the IR operand (of the instruction generated
//! from it) holding the pointer (`base + scalar`) or the scalar itself. In a
//! program with subprograms AT is applied only in the function whose slot range
//! contains it, and is an error if it names no instruction there (as `clamp`).

use crate::analysis::{Cfg, Classes, DomTree};
use crate::error::{Error, Result};
use crate::facts::RetClass;
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Callee, Cond, Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::passes::util::{has_ptr_base, items, parse_u64, resolve_directive};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "remat",
    phase: Phase::Optimize,
    after: &["const_prop", "phi", "zext_elim"],
    before: &["dce"],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args,
    run,
};

fn parse(item: &str) -> Result<(u32, usize)> {
    let bad = || Error::invalid_input("remat: bad directive");
    let mut it = item.split(':');
    let at = it.next().and_then(parse_u64).and_then(|v| u32::try_from(v).ok()).ok_or_else(bad)?;
    let opnd = it.next().and_then(parse_u64).and_then(|v| usize::try_from(v).ok()).ok_or_else(bad)?;
    if it.next().is_some() {
        return Err(bad());
    }
    Ok((at, opnd))
}

fn check_args(arg: Option<&str>) -> Result<()> {
    for it in items(arg) {
        parse(it)?;
    }
    Ok(())
}

/// A value seen as `leaf + k` (`w == 64`) or `zext32(low32(leaf) + k)`
/// (`w == 32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Form {
    leaf: Value,
    w: u8,
    k: u64,
}

/// One level of [`form`]: the operand it continues with and how the
/// result is built from that operand's form.
#[derive(Clone, Copy)]
enum FormStep {
    Ext32,
    Add(Width, u64),
}

/// The largest `depth` of [`form`] (its callers use 8).
const FORM_DEPTH: u8 = 8;

/// `v` as `leaf + k` in `w` bits, through at most `depth` (at most
/// [`FORM_DEPTH`]) zero extensions and constant adds. The recursion (the
/// form of the operand, then this instruction's step on it; the plain leaf
/// where a step does not apply) runs on a fixed array of the steps, not on
/// the kernel stack.
fn form(f: &Function<'_>, v: Value, depth: u8) -> Result<Form> {
    if depth > FORM_DEPTH {
        return Err(Error::internal("remat: form depth too large"));
    }
    let mut steps = [(Value::Undef, FormStep::Ext32); FORM_DEPTH as usize];
    let mut n = 0usize;
    let (mut cur, mut d) = (v, depth);
    while matches!(cur, Value::Insn(_)) && d > 0 {
        let Some((inner, step)) = form_step(f, cur)? else { break };
        *steps.get_mut(n).ok_or(Error::internal("remat: form steps"))? = (cur, step);
        n += 1;
        cur = inner;
        d -= 1;
    }
    let mut x = Form { leaf: cur, w: 64, k: 0 };
    for &(node, step) in steps.get(..n).unwrap_or(&[]).iter().rev() {
        let leaf = Form { leaf: node, w: 64, k: 0 };
        x = match step {
            FormStep::Ext32 => Form { leaf: x.leaf, w: 32, k: x.k & 0xffff_ffff },
            FormStep::Add(Width::W32, c) => Form { leaf: x.leaf, w: 32, k: x.k.wrapping_add(c) & 0xffff_ffff },
            FormStep::Add(Width::W64, c) if x.w == 64 => Form { leaf: x.leaf, w: 64, k: x.k.wrapping_add(c) },
            FormStep::Add(Width::W64, _) => leaf,
        };
    }
    Ok(x)
}

/// The operand of the instruction `v` that [`form`] continues with, if `v`
/// is a 32-bit zero extension or an add/sub of a constant.
#[inline(never)]
fn form_step(f: &Function<'_>, v: Value) -> Result<Option<(Value, FormStep)>> {
    let Value::Insn(i) = v else { return Ok(None) };
    Ok(match f.op(i)? {
        Op::Ext { from: 32, signed: false, .. } => Some((f.operand(i, 0)?, FormStep::Ext32)),
        Op::Bin { op: op @ (BinOp::Add | BinOp::Sub), w } => {
            let Some(c) = f.operand(i, 1)?.as_const() else { return Ok(None) };
            let c = if op == BinOp::Sub { c.wrapping_neg() } else { c };
            Some((f.operand(i, 0)?, FormStep::Add(w, c)))
        }
        _ => None,
    })
}

/// A compare of `a` against a constant on a path that dominates the site.
#[derive(Clone, Copy, Debug)]
struct Check {
    a: Value,
    w: Width,
}

fn collect_checks<'h>(f: &Function<'h>, dom: &DomTree<'h>, site: BlockId) -> Result<FVec<'h, Check>> {
    let mut out = FVec::new(f.heap());
    let mut b = site;
    for _ in 0..64 {
        let Some(d) = dom.idom(b) else { break };
        if d == b {
            break;
        }
        if let Some(t) = f.terminator(d)? {
            if let Op::CondBr { cond, w, t: bt, f: bf } = f.op(t)? {
                // The edge toward `site` must be reached only through `d`.
                let toward = |s: BlockId| -> Result<bool> {
                    Ok(dom.dominates(s, site) && f.preds(s)?.len() == 1)
                };
                let one_way = bt != bf && (toward(bt)? != toward(bf)?);
                if one_way && cond != Cond::Set {
                    let (x, y) = (f.operand(t, 0)?, f.operand(t, 1)?);
                    match (x, y) {
                        (a, Value::Const(_)) if !matches!(a, Value::Const(_)) => out.push(Check { a, w })?,
                        (Value::Const(_), a) if !matches!(a, Value::Const(_)) => out.push(Check { a, w })?,
                        _ => {}
                    }
                }
            }
        }
        b = d;
    }
    Ok(out)
}

struct Cx<'a, 'h> {
    checks: &'a FVec<'h, Check>,
    before: InsnId,
    origin: Option<u32>,
}

#[inline(never)]
fn emit(f: &mut Function<'_>, cx: &Cx<'_, '_>, op: Op, operands: &[Value]) -> Result<Value> {
    let id = f.insert(At::Before(cx.before), op, operands)?;
    f.set_origin(id, cx.origin)?;
    Ok(Value::Insn(id))
}

/// A value equal to `v` computed from a checked value, if one exists. Out
/// of line: [`rebuild`] recurses, and this frame need not repeat.
#[inline(never)]
fn from_check(f: &mut Function<'_>, cx: &Cx<'_, '_>, v: Value) -> Result<Option<Value>> {
    let fv = form(f, v, 8)?;
    for c in cx.checks.iter() {
        if c.a == v {
            // The value itself was compared: it is its own checked source.
            // The caller recomputes whatever was derived from it earlier.
            return Ok(Some(v));
        }
        let fa = form(f, c.a, 8)?;
        if fa.leaf != fv.leaf {
            continue;
        }
        match (c.w, fv.w) {
            (Width::W32, 32) => {
                // The compare constrained the low 32 bits of `a`.
                let delta = fv.k.wrapping_sub(fa.k) & 0xffff_ffff;
                let r = if delta == 0 && fa.w == 32 {
                    c.a
                } else if delta == 0 {
                    emit(f, cx, Op::Ext { from: 32, signed: false, w: Width::W64 }, &[c.a])?
                } else {
                    emit(f, cx, Op::Bin { op: BinOp::Add, w: Width::W32 }, &[c.a, Value::Const(delta)])?
                };
                return Ok(Some(r));
            }
            (Width::W64, w) if w == fa.w => {
                let delta = fv.k.wrapping_sub(fa.k) & if w == 32 { 0xffff_ffff } else { u64::MAX };
                let r = if delta == 0 {
                    c.a
                } else {
                    let ww = if w == 32 { Width::W32 } else { Width::W64 };
                    emit(f, cx, Op::Bin { op: BinOp::Add, w: ww }, &[c.a, Value::Const(delta)])?
                };
                return Ok(Some(r));
            }
            _ => {}
        }
    }
    Ok(None)
}

/// The largest `depth` of [`rebuild`] (its caller uses 6).
const REBUILD_DEPTH: u8 = 6;

/// One level of [`rebuild`]: the instruction to emit again around the
/// rebuilt operand (alone, as the first, or as the second operand).
#[derive(Clone, Copy)]
enum RebuildStep {
    Unary(Op),
    First(Op, Value),
    Second(Op, Value),
}

/// Rebuild `v` (a small tree of extensions and constant ALU ops) with some
/// subtree replaced by a value derived from a check.
///
/// The recursion (a value from a check; else, through at most `depth`
/// levels, this instruction emitted again around its rebuilt non-constant
/// operand) runs on a fixed array of the steps, not on the kernel stack:
/// the steps are found top-down and emitted bottom-up, as the recursion
/// emits them. `depth` is at most [`REBUILD_DEPTH`].
fn rebuild(f: &mut Function<'_>, cx: &Cx<'_, '_>, v: Value, depth: u8) -> Result<Option<Value>> {
    if depth > REBUILD_DEPTH {
        return Err(Error::internal("remat: rebuild depth too large"));
    }
    let mut steps = [RebuildStep::Unary(Op::Phi); REBUILD_DEPTH as usize];
    let mut n = 0usize;
    let (mut cur, mut d) = (v, depth);
    let mut x = loop {
        if let Some(r) = from_check(f, cx, cur)? {
            break r;
        }
        if !matches!(cur, Value::Insn(_)) || d == 0 {
            return Ok(None);
        }
        let Some((next, step)) = rebuild_step(f, cur)? else { return Ok(None) };
        *steps.get_mut(n).ok_or(Error::internal("remat: rebuild steps"))? = step;
        n += 1;
        cur = next;
        d -= 1;
    };
    for &step in steps.get(..n).unwrap_or(&[]).iter().rev() {
        x = match step {
            RebuildStep::Unary(op) => emit(f, cx, op, &[x])?,
            RebuildStep::First(op, b) => emit(f, cx, op, &[x, b])?,
            RebuildStep::Second(op, a) => emit(f, cx, op, &[a, x])?,
        };
    }
    Ok(Some(x))
}

/// The operand of the instruction `v` that [`rebuild`] continues with, and
/// how `v` is emitted again around it; `None` if `v` cannot be rebuilt.
#[inline(never)]
fn rebuild_step(f: &Function<'_>, v: Value) -> Result<Option<(Value, RebuildStep)>> {
    let Value::Insn(i) = v else { return Ok(None) };
    Ok(match f.op(i)? {
        op @ Op::Ext { .. } | op @ Op::Neg { .. } => Some((f.operand(i, 0)?, RebuildStep::Unary(op))),
        op @ Op::Bin { op: BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl | BinOp::LShr | BinOp::AShr | BinOp::And | BinOp::Or | BinOp::Xor, .. } => {
            let (a, b) = (f.operand(i, 0)?, f.operand(i, 1)?);
            match (a.as_const(), b.as_const()) {
                (None, Some(_)) => Some((a, RebuildStep::First(op, b))),
                (Some(_), None) => Some((b, RebuildStep::Second(op, a))),
                _ => None,
            }
        }
        _ => None,
    })
}

fn try_remat<'h>(f: &mut Function<'h>, cx_: &PassCx<'_, 'h>, user: InsnId, k: usize) -> Result<bool> {
    let s = f.operand(user, k)?;
    if !matches!(s, Value::Insn(_)) {
        return Ok(false);
    }
    let site = f.insn(user)?.block();
    let cfg = Cfg::compute(f, cx_.ctx)?;
    let dom = DomTree::compute(f, &cfg, cx_.ctx)?;
    let checks = collect_checks(f, &dom, site)?;
    if checks.is_empty() {
        return Ok(false);
    }
    let origin = f.insn(user)?.origin;
    let cx = Cx { checks: &checks, before: user, origin };
    match rebuild(f, &cx, s, 6)? {
        Some(n) if n != s => {
            f.set_operand(user, k, n)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    for item in items(arg) {
        cx.ctx.tick()?;
        let (at, opnd) = parse(item)?;
        // `at` is an index of the original program (see `clamp`): applied only in the function whose
        // slot range contains it, an error if it names nothing there.
        let fi = match resolve_directive(f, cx.opts, at, opnd + 1, "remat: directive names no instruction") {
            Ok(Some(fi)) => fi,
            Ok(None) => continue,
            Err(e) => {
                crate::ctx_log!(cx.ctx, crate::Level::Error, "remat: no instruction for bytecode index {} (`{}`)\n", at, item);
                return Err(e);
            }
        };
        // The scalar sites: variable adds in a pointer chain, or the operand.
        let cfg = Cfg::compute(f, cx.ctx)?;
        let ret = |op: &Op| match op {
            Op::Call { callee: Callee::Helper(id), .. } => cx.facts.helper(*id).map_or(RetClass::Scalar, |s| s.ret),
            _ => RetClass::Scalar,
        };
        let classes = Classes::compute(f, &cfg, cx.ctx, &ret)?;
        let mut sites: FVec<'h, (InsnId, usize)> = FVec::new(f.heap());
        let mut cur = f.operand(fi, opnd)?;
        let mut is_ptr = false;
        for _ in 0..32 {
            let Value::Insn(i) = cur else { break };
            let Op::Bin { op: BinOp::Add, w: Width::W64 } = f.op(i)? else { break };
            let (a, b) = (f.operand(i, 0)?, f.operand(i, 1)?);
            let (pa, pb) = (has_ptr_base(f, &classes, a, 16)?, has_ptr_base(f, &classes, b, 16)?);
            if pa && !pb && b.as_const().is_none() {
                sites.push((i, 1))?;
                cur = a;
                is_ptr = true;
            } else if pb && !pa && a.as_const().is_none() {
                sites.push((i, 0))?;
                cur = b;
                is_ptr = true;
            } else if pa && b.as_const().is_some() {
                cur = a;
            } else {
                break;
            }
        }
        if !is_ptr {
            sites.push((fi, opnd))?;
        }
        let mut changed = false;
        for &(u, k) in sites.iter() {
            changed |= try_remat(f, cx, u, k)?;
        }
        if !changed {
            crate::ctx_log!(cx.ctx, crate::Level::Info, "remat: nothing to recompute for bytecode index {}\n", at);
        }
    }
    Ok(())
}
