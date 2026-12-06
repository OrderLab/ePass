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

fn form(f: &Function<'_>, v: Value, depth: u8) -> Result<Form> {
    let leaf = Form { leaf: v, w: 64, k: 0 };
    let Value::Insn(i) = v else { return Ok(leaf) };
    if depth == 0 {
        return Ok(leaf);
    }
    Ok(match f.op(i)? {
        Op::Ext { from: 32, signed: false, .. } => {
            let x = form(f, f.operand(i, 0)?, depth - 1)?;
            Form { leaf: x.leaf, w: 32, k: x.k & 0xffff_ffff }
        }
        Op::Bin { op: op @ (BinOp::Add | BinOp::Sub), w } => {
            let Some(c) = f.operand(i, 1)?.as_const() else { return Ok(leaf) };
            let c = if op == BinOp::Sub { c.wrapping_neg() } else { c };
            let x = form(f, f.operand(i, 0)?, depth - 1)?;
            match w {
                Width::W32 => Form { leaf: x.leaf, w: 32, k: x.k.wrapping_add(c) & 0xffff_ffff },
                Width::W64 if x.w == 64 => Form { leaf: x.leaf, w: 64, k: x.k.wrapping_add(c) },
                Width::W64 => leaf,
            }
        }
        _ => leaf,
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

fn emit(f: &mut Function<'_>, cx: &Cx<'_, '_>, op: Op, operands: &[Value]) -> Result<Value> {
    let id = f.insert(At::Before(cx.before), op, operands)?;
    f.set_origin(id, cx.origin)?;
    Ok(Value::Insn(id))
}

/// A value equal to `v` computed from a checked value, if one exists.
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

/// Rebuild `v` (a small tree of extensions and constant ALU ops) with some
/// subtree replaced by a value derived from a check.
fn rebuild(f: &mut Function<'_>, cx: &Cx<'_, '_>, v: Value, depth: u8) -> Result<Option<Value>> {
    if let Some(r) = from_check(f, cx, v)? {
        return Ok(Some(r));
    }
    let Value::Insn(i) = v else { return Ok(None) };
    if depth == 0 {
        return Ok(None);
    }
    match f.op(i)? {
        op @ Op::Ext { .. } | op @ Op::Neg { .. } => {
            let Some(x) = rebuild(f, cx, f.operand(i, 0)?, depth - 1)? else { return Ok(None) };
            Ok(Some(emit(f, cx, op, &[x])?))
        }
        op @ Op::Bin { op: BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Shl | BinOp::LShr | BinOp::AShr | BinOp::And | BinOp::Or | BinOp::Xor, .. } => {
            let (a, b) = (f.operand(i, 0)?, f.operand(i, 1)?);
            match (a.as_const(), b.as_const()) {
                (None, Some(_)) => {
                    let Some(x) = rebuild(f, cx, a, depth - 1)? else { return Ok(None) };
                    Ok(Some(emit(f, cx, op, &[x, b])?))
                }
                (Some(_), None) => {
                    let Some(x) = rebuild(f, cx, b, depth - 1)? else { return Ok(None) };
                    Ok(Some(emit(f, cx, op, &[a, x])?))
                }
                _ => Ok(None),
            }
        }
        _ => Ok(None),
    }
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
