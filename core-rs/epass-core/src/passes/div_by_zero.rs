//! `div_by_zero` (Instrument, default off): a division by zero stops the
//! program.
//!
//! BPF defines division by zero (RFC 9669: `x / 0 = 0`, `x % 0 = x`), so the
//! verifier accepts a register divisor that may be zero and the program goes
//! on with a quotient of 0. A program whose author did not expect that
//! computes with a wrong value silently. This pass puts
//! `if divisor == 0 throw` in front of every unsigned and signed division
//! (`/`), and with `mod=1` also every modulo (`%`), comparing at the width of
//! the operation (a 32-bit division compares the low 32 bits only).
//!
//! Discharged statically (no check): a constant non-zero divisor, and a
//! divisor that a dominating branch already compared with 0 at the same or
//! a narrower width, when the division lies on the non-zero edge. A constant
//! zero divisor keeps its check (it always fires).
//!
//! Usage: `div_by_zero` or `div_by_zero(mod=1)`.

use crate::analysis::{Cfg, DomTree};
use crate::error::{Error, Result};
use crate::ir::{BinOp, BlockId, Builder, Cond, Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::passes::util::{parse_u64, split_before};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "div_by_zero",
    phase: Phase::Instrument,
    after: &[],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |arg| with_mod(arg).map(|_| ()),
    run,
};

fn with_mod(arg: Option<&str>) -> Result<bool> {
    let mut m = false;
    for item in arg.unwrap_or("").split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match item.split_once('=') {
            Some(("mod", v)) => {
                m = match parse_u64(v) {
                    Some(0) => false,
                    Some(1) => true,
                    _ => return Err(Error::invalid_input("div_by_zero: mod must be 0 or 1")),
                }
            }
            _ => return Err(Error::invalid_input("div_by_zero: unknown option")),
        }
    }
    Ok(m)
}

fn truncate(c: u64, w: Width) -> u64 {
    match w {
        Width::W32 => c & 0xffff_ffff,
        Width::W64 => c,
    }
}

/// A dominating branch proves `d != 0` (in at least the low `w` bits) on the
/// way to block `b`: some dominator `p` ends in `if d ==/!= 0` at width `w`
/// or narrower and the non-zero successor `s` dominates `b`, entered only from
/// `p`.
fn guarded(f: &Function<'_>, dom: &DomTree<'_>, b: BlockId, d: InsnId, w: Width) -> Result<bool> {
    let mut cur = Some(b);
    let mut steps = 0u32;
    while let Some(x) = cur {
        steps += 1;
        if steps > 4096 {
            break;
        }
        if let Some(t) = f.terminator(x)? {
            if let Op::CondBr { cond, w: bw, t: tb, f: fb } = f.op(t)? {
                let (a0, a1) = (f.operand(t, 0)?, f.operand(t, 1)?);
                let on_d = match (a0, a1) {
                    (Value::Insn(v), Value::Const(0)) | (Value::Const(0), Value::Insn(v)) => v == d,
                    _ => false,
                };
                // A 32-bit test on the low half also covers a 64-bit
                // division (low half non-zero => value non-zero); a 64-bit
                // test does not cover a 32-bit division.
                let width_ok = bw == Width::W32 || w == Width::W64;
                let nonzero = match cond {
                    Cond::Eq => Some(fb),
                    Cond::Ne => Some(tb),
                    _ => None,
                };
                if let (true, true, Some(s)) = (on_d, width_ok, nonzero) {
                    if tb != fb && f.preds(s)?.len() == 1 && dom.dominates(s, b) {
                        return Ok(true);
                    }
                }
            }
        }
        cur = dom.idom(x);
    }
    Ok(false)
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let modulo = with_mod(arg)?;
    let mut todo: FVec<'h, InsnId> = FVec::new(f.heap());
    let mut discharged = 0u32;
    {
        let cfg = Cfg::compute(f, cx.ctx)?;
        let dom = DomTree::compute(f, &cfg, cx.ctx)?;
        for &b in cfg.rpo() {
            for i in f.iter_block(b) {
                cx.ctx.tick()?;
                let Op::Bin { op, w } = f.op(i)? else { continue };
                let hit = match op {
                    BinOp::UDiv | BinOp::SDiv => true,
                    BinOp::UMod | BinOp::SMod => modulo,
                    _ => false,
                };
                if !hit {
                    continue;
                }
                match f.operand(i, 1)? {
                    Value::Const(c) if truncate(c, w) != 0 => discharged += 1,
                    Value::Insn(d) if guarded(f, &dom, b, d, w)? => discharged += 1,
                    _ => todo.push(i)?,
                }
            }
        }
    }
    if !todo.is_empty() {
        let err = f.add_block()?;
        Builder::at_end(f, err).throw()?;
        for &i in todo.iter() {
            cx.ctx.tick()?;
            let Op::Bin { w, .. } = f.op(i)? else {
                return Err(Error::internal("div_by_zero: not a division"));
            };
            let d = f.operand(i, 1)?;
            let origin = f.insn(i)?.origin;
            let (head, tail) = split_before(f, i)?;
            let mut b = Builder::at_end(f, head);
            b.set_origin(origin);
            b.condbr(Cond::Eq, w, d, Value::Const(0), err, tail)?;
        }
    }
    crate::ctx_log!(cx.ctx, crate::Level::Info, "div_by_zero: {} checks inserted, {} discharged\n", todo.len(), discharged);
    Ok(())
}
