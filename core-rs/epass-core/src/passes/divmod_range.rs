//! `divmod_range` (Instrument, **default off**): a guard that arithmetic
//! proves can never fire, after an unsigned division or modulo by a constant.
//!
//! The verifier of Linux 6.12 gives the result of `BPF_DIV` / `BPF_MOD` no
//! range (`adjust_scalar_min_max_vals` has no case for them, the result is
//! `mark_reg_unknown`); Linux 7.2.8 tracks it. A program such as
//!
//! ```text
//! r6 %= 20 ; if w6 > 9 goto out ; r6 <<= 3 ; r1 += r6   (r1 is a frame pointer)
//! ```
//!
//! is accepted by 7.2.8 and rejected by 6.12 (`math between fp pointer and
//! register with unbounded min value is not allowed`): the 32-bit compare
//! bounds only the low half of a register whose upper half the old verifier
//! believes to be unknown. No rewrite of the program gives the old verifier
//! the range; a branch does:
//!
//! ```text
//! r6 %= 20 ; if r6 > 19 goto fix ; L: ...        fix: r6 = 0 ; goto L
//! ```
//!
//! For `r = x % C` (C a non-zero constant, unsigned) `r <= C - 1` holds for
//! every `x`; for a 32-bit `w = w / C` (C >= 2) `w <= 0xffffffff / C`. The
//! guard therefore never fires and the program's behaviour does not change,
//! but the verifier learns the bound on the edge that stays in the program.
//! Its taken edge is the out-of-line block `fix` that sets the value to 0 (a
//! value the result can take) and rejoins the program, so
//!
//! * no `exit` (and no unreleased reference, held lock or return-range check)
//!   is introduced: whatever the verifier accepted at the join for any value
//!   of the result is still accepted for 0;
//! * the verifier explores the guarded path first, reaches the join with the
//!   wide range, and the dead path (`r = 0`) is pruned there.
//!
//! This is a *third class* of repair: not a zero-cost rewrite (one compare
//! is added, three instructions are emitted, one of them executed) and not a
//! narrowing (no valid execution changes). It is meant to be switched on
//! when the target verifier lacks the range tracking (`popt divmod_range`).
//!
//! Scope: unsigned `%` (32- and 64-bit) with a constant `1 <= C <= 0x80000000`
//! (bound `C - 1` is an immediate), unsigned `/` with a constant `C >= 2`
//! (32-bit: bound `0xffffffff / C`; if a check that dominates the operation
//! bounds the dividend, as in `if w4 > 5199 goto out; w4 /= 200`, the bound is
//! `5199 / C` for `/` and `min(C - 1, 5199)` for `%`: this is what 7.2.8 derives
//! and 6.12 does not). Not covered: 64-bit unsigned `/` of an unbounded
//! dividend (the bound `2^64 / C` is not an immediate), signed `sdiv`/`smod`
//! (the 32-bit forms give a union of two ranges after zero extension; no 6.12
//! case in the corpus needs them).
//! Results that are only stored (never compared, added, passed on) get no
//! guard.

use crate::error::Result;
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Cond, Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::passes::util::split_before;
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "divmod_range",
    phase: Phase::Instrument,
    after: &[],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run,
};

/// Largest bound that is a valid (non-negative) immediate of a 64-bit compare.
const MAX_IMM: u64 = 0x7fff_ffff;

/// Longest chain of single-predecessor blocks searched for a bound on the dividend.
const MAX_CLIMB: usize = 8;

/// An upper bound of `x` (as seen by an operation of width `w`) that a check
/// in the program establishes on every path to `at`: the compare in a
/// single-predecessor block above, e.g. `if w4 > 5199 goto out` before
/// `w4 /= 200`. A 32-bit compare bounds the low half only, so it serves
/// 32-bit operations; a 64-bit compare serves both (the low half is not
/// larger than the register).
fn from_checks(f: &Function<'_>, x: Value, w: Width, at: BlockId) -> Result<Option<u64>> {
    let mut best: Option<u64> = None;
    let mut b = at;
    for _ in 0..MAX_CLIMB {
        let preds = f.preds(b)?;
        let [p] = preds else { break };
        let p = *p;
        let Some(t) = f.terminator(p)? else { break };
        if let Op::CondBr { cond, w: cw, t: bt, f: bf } = f.op(t)? {
            if bt != bf && (cw == Width::W64 || w == Width::W32) {
                // `x COND k`, the constant on the right
                let (a, k) = (f.operand(t, 0)?, f.operand(t, 1)?);
                let on_true = b == bt;
                if let (true, Value::Const(k)) = (a == x, k) {
                    let k = if cw == Width::W32 { k & 0xffff_ffff } else { k };
                    let bound = match (cond, on_true) {
                        (Cond::Ule, true) | (Cond::Ugt, false) | (Cond::Eq, true) | (Cond::Ne, false) => Some(k),
                        (Cond::Ult, true) | (Cond::Uge, false) => k.checked_sub(1),
                        _ => None,
                    };
                    if let Some(bd) = bound {
                        best = Some(best.map_or(bd, |o| o.min(bd)));
                    }
                }
            }
        }
        b = p;
    }
    Ok(best)
}

/// How deep `value_bound` looks through the operations that compilers put
/// between the check and the division (`w4 &= 65535`, zero extensions, shifts).
const MAX_DEPTH: u8 = 3;

/// An upper bound of the 64-bit value `x` when it is read with width `w`:
/// a constant; the checks above `at` ([`from_checks`]); and, structurally,
/// `a & m` (at most `m`, at most `a`), a zero extension from `n` bits, `a >> k`.
fn value_bound(f: &Function<'_>, x: Value, w: Width, at: BlockId, depth: u8) -> Result<Option<u64>> {
    if let Some(c) = x.as_const() {
        return Ok(Some(c));
    }
    let mut best = from_checks(f, x, w, at)?;
    let tighten = |best: &mut Option<u64>, b: u64| *best = Some(best.map_or(b, |o| o.min(b)));
    if let (Value::Insn(i), true) = (x, depth < MAX_DEPTH) {
        match f.op(i)? {
            Op::Bin { op: BinOp::And, w: bw } => {
                let (a, b) = (f.operand(i, 0)?, f.operand(i, 1)?);
                let (m, other) = match (b.as_const(), a.as_const()) {
                    (Some(c), _) => (Some(c), a),
                    (None, Some(c)) => (Some(c), b),
                    _ => (None, a),
                };
                if let Some(m) = m {
                    let m = if bw == Width::W32 { m & 0xffff_ffff } else { m };
                    let mut cand = m;
                    if let Some(ob) = value_bound(f, other, bw, at, depth + 1)? {
                        cand = cand.min(ob);
                    }
                    tighten(&mut best, cand);
                }
            }
            Op::Ext { from, signed: false, .. } if from < 64 => {
                let mut cand = (1u64 << from) - 1;
                let view = if from <= 32 { Width::W32 } else { Width::W64 };
                if let Some(ob) = value_bound(f, f.operand(i, 0)?, view, at, depth + 1)? {
                    cand = cand.min(ob);
                }
                tighten(&mut best, cand);
            }
            Op::Bin { op: BinOp::LShr, w: bw } => {
                if let Some(k) = f.operand(i, 1)?.as_const() {
                    let k = k & if bw == Width::W32 { 31 } else { 63 };
                    if let Some(ob) = value_bound(f, f.operand(i, 0)?, bw, at, depth + 1)? {
                        tighten(&mut best, ob >> k);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(best)
}

/// The inclusive upper bound of the result of `i`, if it is a candidate.
fn bound_of(f: &Function<'_>, i: InsnId) -> Result<Option<u64>> {
    let Op::Bin { op, w } = f.op(i)? else { return Ok(None) };
    let Some(c) = f.operand(i, 1)?.as_const() else { return Ok(None) };
    let c = match w {
        Width::W32 => c & 0xffff_ffff,
        Width::W64 => c,
    };
    if c == 0 || !matches!(op, BinOp::UMod | BinOp::UDiv) {
        return Ok(None);
    }
    let wmax = if w == Width::W32 { 0xffff_ffff } else { u64::MAX };
    // what is known about the dividend: its width, tightened by a dominating check
    let dmax = match value_bound(f, f.operand(i, 0)?, w, f.insn(i)?.block(), 0)? {
        Some(k) => k.min(wmax),
        None => wmax,
    };
    let b = match op {
        // x % c <= c - 1 and x % c <= x
        BinOp::UMod => (c - 1).min(dmax),
        // x / c <= x / c; a 64-bit quotient is only encodable when the dividend is bounded
        _ if c >= 2 || dmax < wmax => dmax / c,
        _ => return Ok(None),
    };
    Ok((b <= MAX_IMM).then_some(b))
}

/// Whether the result feeds anything but the stored value of a store.
fn used_beyond_a_store(f: &Function<'_>, i: InsnId) -> Result<bool> {
    for o in f.uses(i) {
        let (user, k) = f.locate_opnd(o)?;
        if !(matches!(f.op(user)?, Op::Store { .. }) && k == 1) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn next_in_block(f: &Function<'_>, i: InsnId) -> Result<Option<InsnId>> {
    let b = f.insn(i)?.block();
    let mut seen = false;
    for x in f.iter_block(b) {
        if seen {
            return Ok(Some(x));
        }
        if x == i {
            seen = true;
        }
    }
    Ok(None)
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _arg: Option<&str>) -> Result<()> {
    let cfg = crate::analysis::Cfg::compute(f, cx.ctx)?;
    let mut todo: FVec<'h, (InsnId, u64)> = FVec::new(f.heap());
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if let Some(bound) = bound_of(f, i)? {
                if used_beyond_a_store(f, i)? {
                    todo.push((i, bound))?;
                }
            }
        }
    }
    for &(i, bound) in todo.iter() {
        cx.ctx.tick()?;
        let origin = f.insn(i)?.origin;
        let Some(next) = next_in_block(f, i)? else { continue };
        let (head, tail) = split_before(f, next)?;
        // the uses that move to the guarded value (collected before the guard exists)
        let mut uses: FVec<'h, (InsnId, usize)> = FVec::new(f.heap());
        for o in f.uses(i) {
            uses.push(f.locate_opnd(o)?)?;
        }
        let fix = f.add_block()?;
        let cb = f.insert(At::End(head), Op::CondBr { cond: Cond::Ugt, w: Width::W64, t: fix, f: tail }, &[Value::Insn(i), Value::Const(bound)])?;
        f.set_origin(cb, origin)?;
        let br = f.insert(At::End(fix), Op::Br { target: tail }, &[])?;
        f.set_origin(br, origin)?;
        let phi = f.insert_phi(tail, &[(Value::Insn(i), head), (Value::Const(0), fix)])?;
        f.set_origin(phi, origin)?;
        for &(user, k) in uses.iter() {
            f.set_operand(user, k, Value::Insn(phi))?;
        }
    }
    if !todo.is_empty() {
        crate::ctx_log!(cx.ctx, crate::Level::Info, "divmod_range: {} guards that cannot fire\n", todo.len());
    }
    Ok(())
}
