//! `assert` (Instrument): user-given value constraints, checked at run time.
//!
//! Port of the C prototype's constraint passes (`add_constraints`, and the older `add_constraint`): a
//! constraint names a program point and a value and a range or a constant the value must satisfy there; a
//! violation stops the program (`throw`). The C prototype's constraint categories map as follows:
//! a helper argument is `reg=1..5` at the call, the helper's return value `reg=0` at the call (checked
//! after it), the program's return value `reg=0` at an `exit`.
//!
//! Directive: `assert(at=<insn>,reg=<r>[,umin=<u64>][,umax=<u64>][,smin=<i64>][,smax=<i64>][,eq=<u64>][,indep];...)`:
//! `at` is the index of an instruction of the whole original program (as `clamp`'s `AT`: only the
//! function that contains it applies the item), `reg` a register the instruction reads (at a call:
//! the arguments r1..r5, or r0 for the value the call returns; at an exit: r0). At any other instruction,
//! the register is found through the register the lifter recorded for each operand; an item whose register
//! no operand carries is an error. All bounds are inclusive and 64-bit.
//!
//! **Where the bound comes from.** From the user (or a tool: the repair driver's `clamp` directives are
//! the same kind of item, derived from the verifier's log). A check derived from the verifier's own
//! inferred range does not protect against an error in that inference, and the verifier removes such a
//! check at load time when it can prove it (it hard-wires a compare whose outcome it knows): the default,
//! *cooperative* form is a plain compare, and is cooperative by nature when its range is the verifier's
//! own. With `indep[=1|xor|rand]` the item is an *independent* check of an owner-stated range: it is made
//! on a copy of the value that the verifier has been made to forget (the `forget` pass's idioms), the
//! instruction (or, for a call's result, every reader of it) uses that copy, so the check always executes
//! and what the verifier accepts afterwards rests on it.
//!
//! The C prototype's third constraint type, a set of allowed constants (`EQSET`), is not ported: nothing
//! produced it.

use crate::error::{Error, Result};
use crate::ir::func::At;
use crate::ir::{Callee, Cond, Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::passes::rt_guard::{parse_i64_pattern, parse_indep, Forgetter, Guards, Indep};
use crate::passes::util::{items, parse_u64};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "assert",
    phase: Phase::Instrument,
    after: &[],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args,
    run,
};

#[derive(Clone, Copy, Debug, Default)]
struct Item {
    at: u32,
    reg: u8,
    umin: Option<u64>,
    umax: Option<u64>,
    smin: Option<u64>,
    smax: Option<u64>,
    eq: Option<u64>,
    indep: Option<Indep>,
}

fn parse(item: &str) -> Result<Item> {
    let bad = || Error::invalid_input("assert: bad item");
    let mut it = Item::default();
    let (mut have_at, mut have_reg) = (false, false);
    for kv in item.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (k, v) = match kv.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (kv, None),
        };
        let u = |v: Option<&str>| v.and_then(parse_u64).ok_or_else(bad);
        let s = |v: Option<&str>| v.and_then(parse_i64_pattern).ok_or_else(bad);
        match k {
            "at" => {
                it.at = u32::try_from(u(v)?).map_err(|_| bad())?;
                have_at = true;
            }
            "reg" => {
                let r = v.map(|x| x.trim_start_matches('r')).and_then(parse_u64).filter(|&r| r <= 10).ok_or_else(bad)?;
                it.reg = r as u8;
                have_reg = true;
            }
            "umin" => it.umin = Some(u(v)?),
            "umax" => it.umax = Some(u(v)?),
            "smin" => it.smin = Some(s(v)?),
            "smax" => it.smax = Some(s(v)?),
            "eq" => it.eq = Some(s(v)?),
            "indep" => it.indep = parse_indep(v.or(Some("1"))).ok_or_else(bad)?,
            _ => return Err(bad()),
        }
    }
    if !have_at || !have_reg || (it.umin, it.umax, it.smin, it.smax, it.eq) == (None, None, None, None, None) {
        return Err(bad());
    }
    Ok(it)
}

fn check_args(arg: Option<&str>) -> Result<()> {
    for it in items(arg) {
        parse(it)?;
    }
    Ok(())
}

/// The instruction lifted from bytecode index `local` (function-local): a call or an exit if there is
/// one, else the last instruction with that origin.
fn find(f: &Function<'_>, local: u32) -> Result<Option<InsnId>> {
    let (mut best, mut any) = (None, None);
    for b in f.blocks() {
        for i in f.iter_block(b) {
            let d = f.insn(i)?;
            if d.origin != Some(local) {
                continue;
            }
            if matches!(d.op, Op::Call { .. } | Op::Ret) {
                best = Some(i);
            }
            any = Some(i);
        }
    }
    Ok(best.or(any))
}

/// Where the value of an item is: operand `k` of the instruction, or the result of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Operand(usize),
    Result,
}

/// The value of register `reg` that instruction `i` reads (or, for r0 at a call, returns), and where.
fn value_of(f: &Function<'_>, i: InsnId, reg: u8) -> Result<Option<(Value, Place)>> {
    match f.op(i)? {
        Op::Call { callee: Callee::Helper(_) | Callee::Kfunc { .. } | Callee::Local(_), .. } => {
            if reg == 0 {
                return Ok(Some((Value::Insn(i), Place::Result)));
            }
            let k = usize::from(reg - 1);
            if (1..=5).contains(&reg) && k < f.operand_count(i)? {
                return Ok(Some((f.operand(i, k)?, Place::Operand(k))));
            }
            Ok(None)
        }
        Op::Ret if reg == 0 => Ok(Some((f.operand(i, 0)?, Place::Operand(0)))),
        _ => {
            let mut found: Option<(Value, usize)> = None;
            for k in 0..f.operand_count(i)? {
                let v = f.operand(i, k)?;
                let carries = match v {
                    Value::Insn(d) => f.insn(d)?.hint == Some(reg),
                    Value::Param(p) => p == reg,
                    Value::FramePtr => reg == 10,
                    _ => false,
                };
                if carries {
                    if found.is_some_and(|x| x.0 != v) {
                        return Ok(None);
                    }
                    found = Some((v, k));
                }
            }
            Ok(found.map(|(v, k)| (v, Place::Operand(k))))
        }
    }
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let mut g: Option<Guards> = None;
    let (mut discharged, mut indep) = (0u32, 0u32);
    let mut forg: Option<Forgetter> = None;
    for item in items(arg) {
        cx.ctx.tick()?;
        let it = parse(item)?;
        let Some(local) = cx.opts.local_index(it.at) else { continue };
        let Some(i) = find(f, local)? else {
            crate::ctx_log!(cx.ctx, crate::Level::Error, "assert: no instruction at {} (`{}`)\n", it.at, item);
            return Err(Error::invalid_input("assert: directive names no instruction").at(it.at));
        };
        let Some((v, place)) = value_of(f, i, it.reg)? else {
            crate::ctx_log!(cx.ctx, crate::Level::Error, "assert: the instruction at {} reads no r{} (`{}`)\n", it.at, it.reg, item);
            return Err(Error::invalid_input("assert: register not read at the instruction").at(it.at));
        };
        let origin = f.insn(i)?.origin;
        let checks = [
            (it.umin, Cond::Ult),
            (it.umax, Cond::Ugt),
            (it.smin, Cond::Slt),
            (it.smax, Cond::Sgt),
            (it.eq, Cond::Ne),
        ];
        let holds = |cond: Cond, k: u64| match v {
            Value::Const(c) => match cond {
                Cond::Ult => c >= k,
                Cond::Ugt => c <= k,
                Cond::Slt => c as i64 >= k as i64,
                Cond::Sgt => c as i64 <= k as i64,
                _ => c == k,
            },
            _ => false,
        };
        let n = checks.iter().filter(|(b, c)| b.is_some_and(|k| !holds(*c, k))).count();
        discharged += checks.iter().filter(|(b, c)| b.is_some_and(|k| holds(*c, k))).count() as u32;
        if n == 0 {
            continue;
        }
        // independent: the checks are on a copy the verifier has forgotten, and the instruction (or every
        // reader of the call's result) uses that copy
        let (subj, mut at) = match it.indep {
            None => {
                let at = if place == Place::Result { f.next(i)?.ok_or(Error::internal("assert: call ends a block"))? } else { i };
                (v, at)
            }
            Some(mode) => {
                let fg = forg.get_or_insert_with(|| Forgetter::new(mode));
                match place {
                    Place::Operand(k) => {
                        let c = fg.copy(f, At::Before(i), v, 64, origin)?;
                        f.set_operand(i, k, c)?;
                        (c, i)
                    }
                    Place::Result => {
                        let mut users: FVec<'h, (InsnId, usize)> = FVec::new(f.heap());
                        for u in f.uses(i) {
                            users.push(f.locate_opnd(u)?)?;
                        }
                        let c = fg.copy(f, At::After(i), v, 64, origin)?;
                        for &(u, k) in users.iter() {
                            f.set_operand(u, k, c)?;
                        }
                        let last = c.as_insn().ok_or(Error::internal("assert: copy"))?;
                        (c, f.next(last)?.ok_or(Error::internal("assert: copy ends a block"))?)
                    }
                }
            }
        };
        for (bound, cond) in checks {
            let Some(k) = bound.filter(|&k| !holds(cond, k)) else { continue };
            if g.is_none() {
                g = Some(Guards::new(f)?);
            }
            if let Some(gg) = g.as_mut() {
                at = gg.guard(f, at, origin, cond, Width::W64, subj, Value::Const(k))?;
                if it.indep.is_some() {
                    indep += 1;
                }
            }
        }
    }
    let n = g.as_ref().map_or(0, |x| x.inserted);
    crate::ctx_log!(cx.ctx, crate::Level::Info, "assert: {} checks ({} cooperative, {} independent), {} discharged\n", n, n - indep, indep, discharged);
    Ok(())
}
