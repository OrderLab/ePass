//! `flip` (Instrument): invert a conditional branch and swap its successors.
//!
//! `if a < b goto T; <fall-through F>` becomes `if a >= b goto F; <fall-through T>`.
//! Both programs compute the same thing and execute the same number of
//! instructions; only which side the code generator places on the fall-through
//! path changes. The verifier explores the fall-through path first and stores
//! the states it meets there; the other path is then pruned against them, so
//! the order decides which states exist to prune against (and, for loops,
//! when the second visit of a loop head is compared with the first).
//!
//! Directive: `flip(AT;AT;...)` with `AT` the bytecode index of the jump as
//! listed by [`candidates`], `flip(all)`, or `flip(set:HEX)` (bit `b` of hex
//! digit `j` is candidate `4j+b`). A branch whose condition has no inverse
//! (`JSET`) or whose two targets coincide is skipped.

use crate::analysis::Cfg;
use crate::error::{Error, Result};
use crate::ir::{BlockId, Function, Op};
use crate::mem::FVec;
use crate::passes::util::{items, parse_u64};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "flip",
    phase: Phase::Instrument,
    after: &["clamp", "loop_counter", "forget"],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args,
    run,
};

/// `(item, function)`: after `@START` the item applies to the function starting at that slot only.
enum Item<'a> {
    At(u32, Option<u32>),
    All(Option<u32>),
    Set(&'a str, Option<u32>),
}

fn parse(item: &str) -> Result<Item<'_>> {
    let bad = || Error::invalid_input("flip: bad directive");
    let (item, func) = match item.rsplit_once('@') {
        Some((a, n)) => (a, Some(parse_u64(n.trim()).and_then(|v| u32::try_from(v).ok()).ok_or_else(bad)?)),
        None => (item, None),
    };
    if item == "all" {
        return Ok(Item::All(func));
    }
    if let Some(h) = item.strip_prefix("set:") {
        if !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Ok(Item::Set(h, func));
        }
        return Err(bad());
    }
    parse_u64(item).and_then(|v| u32::try_from(v).ok()).map(|a| Item::At(a, func)).ok_or_else(bad)
}

fn check_args(arg: Option<&str>) -> Result<()> {
    for it in items(arg) {
        parse(it)?;
    }
    Ok(())
}

/// The conditional branches that can be flipped, as `(bytecode index of the jump, block)`, in
/// reverse postorder.
pub fn candidates<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>) -> Result<FVec<'h, (u32, BlockId)>> {
    let cfg = Cfg::compute(f, cx.ctx)?;
    let mut out = FVec::new(f.heap());
    for &b in cfg.rpo() {
        let Some(t) = f.terminator(b)? else { continue };
        let Some(at) = f.insn(t)?.origin else { continue };
        if let Op::CondBr { cond, t: bt, f: bf, .. } = f.op(t)? {
            if cond.negated().is_some() && bt != bf {
                out.push((at, b))?;
            }
        }
    }
    Ok(out)
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let mut want: FVec<'h, u32> = FVec::new(f.heap());
    for it in items(arg) {
        let parsed = parse(it)?;
        let func = match parsed {
            Item::At(_, f) | Item::All(f) | Item::Set(_, f) => f,
        };
        if func.is_some_and(|n| n != cx.opts.func_start) {
            continue;
        }
        match parsed {
            Item::At(a, _) => want.push(a)?,
            Item::All(_) => {
                for &(a, _) in candidates(f, cx)?.iter() {
                    want.push(a)?;
                }
            }
            Item::Set(h, _) => {
                for (k, &(a, _)) in candidates(f, cx)?.iter().enumerate() {
                    let on = h
                        .as_bytes()
                        .get(k / 4)
                        .and_then(|&ch| (ch as char).to_digit(16))
                        .is_some_and(|nib| nib >> (k % 4) & 1 == 1);
                    if on {
                        want.push(a)?;
                    }
                }
            }
        }
    }
    if want.is_empty() {
        return Ok(());
    }
    for (at, b) in candidates(f, cx)?.iter().copied() {
        cx.ctx.tick()?;
        if !want.contains(&at) {
            continue;
        }
        let t = f.terminator(b)?.ok_or(Error::internal("flip: no terminator"))?;
        if let Op::CondBr { cond, w, t: bt, f: bf } = f.op(t)? {
            if let Some(neg) = cond.negated() {
                f.set_terminator(t, Op::CondBr { cond: neg, w, t: bf, f: bt })?;
            }
        }
    }
    Ok(())
}
