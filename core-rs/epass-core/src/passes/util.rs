//! Helpers shared by passes: directive parsing, block splitting and an
//! in-pass sweep of orphaned values.

use crate::error::{Error, Result};
use crate::ir::func::At;
use crate::ir::{BlockId, Function, InsnId, Op, Value};
use crate::mem::FVec;

/// Parse a decimal or `0x` hexadecimal unsigned number.
pub fn parse_u64(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse::<u64>().ok(),
    }
}

/// Iterate `;`-separated directive items of a pass argument string.
pub fn items(arg: Option<&str>) -> impl Iterator<Item = &str> {
    arg.unwrap_or("").split(';').map(str::trim).filter(|s| !s.is_empty())
}

/// Split the block of `at` in front of `at`: the head keeps everything before
/// it and has no terminator afterwards; the new tail block gets `at` and the
/// rest, including a copy of the old terminator. Phis in the successors are
/// relabelled to the tail. Returns `(head, tail)`; the caller must terminate
/// the head.
pub fn split_before<'h>(f: &mut Function<'h>, at: InsnId) -> Result<(BlockId, BlockId)> {
    let head = f.insn(at)?.block();
    if matches!(f.op(at)?, Op::Phi) {
        return Err(Error::internal("split_before: phi"));
    }
    let mut rest: FVec<'h, InsnId> = FVec::new(f.heap());
    let mut seen = false;
    for i in f.iter_block(head) {
        if i == at {
            seen = true;
        }
        if seen {
            rest.push(i)?;
        }
    }
    let term = *rest.last().ok_or(Error::internal("split_before: empty block"))?;
    if !f.op(term)?.is_terminator() {
        return Err(Error::internal("split_before: block without terminator"));
    }
    let tail = f.add_block()?;
    for &i in rest.iter() {
        if i != term {
            f.move_insn(i, At::End(tail))?;
        }
    }
    // Clone the terminator into the tail, then retire the old one.
    let op = f.op(term)?;
    let origin = f.insn(term)?.origin;
    let mut opnds: [Value; 2] = [Value::Undef; 2];
    let n = f.operand_count(term)?;
    if n > 2 {
        return Err(Error::internal("split_before: terminator with >2 operands"));
    }
    for (k, slot) in opnds.iter_mut().enumerate().take(n) {
        *slot = f.operand(term, k)?;
    }
    let nt = f.insert(At::End(tail), op, opnds.get(..n).unwrap_or(&[]))?;
    f.set_origin(nt, origin)?;
    let succs = f.successors(tail)?;
    for &s in succs.as_slice() {
        for i in f.block_insns(s)?.iter() {
            if !matches!(f.op(*i)?, Op::Phi) {
                break;
            }
            f.relabel_phi_input(*i, head, tail)?;
        }
    }
    for k in 0..n {
        f.set_operand(term, k, Value::Undef)?;
    }
    f.remove(term)?;
    Ok((head, tail))
}

/// Remove `start` and, transitively, the operands that become unused, as long
/// as the instructions are pure (an in-pass `dce` for values the pass orphaned
/// after the optimizer already ran).
pub fn sweep_dead(f: &mut Function<'_>, start: Value) -> Result<()> {
    let mut work: FVec<'_, InsnId> = FVec::new(f.heap());
    if let Value::Insn(i) = start {
        work.push(i)?;
    }
    while let Some(i) = work.pop() {
        if !f.is_insn(i) || f.use_count(i)? != 0 || !f.op(i)?.is_pure() || matches!(f.op(i)?, Op::Phi) {
            continue;
        }
        let n = f.operand_count(i)?;
        let mut ops: [Value; 3] = [Value::Undef; 3];
        for (k, slot) in ops.iter_mut().enumerate().take(n.min(3)) {
            *slot = f.operand(i, k)?;
        }
        for k in 0..n {
            f.set_operand(i, k, Value::Undef)?;
        }
        f.remove(i)?;
        for v in ops {
            if let Value::Insn(j) = v {
                work.push(j)?;
            }
        }
    }
    Ok(())
}
