//! Helpers shared by passes: directive parsing, instruction lookup by
//! original bytecode index, block splitting, the "definite pointer" test and
//! an in-pass sweep of orphaned values.
//!
//! A *directive* of a repair pass (`clamp`, `remat`) names a spot in the
//! original program by the bytecode index the verifier reported (translated
//! to the original program by the driver) and the operand of the IR
//! instruction generated from it. The passes never trust the directive for
//! safety: they only decide where to put a check or a recomputation. The
//! kernel verifier re-verifies every candidate.

use crate::analysis::{Class, Classes};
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

/// The IR instruction generated from the bytecode instruction at `at` that has
/// at least `min_operands` operands and is a memory access, call, ALU or
/// compare. The last such instruction wins (the lifter may emit helper
/// extensions in front of the instruction proper). `at` is compared with the
/// instructions' origins, which are function-local in a program with
/// subprograms: directive-driven passes go through [`resolve_directive`].
pub fn find_by_origin(f: &Function<'_>, at: u32, min_operands: usize) -> Result<Option<InsnId>> {
    let mut found = None;
    for b in f.blocks() {
        for i in f.iter_block(b) {
            let d = f.insn(i)?;
            if d.origin != Some(at) {
                continue;
            }
            let ok = matches!(
                d.op,
                Op::Load { .. } | Op::Store { .. } | Op::Call { .. } | Op::Bin { .. } | Op::CondBr { .. }
            );
            if ok && d.operand_count() >= min_operands {
                found = Some(i);
            }
        }
    }
    Ok(found)
}

/// The instruction a repair directive names, in the function being compiled.
///
/// `at` is an index of the original program (the verifier log's numbering, mapped back by the driver), but a
/// function lifted from its own slice of a program with subprograms carries function-local origins. The
/// directive belongs to exactly one function, the one whose slot range contains `at`
/// ([`Options::local_index`](crate::pm::Options::local_index)), and is looked up there at the local index:
///
/// * `Ok(None)`: `at` belongs to another function (that function applies it; nothing happens here);
/// * `Ok(Some(i))`: the instruction (as [`find_by_origin`]);
/// * `Err(InvalidInput, pos = at)`: `at` belongs to this function but names no instruction of the needed shape.
///   A directive that resolves nowhere is an error, never silently ignored and never applied elsewhere.
pub fn resolve_directive(f: &Function<'_>, opts: &crate::pm::Options, at: u32, min_operands: usize, unresolved: &'static str) -> Result<Option<InsnId>> {
    let Some(local) = opts.local_index(at) else { return Ok(None) };
    match find_by_origin(f, local, min_operands)? {
        Some(i) => Ok(Some(i)),
        None => Err(Error::invalid_input(unresolved).at(at)),
    }
}

/// Message prefix of the errors of [`resolve_directive`] (`clamp: ...`, `remat: ...`): the repair driver
/// recognises it to treat a directive that names no instruction like one that changed nothing.
pub const UNRESOLVED: &str = "directive names no instruction";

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

/// A value that is certainly a pointer (not a loaded scalar the class
/// analysis could not type).
pub fn is_definite_pointer(c: &Classes<'_>, v: Value) -> bool {
    matches!(
        c.of(v).class,
        Class::Ctx | Class::Stack | Class::Map | Class::MapValue | Class::Mem
    )
}

/// Whether `v` is a pointer, or a 64-bit `add` with exactly one operand that
/// has a pointer base. The class analysis types `base + loaded_scalar` as
/// unknown (a loaded value might itself be a pointer), so the structure of the
/// `add` chain decides which operand is the base.
///
/// That is the recursion `has(v, d) = definite(v) || (d > 0 && v = a + b &&
/// has(a, d - 1) != has(b, d - 1))`, evaluated in this order (`a` before
/// `b`) on a fixed array of pending adds instead of the kernel stack.
/// `depth` is at most [`PTR_BASE_DEPTH`].
pub fn has_ptr_base(f: &Function<'_>, c: &Classes<'_>, v: Value, depth: u8) -> Result<bool> {
    if depth > PTR_BASE_DEPTH {
        return Err(Error::internal("has_ptr_base: depth too large"));
    }
    // (b, its depth, has(a) once known) of every add whose operands are
    // being evaluated, innermost last.
    let mut pend = [(Value::Undef, 0u8, None::<bool>); PTR_BASE_DEPTH as usize];
    let mut n = 0usize;
    let (mut v, mut d) = (v, depth);
    loop {
        let mut r = if is_definite_pointer(c, v) {
            true
        } else if d == 0 {
            false
        } else {
            match add64_operands(f, v)? {
                Some((a, b)) => {
                    *pend.get_mut(n).ok_or(Error::internal("has_ptr_base: stack"))? = (b, d - 1, None);
                    n += 1;
                    v = a;
                    d -= 1;
                    continue;
                }
                None => false,
            }
        };
        // A finished `a` starts its `b`; a finished `b` completes its add.
        loop {
            let Some(top) = n.checked_sub(1).and_then(|k| pend.get_mut(k)) else { return Ok(r) };
            match top.2 {
                None => {
                    top.2 = Some(r);
                    (v, d) = (top.0, top.1);
                    break;
                }
                Some(pa) => {
                    n -= 1;
                    r = pa != r;
                }
            }
        }
    }
}

/// The largest `depth` of [`has_ptr_base`] (its callers use 16 and 1).
pub const PTR_BASE_DEPTH: u8 = 16;

/// The operands of `v` if it is a 64-bit `add`.
#[inline(never)]
fn add64_operands(f: &Function<'_>, v: Value) -> Result<Option<(Value, Value)>> {
    let Value::Insn(i) = v else { return Ok(None) };
    let Op::Bin { op: crate::ir::BinOp::Add, w: crate::ir::Width::W64 } = f.op(i)? else { return Ok(None) };
    Ok(Some((f.operand(i, 0)?, f.operand(i, 1)?)))
}

/// Whether the function calls `bpf_ringbuf_reserve` (then every `throw` needs
/// its own block, because `lower_throw` releases per-block reservations).
pub fn has_ringbuf_reserve(f: &Function<'_>) -> Result<bool> {
    for b in f.blocks() {
        for i in f.iter_block(b) {
            if let Op::Call { callee: crate::ir::Callee::Helper(131), .. } = f.op(i)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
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
