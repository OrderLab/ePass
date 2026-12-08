//! Programs with subprograms: splitting the bytecode into functions and
//! linking the separately compiled functions back together.
//!
//! The bytecode a loader hands over has its subprograms appended after the
//! main function, with bpf-to-bpf calls (`BPF_PSEUDO_CALL`) and function
//! references (`ld_imm64` with `BPF_PSEUDO_FUNC`) already resolved to
//! offsets in slots relative to the instruction. ePass compiles one function
//! at a time (no inlining, no analysis across calls) and keeps the functions
//! in their original order, so the call graph, the subprogram order and the
//! global or static linkage that BTF `func_info` records are unchanged.
//!
//! The verifier enforces a few program-wide rules that a function-at-a-time
//! compiler must re-establish at link time; each failure is a clean fallback:
//!
//! * every subprogram must be referenced (an unreferenced one is
//!   "unreachable insn"), apart from roots that were not referenced to begin
//!   with, such as an exception callback named by a BTF decl tag. A function
//!   whose every reference was in code that ePass removed (a branch a pass
//!   folded, code after a libbpf poison call) is not emitted at all; see
//!   [`link`];
//! * every function ends in `exit` or a jump;
//! * the combined stack of any call chain stays within 512 bytes, counting
//!   32 bytes per frame granularity as the interpreter does (the JIT rounds
//!   to 16, so this never accepts a chain the verifier would refuse).

use crate::bpf::{self, call, class, jmp, mode, size, BpfInsn};
use crate::cg::{Encoded, StackUse};
use crate::ctx::Ctx;
use crate::error::{Error, ErrorKind, Result};
use crate::mem::FVec;

/// The functions of a program.
#[derive(Debug)]
pub struct Table<'h> {
    /// First slot of each function, ascending; `starts[0] == 0`.
    pub starts: FVec<'h, u32>,
    /// For each function, how many call or reference instructions of the
    /// original program name it.
    pub refs_in: FVec<'h, u32>,
}

impl Table<'_> {
    pub fn len(&self) -> usize {
        self.starts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }
}

/// Whether `i` is the first slot of an `ld_imm64`.
fn is_ld_imm64(i: BpfInsn) -> bool {
    i.code == (class::LD | mode::IMM | size::DW)
}

/// Find the function starts of `prog`: slot 0, the target of every
/// bpf-to-bpf call and function reference, and `extra` (function boundaries
/// that only BTF `func_info` knows, such as an exception callback).
pub fn find_functions<'h>(ctx: &Ctx<'h>, prog: &[BpfInsn], extra: &[u32]) -> Result<Table<'h>> {
    let heap = ctx.heap;
    let n = prog.len();
    // (target, referenced by an instruction)
    let mut found: FVec<'h, (u32, bool)> = FVec::new(heap);
    found.push((0, false))?;
    let mut pc = 0usize;
    while pc < n {
        ctx.tick()?;
        let Some(&i) = prog.get(pc) else { break };
        let at = pc;
        let mut target: Option<i64> = None;
        if is_ld_imm64(i) {
            if i.src == bpf::PSEUDO_FUNC {
                target = Some(at as i64 + i64::from(i.imm) + 1);
            }
            pc += 2;
        } else {
            if i.code == (class::JMP | jmp::CALL) && i.src == call::LOCAL {
                target = Some(at as i64 + i64::from(i.imm) + 1);
            }
            pc += 1;
        }
        if let Some(t) = target {
            // `call -1` is the encoding of a call that was never resolved
            // (an object read before libbpf links its subprograms).
            if t == at as i64 {
                return Err(Error::unsupported("bpf-to-bpf call with an unresolved target").at(at as u32));
            }
            let t = u32::try_from(t).ok().filter(|&t| (t as usize) < n);
            let t = t.ok_or(Error::invalid_input("call or function reference outside the program").at(at as u32))?;
            found.push((t, true))?;
        }
    }
    for &s in extra {
        if s == 0 {
            continue;
        }
        if s as usize >= n {
            return Err(Error::invalid_input("function start outside the program"));
        }
        found.push((s, false))?;
    }
    crate::mem::heap_sort(found.as_mut_slice());
    let mut starts: FVec<'h, u32> = FVec::new(heap);
    let mut refs_in: FVec<'h, u32> = FVec::new(heap);
    for &(s, referenced) in found.iter() {
        if starts.last() != Some(&s) {
            starts.push(s)?;
            refs_in.push(0)?;
        }
        if referenced {
            if let Some(r) = refs_in.last_mut() {
                *r += 1;
            }
        }
    }
    // The main program is never the target of a call.
    if refs_in.first().is_some_and(|&r| r > 0) {
        return Err(Error::unsupported("call to the main program (recursion)"));
    }
    Ok(Table { starts, refs_in })
}

/// A compiled function awaiting linking.
#[derive(Debug)]
pub struct Compiled<'h> {
    pub enc: Encoded<'h>,
}

/// The linked program.
#[derive(Debug)]
pub struct Linked<'h> {
    pub insns: FVec<'h, BpfInsn>,
    /// Output slot where each function starts; `insns.len()` for a function
    /// that is not emitted (see `kept`).
    pub starts: FVec<'h, u32>,
    /// Whether each function is emitted.
    pub kept: FVec<'h, bool>,
}

fn is_exit_or_jump(i: BpfInsn) -> bool {
    (i.class() == class::JMP && (i.op() == jmp::EXIT || i.op() == jmp::JA)) || (i.class() == class::JMP32 && i.op() == jmp::JA)
}

/// Concatenate the functions in order and resolve the relocations of calls
/// and function references against the new function starts; then check the
/// program-wide rules listed in the module documentation.
///
/// A function that the original program referenced and that no emitted
/// function references any more is left out. Every call and function
/// reference to it was in code that ePass removed as unreachable (a branch
/// a pass folded, code after a libbpf poison call), so it never runs. When
/// the verifier does not enter that code either (a branch on a constant it
/// knows, a path through a poison call), the kernel removes the function
/// from the original program after verification (`opt_remove_dead_code`,
/// which drops its `func_info` record too). No reference form can stand in
/// for the lost one on every kernel: a bare `ld_imm64` of the function is
/// refused for a global function ("callback function not static") and by
/// every kernel before 5.13, and a call that is never taken is still
/// verified on the speculative path of a loader without `CAP_PERFMON`, with
/// arguments nobody set up.
pub fn link<'h>(ctx: &Ctx<'h>, table: &Table<'h>, funcs: &[Compiled<'h>]) -> Result<Linked<'h>> {
    let heap = ctx.heap;
    let nf = funcs.len();
    if nf != table.len() {
        return Err(Error::internal("function count mismatch"));
    }
    // The call graph in the output: (caller, callee) of every call and
    // function reference. A function that refers to itself (a timer callback
    // re-arming itself) is not a nested call: the verifier forbids
    // recursion, so such an edge is asynchronous and neither makes the
    // function reachable nor lengthens a call chain.
    let mut edges: FVec<'h, (u32, u32)> = FVec::new(heap);
    for (k, c) in funcs.iter().enumerate() {
        for &(_, target) in c.enc.relocs.iter() {
            ctx.tick()?;
            if target as usize >= nf {
                return Err(Error::internal("relocation target"));
            }
            if target as usize != k {
                edges.push((k as u32, target))?;
            }
        }
    }
    let kept = reachable(ctx, table, &edges)?;
    let mut starts: FVec<'h, u32> = FVec::new(heap);
    let mut total: u64 = 0;
    for (k, c) in funcs.iter().enumerate() {
        starts.push(u32::try_from(total).map_err(|_| Error::limit("program too large"))?)?;
        if kept.get(k).copied().unwrap_or(false) {
            total += c.enc.insns.len() as u64;
        }
    }
    if total > u64::from(ctx.limits.max_insns) {
        return Err(Error::limit("program too large after code generation"));
    }
    let end = u32::try_from(total).map_err(|_| Error::limit("program too large"))?;
    let mut insns: FVec<'h, BpfInsn> = FVec::with_capacity(heap, total as usize)?;
    for (k, c) in funcs.iter().enumerate() {
        ctx.tick()?;
        if !kept.get(k).copied().unwrap_or(false) {
            crate::ctx_log!(ctx, crate::log::Level::Info, "epass: function {} lost its last reference; it is not emitted\n", k);
            if let Some(s) = starts.get_mut(k) {
                *s = end;
            }
            continue;
        }
        let base = *starts.get(k).ok_or(Error::internal("function start"))?;
        let code = c.enc.insns.as_slice();
        match code.last() {
            Some(&l) if is_exit_or_jump(l) => {}
            _ => return Err(Error::unsupported("function does not end in exit or a jump")),
        }
        insns.extend_from_slice(code)?;
        for &(at, target) in c.enc.relocs.iter() {
            ctx.tick()?;
            // An emitted function references only emitted functions: that
            // is what makes them reachable.
            if !kept.get(target as usize).copied().unwrap_or(false) {
                return Err(Error::internal("reference to a function that is not emitted"));
            }
            let tstart = *starts.get(target as usize).ok_or(Error::internal("relocation target"))?;
            let here = i64::from(base) + i64::from(at);
            let rel = i32::try_from(i64::from(tstart) - here - 1).map_err(|_| Error::limit("call offset too large"))?;
            let slot = insns.get_mut(here as usize).ok_or(Error::internal("relocation slot"))?;
            slot.imm = rel;
        }
    }
    check_stack_chains(ctx, funcs, &edges, kept.as_slice())?;
    Ok(Linked { insns, starts, kept })
}

/// The functions that the output reaches from a root (main, or a function
/// the original program did not reference, such as an exception callback)
/// over `edges`. Roots are always kept.
fn reachable<'h>(ctx: &Ctx<'h>, table: &Table<'h>, edges: &FVec<'h, (u32, u32)>) -> Result<FVec<'h, bool>> {
    let heap = ctx.heap;
    let nf = table.len();
    let mut seen: FVec<'h, bool> = FVec::new(heap);
    seen.resize(nf, false)?;
    let mut work: FVec<'h, u32> = FVec::new(heap);
    for (k, &r) in table.refs_in.iter().enumerate() {
        if r == 0 || k == 0 {
            if let Some(s) = seen.get_mut(k) {
                *s = true;
            }
            work.push(k as u32)?;
        }
    }
    while let Some(f) = work.pop() {
        ctx.tick()?;
        for &(from, to) in edges.iter() {
            if from == f {
                if let Some(s) = seen.get_mut(to as usize) {
                    if !*s {
                        *s = true;
                        work.push(to)?;
                    }
                }
            }
        }
    }
    Ok(seen)
}

/// The combined-stack limit of a call chain.
const MAX_COMBINED: u32 = 512;

/// What a function contributes to a call chain.
struct Frame {
    /// Frame size as the verifier rounds it, after ePass.
    after: u32,
    /// The part ePass added (rounded), 0 when its slots fit the rounding.
    grew: u32,
    /// The extent is not known (a frame pointer escaped): the function
    /// cannot have been changed, and its size is whatever the original
    /// program's acceptance allows.
    unknown: bool,
}

fn frame_of(s: &StackUse, granularity: u32) -> Frame {
    let round = |b: u32| b.max(1).next_multiple_of(granularity);
    if !s.exact {
        return Frame { after: 0, grew: 0, unknown: true };
    }
    // `grew` is not "the rounded size grew": `orig` is a static bound, and
    // the depth the verifier measured can be smaller (accesses on paths it
    // proves dead), so slots placed below `orig` may lengthen the verifier's
    // chain even when the rounded static size stays. Any added slot counts.
    let (before, after) = (round(s.orig), round(if s.added { s.total } else { s.orig }));
    let grew = if s.added { after.saturating_sub(before).max(1) } else { 0 };
    Frame { after, grew, unknown: false }
}

/// Fail when ePass's added stack slots could push a call chain over the
/// verifier's limit (`check_max_stack_depth`: the frames of a chain add up,
/// each rounded to 16 bytes with the JIT and 32 without).
///
/// Only the original program's acceptance is known, not the depth the
/// verifier measured. For a function whose extent is exact, the static
/// extent is that depth. A function whose frame pointer escapes into a
/// callee has no usable bound; such a function never gains slots (there is
/// no room), so a chain through it is safe exactly when no function of the
/// chain grew after rounding: then the chain is as long as before. Any
/// other chain must fit by its computed length.
fn check_stack_chains<'h>(ctx: &Ctx<'h>, funcs: &[Compiled<'h>], edges: &FVec<'h, (u32, u32)>, kept: &[bool]) -> Result<()> {
    let emitted = |k: usize| kept.get(k).copied().unwrap_or(false);
    if !funcs.iter().enumerate().any(|(k, c)| emitted(k) && c.enc.stack.added) {
        return Ok(());
    }
    for granularity in [16u32, 32] {
        check_chains_at(ctx, funcs, edges, kept, granularity)?;
    }
    Ok(())
}

/// Chains are counted from every emitted function; a function that is not
/// emitted starts no chain, and no emitted function calls it.
fn check_chains_at<'h>(ctx: &Ctx<'h>, funcs: &[Compiled<'h>], edges: &FVec<'h, (u32, u32)>, kept: &[bool], granularity: u32) -> Result<()> {
    let heap = ctx.heap;
    let nf = funcs.len();
    // Per function, over the chains that start there: the longest chain made
    // of exact frames (`sum`, None when every chain has an unknown frame),
    // and which combinations occur: bit 0 = a chain with an unknown frame,
    // bit 1 = a chain with a function that grew; the set of occurring masks
    // is a 4-bit set. Iterated to a fixed point over the call graph; the
    // verifier forbids recursion, so it settles within `nf` rounds.
    let mut sum: FVec<'h, Option<u32>> = FVec::new(heap);
    sum.resize(nf, None)?;
    let mut masks: FVec<'h, u8> = FVec::new(heap);
    masks.resize(nf, 0)?;
    let mut settled = false;
    for _round in 0..=nf {
        ctx.tick()?;
        let mut changed = false;
        for (k, c) in funcs.iter().enumerate() {
            let fr = frame_of(&c.enc.stack, granularity);
            let own = u8::from(fr.unknown) | (u8::from(fr.grew > 0) << 1);
            let mut below: Option<u32> = Some(0);
            let mut set = 1u8 << own;
            let mut any_callee = false;
            for &(from, to) in edges.iter() {
                if from as usize != k {
                    continue;
                }
                any_callee = true;
                let cs = sum.get(to as usize).copied().flatten();
                below = match (below, cs) {
                    (Some(b), Some(c)) => Some(b.max(c)),
                    (b, None) => b,
                    (None, c) => c,
                };
                let cm = masks.get(to as usize).copied().unwrap_or(0);
                for m in 0..4u8 {
                    if cm & (1 << m) != 0 {
                        set |= 1 << (own | m);
                    }
                }
            }
            let _ = any_callee;
            let new_sum = if fr.unknown { None } else { below.map(|b| b.saturating_add(fr.after)) };
            if sum.get(k).copied().flatten() != new_sum || masks.get(k).copied() != Some(set) {
                if let Some(x) = sum.get_mut(k) {
                    *x = new_sum;
                }
                if let Some(x) = masks.get_mut(k) {
                    *x = set;
                }
                changed = true;
            }
        }
        if !changed {
            settled = true;
            break;
        }
    }
    if !settled {
        return Err(Error::unsupported("recursive call graph"));
    }
    let emitted = |k: &usize| kept.get(*k).copied().unwrap_or(false);
    let too_deep = sum.iter().enumerate().filter(|(k, _)| emitted(k)).any(|(_, s)| s.is_some_and(|d| d > MAX_COMBINED));
    // A chain with an unknown frame and a function that grew.
    let unprovable = masks.iter().enumerate().filter(|(k, _)| emitted(k)).any(|(_, &m)| m & (1 << 3) != 0);
    if too_deep || unprovable {
        return Err(Error::new(ErrorKind::NoStack, "combined stack of a call chain could exceed 512 bytes"));
    }
    Ok(())
}
