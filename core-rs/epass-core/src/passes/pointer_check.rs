//! `pointer_check` (Instrument): run-time NULL and bounds checks of pointer
//! uses, with bounds that are fixed facts.
//!
//! Three independent checks (items, `;`-separated; all three by default):
//!
//! * `null`: a pointer that a helper returns as "pointer or NULL" (by its
//!   prototype: map lookups, local storages, `bpf_ringbuf_reserve`, socket
//!   lookups and casts, ...; kfunc results are not checked, their BTF does
//!   not say `KF_RET_NULL`) is NULL-checked before it is used in pointer arithmetic or as
//!   the base of a load or store, unless the IR already has the check: a
//!   `p == 0` / `p != 0` branch whose non-NULL successor (entered only from
//!   that branch) dominates the use, or an earlier inserted check that
//!   dominates it. The verifier refuses such uses (`*_or_null` arithmetic or
//!   dereference); the check stops them where its type tracking was wrong.
//!   The guard is a compare and branch to `throw`.
//! * `stack`: a load or store through a frame pointer stays inside the
//!   512-byte frame: `[r10 + d, +size)` with `-512 <= d <= -size`. A
//!   constant `d` is decided statically (outside the frame: the access is
//!   replaced by `throw`); a variable one is checked at run time against
//!   `[lo, -size]`, `lo` the lowest address ePass's provenance analysis lets
//!   the access reach (`r10 + c + x`, `x >= 0`: `c + off`), at least the
//!   lowest address of the program's frame region (where ePass places its
//!   own slots below), so that a redirected access never lands in ePass's
//!   slots and the verifier sees no wider range than the access's own.
//! * `map`: a load or store through a map value pointer (the result of
//!   `bpf_map_lookup_elem` / `bpf_map_lookup_percpu_elem` on a map named by
//!   `ld_imm64`, or an `ld_imm64` map value) stays inside the value:
//!   `[p + d, +size)` with `0 <= d <= value_size - size`. The value size comes
//!   from `map=IMM:SIZE` items (IMM is the map's `ld_imm64` immediate, fd or
//!   index) or from the host's map facts; accesses to a map whose size is
//!   unknown are not checked (counted at `verbose`).
//!
//! **The bounds are fixed facts** (the frame size, the map's `value_size`),
//! never the verifier's range inference: a run-time check holds even when the
//! verifier's bounds of the offset are wrong.
//!
//! **Cooperative and independent checks.** The privileged verifier removes a
//! compare-and-branch check when it can decide the comparison and no other
//! branch reaches the check's target (`opt_hard_wire_dead_code_branches`,
//! `opt_remove_dead_code`): such a check costs nothing where the verifier
//! proves it, and protects nothing where the verifier's belief is wrong.
//!
//! * default (`indep=0`), **cooperative**: `if t > M -> throw` on the
//!   variable part `t` of the offset, shifted so that the valid range is
//!   `[0, M]`, with a private `throw` block per check; the access keeps its
//!   own pointer, so the verifier accepts it as before.
//! * `indep=1`, **independent**: the same guard on a copy of `t` that the
//!   verifier has been made to forget (`forget::forget_scalar`: the stack
//!   idiom when `t` is provably below 2^32, else the xor idiom with
//!   `bpf_get_prandom_u32`); the pointer is rebuilt from the checked copy,
//!   so the verifier's acceptance of the access rests on the check, and the
//!   check always executes. Stack offsets are re-aligned to the access size
//!   (a valid offset is aligned; the verifier must see it).
//! * `form=mask`, **independent, branch-free**: `t & ~((t | (M - t)) s>> 63)`
//!   (the kernel's `array_index_nospec` construction): an in-range `t` is
//!   unchanged, an out-of-range one becomes 0, the lowest valid offset. Never
//!   removed, never reported, no `throw`.
//!
//! NULL checks are always cooperative: an independent one would need the
//! dereference to depend on a scalar copy of the pointer, which BPF cannot
//! express (a pointer difference is not a NULL test; a partial reload of a
//! spilled pointer is refused).
//!
//! **Not covered**: accesses whose base is not structurally `r10 + ...` or
//! `lookup result + ...` (a pointer reloaded from memory, a phi of different
//! objects), opaque instructions (atomics), helper memory arguments (their
//! sizes are the helper's checks), pointers into other memory (context,
//! packet, ringbuf records, BTF objects), and map values of unknown size.
//!
//! Usage: `pointer_check`, `pointer_check(null)`,
//! `pointer_check(stack;map;map=3:64;indep=1)`, `pointer_check(map;form=mask)`.

use crate::analysis::{Cfg, Class, Classes, DomTree, Magnitude, Provenance, StackFact};
use crate::error::{Error, Result};
use crate::facts::RetClass;
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Callee, Cond, Function, InsnId, Op, SlotId, SymKind, Value, Width};
use crate::mem::{FVec, IdxVec};
use crate::passes::util::{has_ptr_base, items, parse_u64, split_before, sweep_dead};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "pointer_check",
    phase: Phase::Instrument,
    after: &["clamp"],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |a| parse(a).map(|_| ()),
    run,
};

const FRAME: i64 = 512;

#[derive(Clone, Copy, Debug)]
struct Opts {
    null: bool,
    stack: bool,
    map: bool,
    form: Form,
}

/// How a bounds check is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// Cooperative: a compare and branch to `throw` on the offset; the
    /// verifier removes it where it proves it redundant.
    Guard,
    /// Independent: the same guard on a copy of the offset that the verifier
    /// has been made to forget; the access uses the checked copy.
    Indep,
    /// Independent: a branch-free mask of the offset (no throw).
    Mask,
}

fn parse(a: Option<&str>) -> Result<Opts> {
    let bad = || Error::invalid_input("pointer_check: bad option");
    let mut o = Opts { null: false, stack: false, map: false, form: Form::Guard };
    let mut any = false;
    for it in items(a) {
        match it {
            "null" => (o.null, any) = (true, true),
            "stack" => (o.stack, any) = (true, true),
            "map" => (o.map, any) = (true, true),
            "indep=0" => o.form = Form::Guard,
            "indep=1" => o.form = Form::Indep,
            "form=mask" => o.form = Form::Mask,
            s => {
                let (k, v) = s.strip_prefix("map=").and_then(|r| r.split_once(':')).ok_or_else(bad)?;
                let (k, v) = (parse_u64(k).ok_or_else(bad)?, parse_u64(v).ok_or_else(bad)?);
                if k > u64::from(u32::MAX) || v == 0 || v > u64::from(u32::MAX) {
                    return Err(bad());
                }
            }
        }
    }
    if !any {
        (o.null, o.stack, o.map) = (true, true, true);
    }
    Ok(o)
}

/// `map=IMM:SIZE` from the options, else the host's facts.
fn value_size(arg: Option<&str>, cx: &PassCx<'_, '_>, imm: u32) -> Option<u64> {
    for it in items(arg) {
        if let Some((k, v)) = it.strip_prefix("map=").and_then(|r| r.split_once(':')) {
            if parse_u64(k) == Some(u64::from(imm)) {
                return parse_u64(v);
            }
        }
    }
    cx.facts.map_value_size(imm).map(u64::from)
}

/// `base + scalars + fixed`, walking 64-bit `add`s.
struct Chain<'h> {
    base: Value,
    scalars: FVec<'h, Value>,
    fixed: u64,
}

fn decompose<'h>(f: &Function<'h>, classes: &Classes<'h>, v: Value) -> Result<Chain<'h>> {
    let mut ch = Chain { base: v, scalars: FVec::new(f.heap()), fixed: 0 };
    let mut cur = v;
    for _ in 0..32 {
        let Value::Insn(i) = cur else { break };
        let Op::Bin { op: BinOp::Add, w: Width::W64 } = f.op(i)? else { break };
        let (a, b) = (f.operand(i, 0)?, f.operand(i, 1)?);
        if let Value::Const(c) = b {
            ch.fixed = ch.fixed.wrapping_add(c);
            cur = a;
            continue;
        }
        if let Value::Const(c) = a {
            ch.fixed = ch.fixed.wrapping_add(c);
            cur = b;
            continue;
        }
        let (pa, pb) = (has_ptr_base(f, classes, a, 16)?, has_ptr_base(f, classes, b, 16)?);
        if pa && !pb {
            ch.scalars.push(b)?;
            cur = a;
        } else if pb && !pa {
            ch.scalars.push(a)?;
            cur = b;
        } else {
            break;
        }
    }
    ch.base = cur;
    Ok(ch)
}

/// The map `ld_imm64` immediate and the constant offset into the value, if `v`
/// is a map value base: a lookup on a map named by `ld_imm64`, or an
/// `ld_imm64` map value.
fn map_base(f: &Function<'_>, v: Value) -> Result<Option<(u32, u64)>> {
    let Value::Insn(i) = v else { return Ok(None) };
    Ok(match f.op(i)? {
        Op::Call { callee: Callee::Helper(1 | 195), .. } => match f.operand(i, 0)? {
            Value::Insn(m) => match f.op(m)? {
                Op::LdSym { kind: SymKind::MapFd | SymKind::MapIdx, imm } => Some((imm as u32, 0)),
                _ => None,
            },
            _ => None,
        },
        Op::LdSym { kind: SymKind::MapValueFd | SymKind::MapValueIdx, imm } => Some((imm as u32, imm >> 32)),
        _ => None,
    })
}

#[derive(Clone, Copy, Debug)]
enum Act {
    /// `if v == 0 -> throw` before `i`.
    Null(InsnId, Value),
    /// The access always leaves its object.
    Bad(InsnId),
    /// Keep the access `[base + scalars + fixed + off, +size)` within
    /// `[lo, hi]` of `base` for the offset `fixed + off + scalars` (`lo <= hi`,
    /// both relative to `base`): `base` is `r10` or the map value.
    /// `align`: the access must be aligned to it (stack accesses: their size).
    Bound { i: InsnId, base: Value, lo: i64, hi: i64, align: u64 },
}

#[derive(Default)]
struct Stats {
    null: u32,
    null_ok: u32,
    bounds: u32,
    bounds_ok: u32,
    bad: u32,
    unknown_size: u32,
    locked: u32,
    /// Frame accesses whose base is not structurally `r10 + ...`.
    unstructured: u32,
}

/// Helpers whose prototype returns a pointer that may be NULL (`ret_type`
/// `RET_PTR_TO_*_OR_NULL` or with `PTR_MAYBE_NULL`, Linux 6.12): map lookups,
/// the local storages, ringbuf reservations, socket lookups and casts,
/// `per_cpu_ptr`, `kptr_xchg`, `dynptr_data`, `sock_from_file`.
const OR_NULL: [i32; 24] = [1, 84, 85, 95, 96, 98, 99, 107, 131, 136, 137, 138, 139, 140, 145, 153, 156, 162, 178, 194, 195, 196, 203, 210];

/// Call results that may be NULL: by the helper prototype, or a host
/// signature that says `MapValueOrNull` / `MemOrNull`. A kfunc's BTF does not
/// say whether it may return NULL (`KF_RET_NULL`): kfunc results are not
/// checked.
fn nullable_root(f: &Function<'_>, cx: &PassCx<'_, '_>, v: Value) -> Result<bool> {
    let Value::Insn(i) = v else { return Ok(false) };
    Ok(match f.op(i)? {
        Op::Call { callee: Callee::Helper(id), .. } => {
            OR_NULL.contains(&id) || matches!(cx.facts.helper(id).map(|s| s.ret), Some(RetClass::MapValueOrNull | RetClass::MemOrNull))
        }
        _ => false,
    })
}

/// Blocks entered only on the non-NULL side of a `v ==/!= 0` branch: `(v, block)`.
fn nonnull_edges<'h>(f: &Function<'h>, cfg: &Cfg<'h>, cx: &PassCx<'_, 'h>, out: &mut FVec<'h, (Value, BlockId)>) -> Result<()> {
    for &b in cfg.rpo() {
        cx.ctx.tick()?;
        let Some(t) = f.terminator(b)? else { continue };
        let Op::CondBr { cond, w: Width::W64, t: bt, f: bf } = f.op(t)? else { continue };
        let (x, y) = (f.operand(t, 0)?, f.operand(t, 1)?);
        let v = match (x, y) {
            (v, Value::Const(0)) | (Value::Const(0), v) => v,
            _ => continue,
        };
        let s = match cond {
            Cond::Eq => bf,
            Cond::Ne => bt,
            _ => continue,
        };
        if bt != bf && f.preds(s)?.len() == 1 {
            out.push((v, s))?;
        }
    }
    Ok(())
}

/// Instructions before which a `bpf_spin_lock` may be held (some path from
/// a `bpf_spin_lock` call reaches them without a `bpf_spin_unlock`). A
/// `throw` there is rejected by the verifier (`bpf_spin_unlock is missing`),
/// so the checks that branch to `throw` are not placed there.
pub(crate) fn spin_locked<'h>(f: &Function<'h>, cfg: &Cfg<'h>, cx: &PassCx<'_, 'h>) -> Result<Option<IdxVec<'h, InsnId, bool>>> {
    let call = |op: Op| match op {
        Op::Call { callee: Callee::Helper(93), .. } => Some(true),
        Op::Call { callee: Callee::Helper(94), .. } => Some(false),
        _ => None,
    };
    let mut any = false;
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            any |= call(f.op(i)?) == Some(true);
        }
    }
    if !any {
        return Ok(None);
    }
    let mut out: IdxVec<'h, BlockId, bool> = IdxVec::filled(f.heap(), f.block_id_bound(), false)?;
    let mut held: IdxVec<'h, InsnId, bool> = IdxVec::filled(f.heap(), f.insn_id_bound(), false)?;
    let mut changed = true;
    while changed {
        changed = false;
        for &b in cfg.rpo() {
            cx.ctx.tick()?;
            let mut cur = false;
            for &p in f.preds(b)? {
                cur |= cfg.is_reachable(p) && *out.at(p)?;
            }
            for i in f.iter_block(b) {
                *held.at_mut(i)? = cur;
                if let Some(l) = call(f.op(i)?) {
                    cur = l;
                }
            }
            if *out.at(b)? != cur {
                *out.at_mut(b)? = cur;
                changed = true;
            }
        }
    }
    Ok(Some(held))
}

pub(crate) fn is_locked(held: &Option<IdxVec<'_, InsnId, bool>>, i: InsnId) -> bool {
    held.as_ref().is_some_and(|h| h.get(i).copied().unwrap_or(false))
}

#[inline(never)]
fn plan<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>, o: Opts, acts: &mut FVec<'h, Act>, st: &mut Stats) -> Result<()> {
    let cfg = Cfg::compute(f, cx.ctx)?;
    let dom = DomTree::compute(f, &cfg, cx.ctx)?;
    let ret = |op: &Op| match op {
        Op::Call { callee: Callee::Helper(id), .. } => cx.facts.helper(*id).map_or(RetClass::Scalar, |s| s.ret),
        Op::Call { callee: Callee::Kfunc { btf_id, fd_idx }, .. } => cx.facts.kfunc(*btf_id, *fd_idx).map_or(RetClass::Scalar, |s| s.ret),
        _ => RetClass::Scalar,
    };
    let classes = Classes::compute(f, &cfg, cx.ctx, &ret)?;
    let mag = Magnitude::compute(f, &cfg, cx.ctx)?;
    let prov = Provenance::compute(f, &cfg, &mag, cx.ctx)?;
    // The program's own frame region: a variable-offset access is kept in
    // [lowest, -size], not in the whole frame, so a masked access never lands
    // in the ePass slots that codegen places below the program's frame.
    let ext = crate::analysis::frame_extent(f, &prov, &cfg, cx.ctx)?;
    let frame_lo = if ext.unknown { -FRAME } else { ext.lowest.clamp(-FRAME, 0) };
    let held = spin_locked(f, &cfg, cx)?;
    // a check that can throw is not placed where a spin lock may be held
    let throws_ok = |i: InsnId, st: &mut Stats| {
        let ok = !is_locked(&held, i);
        if !ok {
            st.locked += 1;
        }
        ok
    };
    // non-NULL regions: original checks, then the checks this pass inserts
    let mut safe: FVec<'h, (Value, BlockId)> = FVec::new(f.heap());
    // (value, instruction) of inserted NULL checks
    let mut guarded: FVec<'h, (Value, InsnId)> = FVec::new(f.heap());
    if o.null {
        nonnull_edges(f, &cfg, cx, &mut safe)?;
    }
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let op = f.op(i)?;
            // NULL: pointer arithmetic and dereference bases
            if o.null {
                let n = match op {
                    Op::Bin { op: BinOp::Add | BinOp::Sub, w: Width::W64 } => 2,
                    Op::Load { .. } | Op::Store { .. } => 1,
                    _ => 0,
                };
                for k in 0..n {
                    let v = f.operand(i, k)?;
                    if !nullable_root(f, cx, v)? {
                        continue;
                    }
                    let mut ok = safe.iter().any(|&(sv, sb)| sv == v && dom.dominates(sb, b));
                    for &(gv, gi) in guarded.iter() {
                        if gv != v {
                            continue;
                        }
                        let gb = f.insn(gi)?.block();
                        // an earlier check in the same block, or in a dominating one
                        ok |= if gb == b { true } else { dom.dominates(gb, b) };
                    }
                    if ok {
                        st.null_ok += 1;
                    } else if throws_ok(i, st) {
                        st.null += 1;
                        acts.push(Act::Null(i, v))?;
                        guarded.push((v, i))?;
                    }
                }
            }
            let (size, off) = match op {
                Op::Load { size, off, .. } | Op::Store { size, off } => (i64::from(size.bytes()), i64::from(off)),
                _ => continue,
            };
            let base = f.operand(i, 0)?;
            // stack
            if o.stack {
                match prov.of(base) {
                    StackFact::Stack { lo, exact: true } => {
                        let d = lo.saturating_add(off);
                        if d >= -FRAME && d <= -size {
                            st.bounds_ok += 1;
                        } else if throws_ok(i, st) {
                            st.bad += 1;
                            acts.push(Act::Bad(i))?;
                        }
                        continue;
                    }
                    StackFact::NotStack => {}
                    // structurally `r10 + scalars + constant`
                    fact if decompose(f, &classes, base)?.base == Value::FramePtr => {
                        if o.form == Form::Mask || throws_ok(i, st) {
                            st.bounds += 1;
                            // the lowest address the access can reach, by ePass's provenance (`r10 + c + x`
                            // with `x >= 0`: `c + off`), else the program's frame region; stack accesses
                            // are aligned to their size (the verifier requires it): rounded up to the size
                            let reach = match fact {
                                StackFact::Stack { lo, .. } => lo.saturating_add(off).max(frame_lo),
                                _ => frame_lo,
                            };
                            let lo = -((-reach.min(-size)) / size * size);
                            acts.push(Act::Bound { i, base: Value::FramePtr, lo, hi: -size, align: size as u64 })?;
                        }
                        continue;
                    }
                    // a frame pointer of another shape (a phi of frame pointers): the offset cannot be checked
                    _ if classes.of(base).class == Class::Stack => {
                        st.unstructured += 1;
                        continue;
                    }
                    _ => {}
                }
            }
            if o.map {
                let ch = decompose(f, &classes, base)?;
                let Some((imm, voff)) = map_base(f, ch.base)? else { continue };
                let Some(vs) = value_size(arg, cx, imm) else {
                    st.unknown_size += 1;
                    continue;
                };
                let vs = i64::try_from(vs).map_err(|_| Error::internal("pointer_check: size"))?;
                // offsets relative to the map value pointer `ch.base` (an ld_imm64 map value already points `voff` in)
                let (lo, hi) = (-(voff as i64), vs - size - voff as i64);
                if ch.scalars.is_empty() {
                    let d = (ch.fixed as i64).saturating_add(off);
                    if d >= lo && d <= hi {
                        st.bounds_ok += 1;
                    } else if throws_ok(i, st) {
                        st.bad += 1;
                        acts.push(Act::Bad(i))?;
                    }
                } else if lo > hi {
                    if throws_ok(i, st) {
                        st.bad += 1;
                        acts.push(Act::Bad(i))?;
                    }
                } else if o.form == Form::Mask || throws_ok(i, st) {
                    st.bounds += 1;
                    acts.push(Act::Bound { i, base: ch.base, lo, hi, align: 1 })?;
                }
            }
        }
    }
    Ok(())
}

struct Emit {
    err: Option<BlockId>,
    /// Every guard gets its own `throw` block: a cooperative guard whose
    /// target is also reached by another branch survives the verifier's
    /// dead-code removal even when it is redundant.
    per_guard: bool,
    /// The slot of the stack idiom of `forget` (independent checks).
    fslot: Option<SlotId>,
}

fn err_block<'h>(f: &mut Function<'h>, em: &mut Emit, origin: Option<u32>) -> Result<BlockId> {
    if let (Some(e), false) = (em.err, em.per_guard) {
        return Ok(e);
    }
    let e = f.add_block()?;
    let t = f.insert(At::End(e), Op::Throw, &[])?;
    f.set_origin(t, origin)?;
    if !em.per_guard {
        em.err = Some(e);
    }
    Ok(e)
}

fn bin<'h>(f: &mut Function<'h>, at: At, origin: Option<u32>, op: BinOp, a: Value, b: Value) -> Result<Value> {
    let id = f.insert(at, Op::Bin { op, w: Width::W64 }, &[a, b])?;
    f.set_origin(id, origin)?;
    Ok(Value::Insn(id))
}

/// Branch to `throw` when `a cond b`, in front of `i`.
fn guard<'h>(f: &mut Function<'h>, em: &mut Emit, i: InsnId, cond: Cond, a: Value, b: Value) -> Result<()> {
    let origin = f.insn(i)?.origin;
    let (head, tail) = split_before(f, i)?;
    let e = err_block(f, em, origin)?;
    let c = f.insert(At::End(head), Op::CondBr { cond, w: Width::W64, t: e, f: tail }, &[a, b])?;
    f.set_origin(c, origin)?;
    Ok(())
}

/// Bound the variable part of the access offset so that the access is at
/// `base + d` with `lo <= d <= hi`, and rebuild the pointer from the checked
/// offset. Returns false when the access has no variable part on `base`.
#[allow(clippy::too_many_arguments)]
fn bound<'h>(f: &mut Function<'h>, em: &mut Emit, classes: &Classes<'h>, mag: &Magnitude<'h>, i: InsnId, base: Value, (lo, hi, align): (i64, i64, u64), form: Form) -> Result<bool> {
    let origin = f.insn(i)?.origin;
    let off = match f.op(i)? {
        Op::Load { off, .. } | Op::Store { off, .. } => i64::from(off),
        _ => return Err(Error::internal("pointer_check: access")),
    };
    let v = f.operand(i, 0)?;
    let ch = decompose(f, classes, v)?;
    let Some(&first) = ch.scalars.first() else { return Ok(false) };
    if ch.base != base {
        return Ok(false);
    }
    let at = At::Before(i);
    let mut s = first;
    for &x in ch.scalars.iter().skip(1) {
        s = bin(f, at, origin, BinOp::Add, s, x)?;
    }
    // valid: lo <= fixed + off + s <= hi, i.e. t = s - (lo - fixed - off) in [0, m]
    let shift = lo.wrapping_sub(ch.fixed as i64).wrapping_sub(off);
    let m = hi.wrapping_sub(lo) as u64;
    let mut t = bin(f, at, origin, BinOp::Sub, s, Value::Const(shift as u64))?;
    match form {
        // Cooperative: the guard only; the access keeps its own pointer, so the
        // verifier accepts it exactly as before (and removes the guard where it
        // proves it).
        Form::Guard => {
            guard(f, em, i, Cond::Ugt, t, Value::Const(m))?;
            return Ok(true);
        }
        Form::Indep => {
            // the check is on a copy the verifier knows nothing about, and the
            // access uses that copy: its acceptance rests on the check
            // the stack idiom is exact only below 2^32: t = s + |shift| with s < 2^31 and |shift| < 2^31
            let small = shift <= 0 && shift > -(1i64 << 31) && mag.bits(s) <= 31;
            t = crate::passes::forget::forget_scalar(f, &mut em.fslot, at, t, small, origin)?;
            guard(f, em, i, Cond::Ugt, t, Value::Const(m))?;
        }
        Form::Mask => {
            let r = bin(f, at, origin, BinOp::Sub, Value::Const(m), t)?;
            let r = bin(f, at, origin, BinOp::Or, r, t)?;
            let r = bin(f, at, origin, BinOp::Xor, r, Value::Const(u64::MAX))?;
            let r = bin(f, at, origin, BinOp::AShr, r, Value::Const(63))?;
            t = bin(f, at, origin, BinOp::And, t, r)?;
        }
    }
    // t is in [0, m] now; the mask by the next 2^k - 1 changes nothing and
    // lets ePass's own analyses see a non-negative offset (so the frame extent
    // stays bounded and codegen keeps room for its slots). Its low bits are
    // cleared to the access's alignment: a valid offset is aligned, and the
    // verifier, which knows nothing about a forgotten copy, needs to see it.
    let ones = if m == 0 { 0 } else { u64::MAX >> m.leading_zeros() } & !(align.max(1) - 1);
    let t = bin(f, at, origin, BinOp::And, t, Value::Const(ones))?;
    // Rebuild the pointer as `(base + (lo - off)) + t`: the access is then at
    // `base + lo + t`. Adding `t + shift` instead would add a negative constant
    // to a scalar, which loses the scalar's unsigned bounds in the verifier
    // ("unbounded memory access"); a constant added to the pointer stays in
    // its fixed offset.
    let k = lo.wrapping_sub(off);
    let q = if k == 0 { ch.base } else { bin(f, at, origin, BinOp::Add, ch.base, Value::Const(k as u64))? };
    let p = bin(f, at, origin, BinOp::Add, q, t)?;
    f.set_operand(i, 0, p)?;
    sweep_dead(f, v)?;
    Ok(true)
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let o = parse(arg)?;
    let mut acts: FVec<'h, Act> = FVec::new(f.heap());
    let mut st = Stats::default();
    plan(f, cx, arg, o, &mut acts, &mut st)?;
    if acts.is_empty() {
        log(cx, &st, o);
        return Ok(());
    }
    let mut em = Emit { err: None, per_guard: true, fslot: None };
    let mut bad = false;
    // the classes and magnitudes of the original values (computed once; the edits only add values)
    let cfg = Cfg::compute(f, cx.ctx)?;
    let ret = |op: &Op| match op {
        Op::Call { callee: Callee::Helper(id), .. } => cx.facts.helper(*id).map_or(RetClass::Scalar, |s| s.ret),
        Op::Call { callee: Callee::Kfunc { btf_id, fd_idx }, .. } => cx.facts.kfunc(*btf_id, *fd_idx).map_or(RetClass::Scalar, |s| s.ret),
        _ => RetClass::Scalar,
    };
    let classes = Classes::compute(f, &cfg, cx.ctx, &ret)?;
    let mag = Magnitude::compute(f, &cfg, cx.ctx)?;
    drop(cfg);
    for &a in acts.iter() {
        cx.ctx.tick()?;
        match a {
            Act::Null(i, v) => guard(f, &mut em, i, Cond::Eq, v, Value::Const(0))?,
            Act::Bad(i) => {
                let origin = f.insn(i)?.origin;
                let (head, _) = split_before(f, i)?;
                let e = err_block(f, &mut em, origin)?;
                let t = f.insert(At::End(head), Op::Br { target: e }, &[])?;
                f.set_origin(t, origin)?;
                bad = true;
            }
            Act::Bound { i, base, lo, hi, align } => {
                if !bound(f, &mut em, &classes, &mag, i, base, (lo, hi, align), o.form)? {
                    st.unstructured += 1;
                    st.bounds = st.bounds.saturating_sub(1);
                }
            }
        }
    }
    if bad {
        crate::ir::cleanup::remove_unreachable(f, cx.ctx)?;
    }
    log(cx, &st, o);
    Ok(())
}

fn log(cx: &PassCx<'_, '_>, st: &Stats, o: Opts) {
    let form = match o.form {
        Form::Guard => "cooperative",
        Form::Indep => "independent",
        Form::Mask => "independent mask",
    };
    crate::ctx_log!(
        cx.ctx,
        crate::Level::Info,
        "pointer_check: {} NULL checks inserted (cooperative), {} discharged; {} bounds checks inserted ({}), {} discharged, {} always out of bounds (throw), {} map accesses of unknown value size, {} frame accesses not structurally r10 + offset, {} checks not placed under a spin lock\n",
        st.null,
        st.null_ok,
        st.bounds,
        form,
        st.bounds_ok,
        st.bad,
        st.unknown_size,
        st.unstructured,
        st.locked
    );
}
