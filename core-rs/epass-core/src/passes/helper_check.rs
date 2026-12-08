//! `helper_check` (Instrument): run-time checks of helper calls against the helper's prototype.
//!
//! Port of the helper part of the C prototype's `pointer_check` pass, with the bounds taken from the
//! helper's prototype instead of the verifier's state of the program. Two parts, enabled separately:
//!
//! * **args**, before the call: an argument the prototype requires to be a pointer that is not NULL
//!   (every prototype of the helper id has a non-`MAYBE_NULL` pointer kind there) must not be 0; a size
//!   argument (`ARG_CONST_SIZE[_OR_ZERO]`) must lie in `[1, BPF_MAX_VAR_SIZ - 1]` (`[0, ...]` with
//!   `_OR_ZERO`), the range `check_mem_size_reg` enforces.
//! * **ret**, after the call: the return value lies in the range the helper's contract fixes:
//!   `[-MAX_ERRNO, size argument]` (signed) for the helpers whose result the verifier itself assumes to be
//!   bounded by their size argument (`do_refine_retval_range`: `probe_read_str` and its user/kernel forms,
//!   `get_stack`, `get_task_stack`), `[-MAX_ERRNO, 0]` for the helpers whose documented result is
//!   "0 on success, or a negative error" and whose implementation provably returns only 0 or an errno
//!   constant. The table (`helper_contract.rs`) is generated from the kernel sources by
//!   `scripts/gen_helper_contract.py`, which states the rules; helpers it cannot decide are not checked.
//!
//! A violated check `throw`s: the program returns `throw_ret` (in a subprogram, the subprogram returns it
//! to its caller, as with every `throw`).
//!
//! **What v2 discharges statically** (not emitted; counted at `verbose`): a non-NULL check on a frame
//! address, the context, a map or map value reference (`ld_imm64`), and on a value that a dominating
//! `if v == 0` / `if v != 0` branch has already excluded; a size bound that a constant or the
//! `Magnitude` analysis proves (`noelide` turns this off).
//!
//! **Where.** The main function only (`sub`: also subprograms, where `throw` returns to the caller, which
//! goes on), and never where the program may hold a reference that `throw` cannot release (a socket, a
//! kptr, a ring-buffer dynptr, a spin lock, anything after a kfunc call): the verifier rejects a program
//! that can exit holding one.
//!
//! **Two forms.** *Cooperative* (default): a plain compare. A load with `CAP_BPF` hard-wires a compare
//! whose outcome the verifier knows and removes the dead code: the size checks (proven before the call is
//! accepted), a non-NULL check on a pointer type the verifier knows to be non-NULL (`reg_not_null`), and a
//! length check with a constant size go; such a check does **not** protect against an error in that
//! inference. The errno checks stay (the verifier assumes nothing about a `RET_INTEGER` result), and so
//! do length checks with a variable size and non-NULL checks on packet pointers.
//! *Independent* (`indep[=1|xor|rand]`): the compare is on a copy the verifier has been made to forget
//! (`rt_guard::Forgetter`, the `forget` pass's idioms), so it always executes. A result check's copy
//! replaces the result for everything after the call; a size check's copy is only compared (the call keeps
//! the value: the prototype's bound is far above the memory size the verifier also needs); a non-NULL
//! check compares `p + z` (`z` = 0, unknown to the verifier) where pointer arithmetic is allowed (`p`
//! kinds; `q` kinds stay cooperative), which needs a load with `CAP_PERFMON`. `noptr` drops the non-NULL
//! checks (a load with `CAP_BPF` alone refuses any pointer compare the verifier cannot decide).
//!
//! Options (`,`-separated): `args`, `ret` (default: both), `ids=<id>[+<id>...]` (only these helpers),
//! `indep[=1|xor|rand]`, `noptr`, `noelide`, `sub` (also check subprograms; see above).

use crate::analysis::{Cfg, Class, Classes, DomTree, Magnitude, UpperZero};
use crate::error::{Error, Result};
use crate::facts::RetClass;
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Callee, Cond, Function, InsnId, Op, SymKind, Value, Width};
use crate::mem::{FVec, IdxVec};
use crate::passes::helper_contract::{contract, MAX_ERRNO, MAX_VAR_SIZ};
use crate::passes::rt_guard::{kv_items, parse_indep, Forgetter, Guards, Indep};
use crate::passes::util::parse_u64;
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "helper_check",
    phase: Phase::Instrument,
    after: &[],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |a| parse(a).map(|_| ()),
    run,
};

#[derive(Clone, Copy, Debug)]
struct Opts {
    args: bool,
    ret: bool,
    /// Bit `id` set: check helper `id` (all when `None`).
    ids: Option<[u64; 4]>,
    indep: Option<Indep>,
    elide: bool,
    sub: bool,
    /// Non-NULL checks on pointer arguments (`noptr` turns them off).
    ptr: bool,
}

fn parse(arg: Option<&str>) -> Result<Opts> {
    let bad = || Error::invalid_input("helper_check: bad option");
    let mut o = Opts { args: false, ret: false, ids: None, indep: None, elide: true, sub: false, ptr: true };
    for (k, v) in kv_items(arg) {
        match (k, v) {
            ("args", None) => o.args = true,
            ("ret", None) => o.ret = true,
            ("indep", v) => o.indep = parse_indep(v.or(Some("1"))).ok_or_else(bad)?,
            ("noelide", None) => o.elide = false,
            ("sub", None) => o.sub = true,
            ("noptr", None) => o.ptr = false,
            ("ids", Some(list)) => {
                let mut m = [0u64; 4];
                for s in list.split('+') {
                    let id = parse_u64(s).filter(|&i| i < 256).ok_or_else(bad)?;
                    let w = m.get_mut((id / 64) as usize).ok_or_else(bad)?;
                    *w |= 1u64 << (id % 64);
                }
                o.ids = Some(m);
            }
            _ => return Err(bad()),
        }
    }
    if !o.args && !o.ret {
        o.args = true;
        o.ret = true;
    }
    Ok(o)
}

fn selected(o: &Opts, id: i32) -> bool {
    match o.ids {
        None => true,
        Some(m) => u64::try_from(id)
            .ok()
            .and_then(|i| m.get((i / 64) as usize).map(|w| w >> (i % 64) & 1 == 1))
            .unwrap_or(false),
    }
}

/// What a check is about: argument `k` of the call (`ptr`: a non-NULL check, `Some(true)` when every
/// register type the verifier accepts there allows pointer arithmetic), or its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Subject {
    Arg { k: usize, ptr: Option<bool> },
    Ret,
}

/// One check to emit: `subject cond b` throws.
#[derive(Clone, Copy, Debug)]
struct Check {
    call: InsnId,
    subject: Subject,
    cond: Cond,
    a: Value,
    b: Value,
}

/// `v` is not NULL on every path to block `at`: a pointer class that is never NULL, or a dominating
/// `if v ==/!= 0` whose non-NULL successor is entered only from that branch and dominates `at`.
fn nonnull_static(f: &Function<'_>, cx: &PassCx<'_, '_>, classes: &Classes<'_>, dom: &DomTree<'_>, v: Value, at: BlockId) -> Result<bool> {
    let c = classes.of(v);
    if !c.nullable && matches!(c.class, Class::Ctx | Class::Stack | Class::Map | Class::MapValue | Class::Mem) {
        return Ok(true);
    }
    // `v` itself or its pointer base, `v = base + constant` (a kernel or frame pointer plus a small
    // constant is never 0)
    let mut base = v;
    for _ in 0..16 {
        let Value::Insn(i) = base else { break };
        let Op::Bin { op: BinOp::Add, w: Width::W64 } = f.op(i)? else { break };
        match (f.operand(i, 0)?, f.operand(i, 1)?) {
            (x, Value::Const(_)) | (Value::Const(_), x) => base = x,
            _ => break,
        }
    }
    // a frame slot address, a map, map value or function reference (`ld_imm64`) is never NULL
    if let Value::Insn(d) = base {
        if let Op::LdSym { kind: SymKind::MapFd | SymKind::MapIdx | SymKind::MapValueFd | SymKind::MapValueIdx | SymKind::Func, .. }
        | Op::SlotAddr { .. } = f.op(d)?
        {
            return Ok(true);
        }
    }
    if matches!(base, Value::FramePtr) {
        return Ok(true);
    }
    let mut b = at;
    // up the dominator tree; the entry block is its own immediate dominator
    while let Some(d) = dom.idom(b).filter(|&d| d != b) {
        cx.ctx.tick()?;
        if let Some(t) = f.terminator(d)? {
            if let Op::CondBr { cond: cond @ (Cond::Eq | Cond::Ne), w: Width::W64, t: tt, f: ff } = f.op(t)? {
                let (x, y) = (f.operand(t, 0)?, f.operand(t, 1)?);
                let tested = match (x, y) {
                    (x, Value::Const(0)) | (Value::Const(0), x) => Some(x),
                    _ => None,
                };
                if let Some(x) = tested {
                    if x == v || x == base {
                        let nn = if cond == Cond::Eq { ff } else { tt };
                        if tt != ff && f.preds(nn)? == [d] && dom.dominates(nn, at) {
                            return Ok(true);
                        }
                    }
                }
            }
        }
        b = d;
    }
    Ok(false)
}

/// References that `throw` cannot release (`lower_throw` releases only `bpf_ringbuf_reserve`
/// reservations): a socket from `sk_lookup_tcp`/`sk_lookup_udp`/`skc_lookup_tcp`, a kptr from `kptr_xchg`,
/// a ring-buffer dynptr from `ringbuf_reserve_dynptr`, a held spin lock, and whatever a kfunc may acquire
/// (an object, an iterator, the RCU read lock: the facts do not say which kfuncs acquire, so every kfunc
/// call counts). The verifier rejects a program that can exit holding one, so no check is placed where one
/// may be held.
const HELD_SOCK: u8 = 1;
const HELD_KPTR: u8 = 2;
const HELD_DYNPTR: u8 = 4;
const HELD_LOCK: u8 = 8;
const HELD_KFUNC: u8 = 16;

fn held_transfer(op: Op, s: u8) -> u8 {
    match op {
        Op::Call { callee: Callee::Helper(id), .. } => match id {
            84 | 85 | 99 => s | HELD_SOCK,
            194 => s | HELD_KPTR,
            198 => s | HELD_DYNPTR,
            93 => s | HELD_LOCK,
            // one spin lock at a time: the unlock releases it
            94 => s & !HELD_LOCK,
            _ => s,
        },
        Op::Call { callee: Callee::Kfunc { .. }, .. } => s | HELD_KFUNC,
        _ => s,
    }
}

/// For every block, the references that may be held on entry (a forward may-analysis: union over the
/// predecessors; a socket, kptr, dynptr or kfunc acquisition, once made, is assumed held on every later
/// path). A worklist: each block's set only grows, by at most 5 bits, so each block is processed at most
/// 6 times.
fn held_on_entry<'h>(f: &Function<'h>, cfg: &Cfg<'h>, cx: &PassCx<'_, 'h>) -> Result<IdxVec<'h, BlockId, u8>> {
    let mut inb: IdxVec<'h, BlockId, u8> = IdxVec::filled(f.heap(), f.block_id_bound(), 0)?;
    let mut queued: IdxVec<'h, BlockId, bool> = IdxVec::filled(f.heap(), f.block_id_bound(), false)?;
    let mut work: FVec<'h, BlockId> = FVec::new(f.heap());
    for &b in cfg.rpo().iter().rev() {
        work.push(b)?;
        if let Some(q) = queued.get_mut(b) {
            *q = true;
        }
    }
    while let Some(b) = work.pop() {
        if let Some(q) = queued.get_mut(b) {
            *q = false;
        }
        let mut s = inb.get(b).copied().unwrap_or(0);
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            s = held_transfer(f.op(i)?, s);
        }
        for &n in f.successors(b)?.as_slice() {
            let grew = match inb.get_mut(n) {
                Some(x) if *x | s != *x => {
                    *x |= s;
                    true
                }
                _ => false,
            };
            if grew && queued.get(n).is_some_and(|q| !*q) {
                work.push(n)?;
                if let Some(q) = queued.get_mut(n) {
                    *q = true;
                }
            }
        }
    }
    Ok(inb)
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let o = parse(arg)?;
    // `throw` in a subprogram returns `throw_ret` to the caller, which goes on: the check would not stop
    // the program, and the caller then runs a path the original never takes (with a result that may mean
    // success). Subprograms are checked only on request.
    if f.is_sub() && !o.sub {
        return Ok(());
    }
    let cfg = Cfg::compute(f, cx.ctx)?;
    let dom = DomTree::compute(f, &cfg, cx.ctx)?;
    let ret = |op: &Op| match op {
        Op::Call { callee: Callee::Helper(id), .. } => cx.facts.helper(*id).map_or(RetClass::Scalar, |s| s.ret),
        _ => RetClass::Scalar,
    };
    let classes = Classes::compute(f, &cfg, cx.ctx, &ret)?;
    let mag = Magnitude::compute(f, &cfg, cx.ctx)?;
    let held = held_on_entry(f, &cfg, cx)?;
    let mut todo: FVec<'h, Check> = FVec::new(f.heap());
    let (mut discharged, mut skipped) = (0u32, 0u32);
    for &b in cfg.rpo() {
        let mut s = held.get(b).copied().unwrap_or(0);
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let op = f.op(i)?;
            let before = s;
            s = held_transfer(op, s);
            let Op::Call { callee: Callee::Helper(id), .. } = op else { continue };
            if !selected(&o, id) {
                continue;
            }
            // a throw in front of the call must not leave with a reference held before it, one after the
            // call none held after it
            let (args_ok, ret_ok) = (before == 0, s == 0);
            let (args, rk) = contract(id);
            if (o.args && !args_ok && args != *b"ooooo") || (o.ret && !ret_ok && rk[0] != b'-') {
                skipped += 1;
            }
            let n = f.operand_count(i)?;
            if o.args && args_ok {
                for (k, &kind) in args.iter().enumerate().take(n) {
                    let v = f.operand(i, k)?;
                    if matches!(v, Value::Undef) {
                        continue;
                    }
                    match kind {
                        b'p' | b'q' => {
                            if o.elide && nonnull_static(f, cx, &classes, &dom, v, b)? {
                                discharged += 1;
                            } else if o.ptr {
                                let subject = Subject::Arg { k, ptr: Some(kind == b'p') };
                                todo.push(Check { call: i, subject, cond: Cond::Eq, a: v, b: Value::Const(0) })?;
                            }
                        }
                        b's' | b'z' => {
                            if o.elide && mag.bits(v) <= 29 {
                                discharged += 1;
                            } else {
                                todo.push(Check { call: i, subject: Subject::Arg { k, ptr: None }, cond: Cond::Ugt, a: v, b: Value::Const(MAX_VAR_SIZ - 1) })?;
                            }
                            if kind == b's' {
                                if o.elide && matches!(v, Value::Const(c) if c != 0) {
                                    discharged += 1;
                                } else {
                                    todo.push(Check { call: i, subject: Subject::Arg { k, ptr: None }, cond: Cond::Eq, a: v, b: Value::Const(0) })?;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            if o.ret && ret_ok {
                let r = Value::Insn(i);
                let hi = match rk {
                    [b'E', _] => Some(Value::Const(0)),
                    [b'L', k @ b'1'..=b'5'] => {
                        let k = usize::from(k - b'1');
                        if k < n {
                            Some(f.operand(i, k)?)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(hi) = hi {
                    todo.push(Check { call: i, subject: Subject::Ret, cond: Cond::Sgt, a: r, b: hi })?;
                    todo.push(Check { call: i, subject: Subject::Ret, cond: Cond::Slt, a: r, b: Value::Const(MAX_ERRNO.wrapping_neg()) })?;
                }
            }
        }
    }
    let uz = if o.indep.is_some() { Some(UpperZero::compute(f, &cfg, cx.ctx)?) } else { None };
    let bits = |v: Value| if uz.as_ref().is_some_and(|u| u.of(v)) { mag.bits(v).min(32) } else { mag.bits(v) };
    let mut g = Guards::new(f)?;
    let mut forg = o.indep.map(Forgetter::new);
    let (mut coop, mut indep) = (0u32, 0u32);
    let mut k = 0usize;
    while let Some(&c0) = todo.get(k) {
        cx.ctx.tick()?;
        // the checks of one subject are consecutive in `todo`
        let mut end = k + 1;
        while todo.get(end).is_some_and(|c| c.call == c0.call && c.subject == c0.subject) {
            end += 1;
        }
        let origin = f.insn(c0.call)?.origin;
        // the value the checks compare, and where they go
        let (subj, mut at, independent) = match (c0.subject, forg.as_mut()) {
            // a pointer: independent on `p + z` (the verifier no longer knows the offset, so it cannot decide
            // the compare), where pointer arithmetic is allowed; the call keeps `p`
            (Subject::Arg { ptr: Some(true), .. }, Some(fg)) => (fg.ptr_copy(f, At::Before(c0.call), c0.a, origin)?, c0.call, true),
            (Subject::Arg { ptr: Some(false), .. }, _) | (Subject::Arg { .. }, None) => (c0.a, c0.call, false),
            // a size argument: the check is made on a forgotten copy; the call keeps the original value
            // (the prototype's bound is far above what the verifier needs for the memory behind it)
            (Subject::Arg { .. }, Some(fg)) => {
                let nb = bits(c0.a);
                (fg.copy(f, At::Before(c0.call), c0.a, nb, origin)?, c0.call, true)
            }
            (Subject::Ret, None) => {
                let next = f.next(c0.call)?.ok_or(Error::internal("helper_check: call ends a block"))?;
                (c0.a, next, false)
            }
            // the result: checked on a forgotten copy, and everything that read the result reads the copy
            (Subject::Ret, Some(fg)) => {
                let mut users: FVec<'h, (InsnId, usize)> = FVec::new(f.heap());
                for u in f.uses(c0.call) {
                    users.push(f.locate_opnd(u)?)?;
                }
                let copy = fg.copy(f, At::After(c0.call), c0.a, 64, origin)?;
                for &(u, n) in users.iter() {
                    f.set_operand(u, n, copy)?;
                }
                let last = copy.as_insn().ok_or(Error::internal("helper_check: copy"))?;
                (copy, f.next(last)?.ok_or(Error::internal("helper_check: copy ends a block"))?, true)
            }
        };
        for c in todo.get(k..end).unwrap_or(&[]) {
            at = g.guard(f, at, origin, c.cond, Width::W64, subj, c.b)?;
            if independent {
                indep += 1;
            } else {
                coop += 1;
            }
        }
        k = end;
    }
    crate::ctx_log!(
        cx.ctx,
        crate::Level::Info,
        "helper_check: {} checks ({} cooperative, {} independent), {} discharged, {} calls skipped (reference held)\n",
        coop + indep,
        coop,
        indep,
        discharged,
        skipped
    );
    Ok(())
}
