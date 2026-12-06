//! `clamp` (Instrument): runtime bounds guards for accesses the verifier
//! cannot prove, derived from what the verifier reported.
//!
//! Replaces the old masking pass. A directive names the bytecode instruction
//! the verifier rejected (`at`, an index into the original program), the IR
//! operand that carries the offending value, and the bound the verifier needs:
//!
//! | item | meaning |
//! |---|---|
//! | `ptr:AT:OPND:MAX[:cmp\|mask]` | the pointer in operand OPND of the instruction at AT is `base + variable offset`; make the variable offset at most MAX |
//! | `size:AT:OPND:MAX[:MIN]` | the scalar in operand OPND (a helper size, an index) must be in `[MIN, MAX]` |
//! | `nonnull:AT:OPND` | the pointer in OPND must not be NULL |
//! | `const:AT:OPND:VAL` | the operand OPND of the instruction at AT is the constant VAL on every execution (a range of width 0 held by the newer kernel): guard `v != VAL -> throw` and use the immediate VAL in its place (a null check written `if p == r` with `r` known to be 0 becomes `if p == 0`, which the older verifier understands) |
//! | `narrow:AT:POPND:SOPND:BUDGET` | pointer with variable offset plus variable size, one object of BUDGET bytes: bound the offset to BUDGET/2 and the size to the rest, so the non-relational verifier accepts the sum. **Narrowing**: valid inputs outside the split now throw |
//!
//! Items are separated by `;` (`popt clamp(ptr:37:0:1023;size:50:1:255)`).
//!
//! **Programs with subprograms.** `AT` is always an index of the whole original program. The driver
//! compiles each function from its own slice, so the pass applies an item only in the function whose slot range
//! contains `AT` (at the function-local index `AT - start`), never in the others; an item whose `AT` names no
//! instruction of the needed shape in that function is an error (`InvalidInput`, position `AT`). A guard in a
//! function that several call paths enter runs for every caller, while its bound comes from the verifier state of
//! the caller that failed; the repair driver reports such a repair as narrowing.
//!
//! **Compare+branch versus AND-mask.** The default is an unsigned compare and
//! a branch to `throw`: it is exact for every bound (not only 2^k-1), covers
//! negative values with the same compare, never changes a value that was
//! already in range, and a violation is observable (the program returns
//! `throw_ret`; in a subprogram the trap returns `throw_ret` from that
//! subprogram and the caller goes on with it as the call's result). It costs one conditional jump (plus a shared two-instruction
//! `throw` block). The AND mask is one ALU instruction without a branch (good
//! in tight loops) but needs MAX = 2^k - 1 and silently wraps an out-of-range
//! value into range, so the program keeps running with wrong data; it is only
//! used when requested (`mask`).
//!
//! Every guard is placed immediately before the instruction it protects; the
//! inserted code carries that instruction's origin so the loader can map a
//! later verifier error back to the original program.

use crate::analysis::{Cfg, Classes};
use crate::error::{Error, Result};
use crate::facts::RetClass;
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Callee, Cond, Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::passes::util::{has_ptr_base, has_ringbuf_reserve, items, parse_u64, resolve_directive, split_before, sweep_dead};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "clamp",
    phase: Phase::Instrument,
    after: &[],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args,
    run,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Cmp,
    Mask,
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Ptr { max: u64, mode: Mode },
    Size { max: u64, min: u64, mode: Mode },
    NonNull,
    Const { val: u64 },
    Narrow { sopnd: usize, budget: u64 },
}

#[derive(Clone, Copy, Debug)]
struct Dir {
    at: u32,
    opnd: usize,
    kind: Kind,
}

fn parse(item: &str) -> Result<Dir> {
    let bad = || Error::invalid_input("clamp: bad directive");
    let mut it = item.split(':');
    let kind = it.next().ok_or_else(bad)?;
    let num = |s: Option<&str>| -> Result<u64> { s.and_then(parse_u64).ok_or_else(bad) };
    let at = u32::try_from(num(it.next())?).map_err(|_| bad())?;
    let opnd = usize::try_from(num(it.next())?).map_err(|_| bad())?;
    let kind = match kind {
        "ptr" => {
            let max = num(it.next())?;
            let mode = match it.next() {
                None | Some("cmp") => Mode::Cmp,
                Some("mask") => Mode::Mask,
                Some(_) => return Err(bad()),
            };
            if mode == Mode::Mask && !(max.wrapping_add(1)).is_power_of_two() {
                return Err(Error::invalid_input("clamp: mask needs MAX = 2^k-1"));
            }
            Kind::Ptr { max, mode }
        }
        "size" => {
            let max = num(it.next())?;
            let (min, mode) = match it.next() {
                None => (0, Mode::Cmp),
                Some("mask") => (0, Mode::Mask),
                Some(s) => (parse_u64(s).ok_or_else(bad)?, Mode::Cmp),
            };
            if mode == Mode::Mask && !(max.wrapping_add(1)).is_power_of_two() {
                return Err(Error::invalid_input("clamp: mask needs MAX = 2^k-1"));
            }
            Kind::Size { max, min, mode }
        }
        "nonnull" => Kind::NonNull,
        "const" => Kind::Const { val: num(it.next())? },
        "narrow" => {
            let sopnd = usize::try_from(num(it.next())?).map_err(|_| bad())?;
            let budget = num(it.next())?;
            Kind::Narrow { sopnd, budget }
        }
        _ => return Err(bad()),
    };
    if it.next().is_some() {
        return Err(bad());
    }
    Ok(Dir { at, opnd, kind })
}

fn check_args(arg: Option<&str>) -> Result<()> {
    for it in items(arg) {
        parse(it)?;
    }
    Ok(())
}

/// `base + scalars + fixed`, as found by walking `add` instructions.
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

struct St {
    shared_err: Option<BlockId>,
    per_guard: bool,
}

/// Branch to a `throw` block when `a cond b` holds, in front of `at`.
fn guard<'h>(f: &mut Function<'h>, st: &mut St, at: InsnId, cond: Cond, a: Value, b: Value) -> Result<()> {
    let origin = f.insn(at)?.origin;
    let (head, tail) = split_before(f, at)?;
    let eb = match (st.shared_err, st.per_guard) {
        (Some(e), false) => e,
        _ => {
            let e = f.add_block()?;
            let t = f.insert(At::End(e), Op::Throw, &[])?;
            f.set_origin(t, origin)?;
            if !st.per_guard {
                st.shared_err = Some(e);
            }
            e
        }
    };
    let c = f.insert(At::End(head), Op::CondBr { cond, w: Width::W64, t: eb, f: tail }, &[a, b])?;
    f.set_origin(c, origin)?;
    Ok(())
}

fn emit_bin<'h>(f: &mut Function<'h>, before: InsnId, op: BinOp, a: Value, b: Value) -> Result<Value> {
    let origin = f.insn(before)?.origin;
    let id = f.insert(At::Before(before), Op::Bin { op, w: Width::W64 }, &[a, b])?;
    f.set_origin(id, origin)?;
    Ok(Value::Insn(id))
}

/// Make the pointer in `opnd` of `fi` stay within `max_total` bytes of its
/// base object: the guard is on the variable part, whose bound is `max_total`
/// minus the constants the program added (the verifier folds those into the
/// same range). Returns whether a guard was placed.
fn clamp_ptr<'h>(f: &mut Function<'h>, st: &mut St, classes: &Classes<'h>, fi: InsnId, opnd: usize, max: u64, mode: Mode) -> Result<bool> {
    let v = f.operand(fi, opnd)?;
    let ch = decompose(f, classes, v)?;
    if ch.scalars.is_empty() || !has_ptr_base(f, classes, ch.base, 1)? {
        return Ok(false);
    }
    let max = max.saturating_sub(ch.fixed);
    let mode = if mode == Mode::Mask && !(max.wrapping_add(1)).is_power_of_two() { Mode::Cmp } else { mode };
    let mut total = *ch.scalars.first().ok_or(Error::internal("scalars"))?;
    for &s in ch.scalars.iter().skip(1) {
        total = emit_bin(f, fi, BinOp::Add, total, s)?;
    }
    match mode {
        Mode::Cmp => guard(f, st, fi, Cond::Ugt, total, Value::Const(max))?,
        Mode::Mask => total = emit_bin(f, fi, BinOp::And, total, Value::Const(max))?,
    }
    // Rebuild the pointer from the guarded value: the verifier computes a
    // pointer's range when the `add` executes, so narrowing the scalar
    // afterwards would not reach a pointer computed before the guard.
    let mut p = emit_bin(f, fi, BinOp::Add, ch.base, total)?;
    if ch.fixed != 0 {
        p = emit_bin(f, fi, BinOp::Add, p, Value::Const(ch.fixed))?;
    }
    f.set_operand(fi, opnd, p)?;
    sweep_dead(f, v)?;
    Ok(true)
}

fn clamp_size<'h>(f: &mut Function<'h>, st: &mut St, fi: InsnId, opnd: usize, max: u64, min: u64, mode: Mode) -> Result<()> {
    let mut v = f.operand(fi, opnd)?;
    match mode {
        Mode::Cmp => {
            guard(f, st, fi, Cond::Ugt, v, Value::Const(max))?;
            if min > 0 {
                guard(f, st, fi, Cond::Ult, v, Value::Const(min))?;
            }
        }
        Mode::Mask => {
            v = emit_bin(f, fi, BinOp::And, v, Value::Const(max))?;
            f.set_operand(fi, opnd, v)?;
        }
    }
    Ok(())
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let mut st = St { shared_err: None, per_guard: has_ringbuf_reserve(f)? };
    for item in items(arg) {
        cx.ctx.tick()?;
        let d = parse(item)?;
        let need = match d.kind {
            Kind::Narrow { sopnd, .. } => d.opnd.max(sopnd) + 1,
            _ => d.opnd + 1,
        };
        // `d.at` is an index of the original program; only the function whose slot range contains it
        // applies the directive (at its local index), and a directive that names nothing there is an error.
        let fi = match resolve_directive(f, cx.opts, d.at, need, "clamp: directive names no instruction") {
            Ok(Some(fi)) => fi,
            Ok(None) => continue,
            Err(e) => {
                crate::ctx_log!(cx.ctx, crate::Level::Error, "clamp: no instruction for bytecode index {} (`{}`)\n", d.at, item);
                return Err(e);
            }
        };
        let cfg = Cfg::compute(f, cx.ctx)?;
        let ret = |op: &Op| match op {
            Op::Call { callee: Callee::Helper(id), .. } => cx.facts.helper(*id).map_or(RetClass::Scalar, |s| s.ret),
            _ => RetClass::Scalar,
        };
        let classes = Classes::compute(f, &cfg, cx.ctx, &ret)?;
        let done = match d.kind {
            Kind::Ptr { max, mode } => clamp_ptr(f, &mut st, &classes, fi, d.opnd, max, mode)?,
            Kind::Size { max, min, mode } => {
                clamp_size(f, &mut st, fi, d.opnd, max, min, mode)?;
                true
            }
            Kind::NonNull => {
                let v = f.operand(fi, d.opnd)?;
                guard(f, &mut st, fi, Cond::Eq, v, Value::Const(0))?;
                true
            }
            Kind::Const { val } => {
                let v = f.operand(fi, d.opnd)?;
                if matches!(v, Value::Const(_)) {
                    false
                } else {
                    // substitute first: when `fi` is a terminator (the compare) the split clones it with the new operands
                    f.set_operand(fi, d.opnd, Value::Const(val))?;
                    guard(f, &mut st, fi, Cond::Ne, v, Value::Const(val))?;
                    true
                }
            }
            Kind::Narrow { sopnd, budget } => {
                let v = f.operand(fi, d.opnd)?;
                let fixed = decompose(f, &classes, v)?.fixed;
                let room = budget.saturating_sub(fixed);
                let a = room / 2;
                let ok = clamp_ptr(f, &mut st, &classes, fi, d.opnd, fixed + a, Mode::Cmp)?;
                clamp_size(f, &mut st, fi, sopnd, room - a, 0, Mode::Cmp)?;
                ok
            }
        };
        if !done {
            crate::ctx_log!(cx.ctx, crate::Level::Warn, "clamp: operand at {} is not a pointer with a variable offset\n", d.at);
        }
    }
    Ok(())
}
