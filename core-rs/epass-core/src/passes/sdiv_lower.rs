//! `sdiv_lower` (Optimize): signed division and remainder for targets below
//! ISA v4.
//!
//! `sdiv`/`smod` (BPF_DIV/BPF_MOD with off = 1) exist only in `-mcpu=v4`
//! code and in kernels from 6.6 on. Below that the unsigned division is all
//! there is, and the identity
//!
//! ```text
//!   sa = a >>s 63            ua = (a ^ sa) - sa      (|a|, INT_MIN stays 2^63)
//!   sb = b >>s 63            ub = (b ^ sb) - sb
//!   a sdiv b = ((ua /u ub) ^ (sa ^ sb)) - (sa ^ sb)
//!   a smod b = ((ua %u ub) ^ sa) - sa                (sign of the dividend)
//! ```
//!
//! reproduces the defined results of the signed instructions with no branch:
//! `x / 0 = 0` and `x % 0 = x` because the unsigned instruction already
//! yields them (`ua /u 0 = 0`, `ua %u 0 = ua`, and the sign fix of a zero
//! quotient is zero, of `ua` is `a`), and `INT_MIN / -1 = INT_MIN`,
//! `INT_MIN % -1 = 0` because `|INT_MIN| = 2^63` is an exact unsigned
//! value. The 32-bit forms sign-extend both operands to 64 bits, divide
//! there and zero-extend the low half of the result (|INT_MIN32| = 2^31,
//! the quotient 2^31 truncates to INT_MIN32).
//!
//! A constant divisor is folded: its absolute value and sign are known, so
//! only the dividend's sign handling remains (7 instructions for a
//! positive constant). A constant zero divisor folds to 0 (`sdiv`) or to the
//! dividend (`smod`). Nothing happens when the target is ISA v4, and
//! `!sdiv_lower` leaves the instruction for code generation, which then
//! refuses the program ("sdiv/smod need ISA v4"), the behaviour before this
//! pass existed.

use crate::error::Result;
use crate::facts::Isa;
use crate::ir::func::At;
use crate::ir::{BinOp, Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "sdiv_lower",
    phase: Phase::Optimize,
    after: &["const_prop", "phi"],
    before: &["dce"],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run,
};

const ALL: u64 = u64::MAX;

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    if cx.opts.isa >= Isa::V4 {
        return Ok(());
    }
    let mut todo: FVec<'h, InsnId> = FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if matches!(
                f.op(i)?,
                Op::Bin {
                    op: BinOp::SDiv | BinOp::SMod,
                    ..
                }
            ) {
                todo.push(i)?;
            }
        }
    }
    for &i in todo.iter() {
        let Op::Bin { op, w } = f.op(i)? else {
            continue;
        };
        let (a, b) = (f.operand(i, 0)?, f.operand(i, 1)?);
        let origin = f.insn(i)?.origin;
        let emit = |f: &mut Function<'h>, op: Op, args: &[Value]| -> Result<Value> {
            let n = f.insert(At::Before(i), op, args)?;
            f.set_origin(n, origin)?;
            Ok(Value::Insn(n))
        };
        let bin = |op: BinOp| Op::Bin { op, w: Width::W64 };
        let zext32 = Op::Ext {
            from: 32,
            signed: false,
            w: Width::W64,
        };
        let sext32 = Op::Ext {
            from: 32,
            signed: true,
            w: Width::W64,
        };
        let wide = w == Width::W64;
        let is_div = op == BinOp::SDiv;

        // The divisor as a signed 64-bit constant, if it is one.
        let bconst = match b {
            Value::Const(c) if wide => Some(c as i64),
            Value::Const(c) => Some(i64::from(c as u32 as i32)),
            _ => None,
        };
        // Division by a constant zero: x / 0 = 0, x % 0 = x (zero-extended for 32 bits).
        if bconst == Some(0) {
            let r = if is_div {
                Value::Const(0)
            } else if wide {
                a
            } else {
                emit(f, zext32, &[a])?
            };
            f.replace_all_uses(i, r)?;
            f.set_operand(i, 0, Value::Undef)?;
            f.set_operand(i, 1, Value::Undef)?;
            f.remove(i)?;
            continue;
        }
        // Dividend: its sign mask and absolute value, as 64-bit quantities.
        let a64 = if wide { a } else { emit(f, sext32, &[a])? };
        let sa = emit(f, bin(BinOp::AShr), &[a64, Value::Const(63)])?;
        let t = emit(f, bin(BinOp::Xor), &[a64, sa])?;
        let ua = emit(f, bin(BinOp::Sub), &[t, sa])?;
        // Divisor: absolute value, and the sign mask of the quotient.
        let (ub, sign) = match bconst {
            Some(c) => {
                let ub = Value::Const(c.wrapping_abs() as u64);
                let neg = c < 0;
                let sign = if !is_div {
                    sa
                } else if neg {
                    emit(f, bin(BinOp::Xor), &[sa, Value::Const(ALL)])?
                } else {
                    sa
                };
                (ub, sign)
            }
            None => {
                let b64 = if wide { b } else { emit(f, sext32, &[b])? };
                let sb = emit(f, bin(BinOp::AShr), &[b64, Value::Const(63)])?;
                let t = emit(f, bin(BinOp::Xor), &[b64, sb])?;
                let ub = emit(f, bin(BinOp::Sub), &[t, sb])?;
                let sign = if is_div {
                    emit(f, bin(BinOp::Xor), &[sa, sb])?
                } else {
                    sa
                };
                (ub, sign)
            }
        };
        let q = emit(
            f,
            bin(if is_div { BinOp::UDiv } else { BinOp::UMod }),
            &[ua, ub],
        )?;
        let t = emit(f, bin(BinOp::Xor), &[q, sign])?;
        let r = emit(f, bin(BinOp::Sub), &[t, sign])?;
        let r = if wide { r } else { emit(f, zext32, &[r])? };
        f.replace_all_uses(i, r)?;
        f.set_operand(i, 0, Value::Undef)?;
        f.set_operand(i, 1, Value::Undef)?;
        f.remove(i)?;
    }
    if !todo.is_empty() {
        crate::ctx_log!(
            cx.ctx,
            crate::Level::Info,
            "sdiv_lower: {} signed divisions expanded\n",
            todo.len()
        );
    }
    Ok(())
}
