//! `optimize_compaction` (Optimize, default off): `(x << 32) >> 32` becomes
//! `w = w`.
//!
//! The pair of 64-bit shifts by 32 (logical right shift) that compilers emit
//! to zero-extend the low half of a register is one 32-bit move
//! (`zext.32`), the compaction Merlin describes. The value is identical for
//! every `x`. The left shift stays when something else uses it (otherwise it
//! is removed here, and `dce` would remove it anyway).
//!
//! Usage: `optimize_compaction`.

use crate::error::Result;
use crate::ir::func::At;
use crate::ir::{BinOp, Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "optimize_compaction",
    phase: Phase::Optimize,
    after: &["const_prop"],
    before: &["dce"],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run,
};

const SHL64: Op = Op::Bin { op: BinOp::Shl, w: Width::W64 };
const LSHR64: Op = Op::Bin { op: BinOp::LShr, w: Width::W64 };

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _arg: Option<&str>) -> Result<()> {
    let mut todo: FVec<'h, (InsnId, InsnId)> = FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if f.op(i)? != LSHR64 || f.operand(i, 1)? != Value::Const(32) {
                continue;
            }
            let Value::Insn(s) = f.operand(i, 0)? else { continue };
            if f.op(s)? == SHL64 && f.operand(s, 1)? == Value::Const(32) {
                todo.push((i, s))?;
            }
        }
    }
    for &(i, s) in todo.iter() {
        let x = f.operand(s, 0)?;
        let origin = f.insn(i)?.origin;
        let z = f.insert(At::Before(i), Op::Ext { from: 32, signed: false, w: Width::W64 }, &[x])?;
        f.set_origin(z, origin)?;
        f.replace_all_uses(i, Value::Insn(z))?;
        f.remove(i)?;
        if f.use_count(s)? == 0 {
            f.remove(s)?;
        }
    }
    if !todo.is_empty() {
        crate::ctx_log!(cx.ctx, crate::Level::Info, "optimize_compaction: {} shift pairs compacted\n", todo.len());
    }
    Ok(())
}
