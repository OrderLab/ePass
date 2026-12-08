//! `dead_loads` (Optimize, default off): delete loads whose value nothing
//! uses.
//!
//! The rest of the v1 `optimize_ir` pass: it erased every instruction with a
//! result and no user except calls, loads included; v2's `dce` keeps loads (a
//! `Load` is not pure in the IR). A load the verifier accepted has no effect
//! besides its value (a faulting probe or arena load yields 0), so deleting
//! an unused one changes nothing the program can observe. Runs after `dce`
//! (a load used only by dead arithmetic is unused then) and deletes the
//! address arithmetic and loads that become unused in turn.
//!
//! Usage: `dead_loads`.

use crate::error::Result;
use crate::ir::{Function, InsnId, Op, Value};
use crate::mem::FVec;
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "dead_loads",
    phase: Phase::Optimize,
    after: &["dce"],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run,
};

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _arg: Option<&str>) -> Result<()> {
    let mut work: FVec<'h, InsnId> = FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if matches!(f.op(i)?, Op::Load { .. }) && f.use_count(i)? == 0 {
                work.push(i)?;
            }
        }
    }
    let mut n = 0u32;
    while let Some(i) = work.pop() {
        cx.ctx.tick()?;
        if !f.is_insn(i) || f.use_count(i)? != 0 {
            continue;
        }
        let op = f.op(i)?;
        let load = matches!(op, Op::Load { .. });
        if !(load || (op.is_pure() && op != Op::Phi)) {
            continue;
        }
        let k = f.operand_count(i)?;
        let mut ops: [Value; 2] = [Value::Undef; 2];
        for (j, slot) in ops.iter_mut().enumerate().take(k.min(2)) {
            *slot = f.operand(i, j)?;
        }
        for j in 0..k {
            f.set_operand(i, j, Value::Undef)?;
        }
        f.remove(i)?;
        n += u32::from(load);
        for v in ops {
            if let Value::Insn(j) = v {
                work.push(j)?;
            }
        }
    }
    if n > 0 {
        crate::ctx_log!(cx.ctx, crate::Level::Info, "dead_loads: {} unused loads deleted\n", n);
    }
    Ok(())
}
