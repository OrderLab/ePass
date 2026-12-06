//! `undef_init` (Optimize): give an undefined phi input a value.
//!
//! A loop-carried value that is read speculatively on the first iteration
//! (clang `-O1`: `r2 = r7; r2 += r6` where `r7` is the element read by the
//! *previous* iteration and the result is only consumed when a flag says an
//! element was read) reaches the loop header as `phi(undef, r7')`. Codegen
//! emits nothing for the undefined edge, so the register is uninitialised on
//! the first iteration and the verifier rejects the read (`R7 !read_ok`) even
//! though the value is dead on that path.
//!
//! The pass replaces the `undef` input of every phi whose value is read by an
//! instruction (directly or through other phis) by the constant 0. An
//! undefined value stands for any value, so 0 is a valid refinement; the cost
//! is one move on the entry edge. Phis that only feed calls (which accept
//! undefined arguments) are left alone.

use crate::error::Result;
use crate::ir::{Function, InsnId, Op, Value};
use crate::mem::{FVec, IdxVec};
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "undef_init",
    phase: Phase::Optimize,
    after: &["const_prop", "phi", "zext_elim"],
    before: &["dce"],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run,
};

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    let heap = f.heap();
    // phis whose value some instruction reads
    let mut needed: IdxVec<'h, InsnId, bool> = IdxVec::filled(heap, f.insn_id_bound(), false)?;
    let mut work: FVec<'h, InsnId> = FVec::new(heap);
    let mut phis: FVec<'h, InsnId> = FVec::new(heap);
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if !matches!(f.op(i)?, Op::Phi) {
                break;
            }
            phis.push(i)?;
            let mut read = false;
            for o in f.uses(i) {
                let u = f.opnd(o)?.user;
                if !matches!(f.op(u)?, Op::Phi | Op::Call { .. }) {
                    read = true;
                }
            }
            if read {
                *needed.at_mut(i)? = true;
                work.push(i)?;
            }
        }
    }
    // propagate to phi inputs that are phis
    while let Some(p) = work.pop() {
        cx.ctx.tick()?;
        for (v, _) in f.phi_inputs(p) {
            if let Value::Insn(q) = v {
                if matches!(f.op(q)?, Op::Phi) && !*needed.at(q)? {
                    *needed.at_mut(q)? = true;
                    work.push(q)?;
                }
            }
        }
    }
    let mut changed = 0usize;
    for &p in phis.iter() {
        if !*needed.at(p)? {
            continue;
        }
        for k in 0..f.operand_count(p)? {
            if f.operand(p, k)? == Value::Undef {
                f.set_operand(p, k, Value::Const(0))?;
                changed += 1;
            }
        }
    }
    if changed > 0 {
        crate::ctx_log!(cx.ctx, crate::Level::Info, "undef_init: {} undefined phi inputs set to 0\n", changed);
    }
    Ok(())
}
