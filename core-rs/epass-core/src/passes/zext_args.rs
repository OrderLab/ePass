//! `zext_args` (Optimize): zero-extend 32-bit helper size arguments.
//!
//! A helper declares its size parameters as `u32` (`ARG_CONST_SIZE`): the
//! kernel wrapper truncates the 64-bit register to its low 32 bits. clang
//! always produces such a value with a 32-bit operation (`w5 = ...`, upper
//! half zero); gcc computes it with a 32-bit operation whose upper half is
//! unspecified and passes the register as is. The verifier checks the full
//! 64-bit register, so a value whose low half is perfectly bounded is still
//! "negative" or unbounded (`R5 min value is negative`).
//!
//! The pass inserts `w = w` before such a call for every size argument that is
//! not already known to have a zero upper half. At run time this changes
//! nothing the helper can observe (it reads the low 32 bits only); for sizes
//! that are really 64-bit (`u64` in the helper's C signature) a verifier-
//! accepted program never passes a value above 2^32 either, since the size
//! must be bounded by the buffer.

use crate::analysis::{Cfg, UpperZero};
use crate::error::Result;
use crate::ir::func::At;
use crate::ir::{Callee, Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::passes::helper_args::arg_kinds;
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "zext_args",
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
    let cfg = Cfg::compute(f, cx.ctx)?;
    let uz = UpperZero::compute(f, &cfg, cx.ctx)?;
    let mut todo: FVec<'h, (InsnId, usize)> = FVec::new(f.heap());
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let Op::Call { callee: Callee::Helper(id), .. } = f.op(i)? else { continue };
            let kinds = arg_kinds(id);
            for (k, kind) in kinds.iter().enumerate() {
                if *kind != b'S' || k >= f.operand_count(i)? {
                    continue;
                }
                let v = f.operand(i, k)?;
                if matches!(v, Value::Undef) || uz.of(v) {
                    continue;
                }
                todo.push((i, k))?;
            }
        }
    }
    for &(i, k) in todo.iter() {
        let v = f.operand(i, k)?;
        let e = f.insert(At::Before(i), Op::Ext { from: 32, signed: false, w: Width::W64 }, &[v])?;
        let origin = f.insn(i)?.origin;
        f.set_origin(e, origin)?;
        f.set_operand(i, k, Value::Insn(e))?;
    }
    if !todo.is_empty() {
        crate::ctx_log!(cx.ctx, crate::Level::Info, "zext_args: {} size arguments zero-extended\n", todo.len());
    }
    Ok(())
}
