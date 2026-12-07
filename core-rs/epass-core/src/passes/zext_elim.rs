//! `zext_elim`: drop `zext.32` of values whose upper 32 bits are known zero:
//! zero-extending loads of at most 4 bytes, 32-bit ALU results, other
//! `zext.32`s, constants below 2^32, and phis whose inputs all qualify.
//! Never after a sign extension, a sign-extending load, or a pointer.
//!
//! Also drops a narrower 64-bit extension (`and 0xff`, `<<= 48; >>= 48`, a
//! sign extension) of a value whose magnitude bound already fits: the
//! operand has at most `from` significant bits (`from - 1` for a sign
//! extension). `stack_promote` creates such extensions when it forwards a
//! narrow store to a narrow load; the verifier keeps the copy of a value
//! that went through memory linked to its source, but not one that went
//! through a mask, so a redundant mask can hide a bound it had proved
//! (verifier_spill_fill/spill_8bit_of_8bit_ok).

use crate::analysis::{Cfg, Magnitude, UpperZero};
use crate::error::Result;
use crate::ir::{Function, InsnId, Op, Value, Width};
use crate::mem::FVec;
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "zext_elim",
    phase: Phase::Optimize,
    after: &["const_prop", "phi"],
    before: &[],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run,
};

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    let cfg = Cfg::compute(f, cx.ctx)?;
    let uz = UpperZero::compute(f, &cfg, cx.ctx)?;
    let mut todo: FVec<'h, InsnId> = FVec::new(f.heap());
    let mut mag: Option<Magnitude<'h>> = None;
    for &b in cfg.rpo() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if let Op::Ext { from, signed, w } = f.op(i)? {
                let src = f.operand(i, 0)?;
                if from == 32 && !signed && uz.of(src) {
                    todo.push(i)?;
                } else if from < 32 && w == Width::W64 && !matches!(src, Value::Undef) {
                    if mag.is_none() {
                        mag = Some(Magnitude::compute(f, &cfg, cx.ctx)?);
                    }
                    let bits = mag.as_ref().map_or(64, |m| m.bits(src));
                    if bits <= from.saturating_sub(u8::from(signed)) {
                        todo.push(i)?;
                    }
                }
            }
        }
    }
    for &i in todo.iter() {
        // Read the operand now: in a chain `b = zext(a); a = zext(x)`,
        // removing `a` already rewrote b's operand to `x` (which is upper
        // zero, or `a` would not have been removed).
        let src = f.operand(i, 0)?;
        f.replace_all_uses(i, src)?;
        f.set_operand(i, 0, Value::Undef)?;
        f.remove(i)?;
    }
    Ok(())
}
