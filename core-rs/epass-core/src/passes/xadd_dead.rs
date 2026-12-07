//! `xadd_dead` (Optimize): an atomic fetch-and-add whose fetched value is
//! never read becomes a plain atomic add.
//!
//! `lock *(u64 *)(dst + off) += src` (BPF_ATOMIC | BPF_ADD) exists in every
//! kernel since the beginning of eBPF; the fetching form
//! (`src = atomic_fetch_add(dst + off, src)`, BPF_ADD | BPF_FETCH) and every
//! other atomic need Linux 5.12. clang for `-mcpu=v3`/`v4` emits the fetching
//! form for `__sync_fetch_and_add`/`__atomic_fetch_add` even when the result
//! is discarded (a per-CPU-less counter `__sync_fetch_and_add(&c, 1)`), and
//! the verifier of an older kernel then rejects the program with
//! `BPF_ATOMIC uses invalid atomic opcode 01`.
//!
//! The fetched value is the instruction's SSA result (it is written back
//! into the source register); when nothing uses it, dropping the fetch
//! changes nothing the program can observe: the memory update is the same,
//! and the source register is simply left unchanged instead of holding the
//! old value that no later instruction reads. The plain form is accepted by
//! every kernel, so the pass does not depend on the target. It only handles
//! add: before Linux 5.12 there is no non-fetching or/and/xor, and on
//! 5.12 and later the fetching forms are fine.
//!
//! Runs after `dce` so that a result used only by dead code counts as dead.

use crate::error::{Error, Result};
use crate::ir::verify::opaque_signature;
use crate::ir::{Function, InsnId, Op, OpaqueInsn};
use crate::mem::FVec;
use crate::pm::{no_args, PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "xadd_dead",
    phase: Phase::Optimize,
    after: &["dce"],
    before: &[],
    default_on: true,
    user_controllable: true,
    mandatory: false,
    check_args: no_args,
    run,
};

/// `BPF_STX | BPF_ATOMIC | BPF_W` / `| BPF_DW`.
const ATOMIC_W: u8 = 0xc3;
const ATOMIC_DW: u8 = 0xdb;
/// `BPF_ADD | BPF_FETCH`.
const ADD_FETCH: u32 = 0x01;

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, _args: Option<&str>) -> Result<()> {
    let mut todo: FVec<'h, (InsnId, OpaqueInsn)> = FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let Op::Opaque(o) = f.op(i)? else { continue };
            let code = o.raw as u8;
            let imm = (o.raw >> 32) as u32;
            if (code != ATOMIC_W && code != ATOMIC_DW)
                || imm != ADD_FETCH
                || o.def.is_none()
                || f.use_count(i)? != 0
            {
                continue;
            }
            // Same instruction with imm = BPF_ADD; the register signature
            // (no longer defines `src`) comes from the one table.
            let sig = opaque_signature(o.raw & 0xffff_ffff).ok_or(Error::internal(
                "xadd_dead: a plain atomic add has no signature",
            ))?;
            todo.push((i, sig))?;
        }
    }
    for &(i, sig) in todo.iter() {
        f.set_op(i, Op::Opaque(sig))?;
    }
    if !todo.is_empty() {
        crate::ctx_log!(
            cx.ctx,
            crate::Level::Info,
            "xadd_dead: {} fetch-adds with a dead result made plain adds\n",
            todo.len()
        );
    }
    Ok(())
}
