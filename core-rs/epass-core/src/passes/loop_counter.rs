//! `loop_counter` (Instrument): bound every loop with a pass-owned frame-slot
//! counter.
//!
//! The counter is incremented on every back edge; when it exceeds `limit` the
//! program `throw`s. The verifier then sees a loop that runs at most `limit`
//! iterations, which is how programs rejected as "BPF program is too large",
//! "infinite loop detected" or "back-edge" load.
//!
//! This **narrows** the program: an execution with more than `limit` back-edge
//! crossings (counted over all loops of a function together) now returns
//! `throw_ret` instead of continuing. In a program with subprograms every
//! function gets its own counter, zeroed at its entry: the budget holds per
//! activation of a function, not per run, and a callee that throws returns
//! `throw_ret` to its caller. `limit` has to be small enough that the
//! verifier can explore `limit` iterations (about `limit * body` instructions
//! must stay under its 1M budget), so a repair driver derives it from the
//! verifier's "processed N insn" statistics and halves it until the program
//! loads.
//!
//! Usage: `loop_counter(<limit>)` (default 1000000, which only helps when the
//! loop body is tiny).

use crate::analysis::{Cfg, DomTree};
use crate::error::{Error, Result};
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Builder, Cond, FrameSlot, Function, Op, Value, Width};
use crate::mem::FVec;
use crate::passes::util::parse_u64;
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "loop_counter",
    phase: Phase::Instrument,
    after: &[],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |arg| limit(arg).map(|_| ()),
    run,
};

fn limit(arg: Option<&str>) -> Result<u64> {
    match arg.map(str::trim) {
        None | Some("") => Ok(1_000_000),
        Some(s) => match parse_u64(s) {
            Some(n) if n > 0 => Ok(n),
            _ => Err(Error::invalid_input("loop_counter: bad limit")),
        },
    }
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let limit = limit(arg)?;
    let cfg = Cfg::compute(f, cx.ctx)?;
    let dom = DomTree::compute(f, &cfg, cx.ctx)?;
    let mut back: FVec<'h, (BlockId, BlockId)> = FVec::new(f.heap());
    for &b in cfg.rpo() {
        for &h in f.successors(b)?.as_slice() {
            cx.ctx.tick()?;
            if dom.dominates(h, b) {
                back.push((b, h))?;
            }
        }
    }
    if back.is_empty() {
        return Ok(());
    }
    let slot = f.add_slot(FrameSlot { size: 8, align: 8, may_hold_ptr: false })?;
    let entry = f.entry();
    Builder::new(f, At::BeforeTerminator(entry)).slot_store(slot, Value::Const(0))?;
    let err = f.add_block()?;
    Builder::at_end(f, err).throw()?;
    for &(latch, header) in back.iter() {
        cx.ctx.tick()?;
        let blk = match f.successors(latch)?.len() {
            1 => latch,
            _ => f.split_edge(latch, header)?,
        };
        let term = f.terminator(blk)?.ok_or(Error::internal("no terminator"))?;
        let origin = f.insn(term)?.origin;
        let mut b = Builder::new(f, At::Before(term));
        b.set_origin(origin);
        let old = b.slot_load(slot)?;
        let new = b.bin(BinOp::Add, Width::W64, old, Value::Const(1))?;
        b.slot_store(slot, new)?;
        let check = Op::CondBr { cond: Cond::Ugt, w: Width::W64, t: err, f: header };
        f.set_terminator_with(term, check, &[new, Value::Const(limit)])?;
    }
    Ok(())
}
