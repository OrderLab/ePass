//! `forget` (Instrument): make the verifier forget what it knows about a value
//! at one program point, without changing what the program computes.
//!
//! The verifier prunes a state only when an earlier state at the same
//! instruction covers it. Scalars that differ between paths (a constant that
//! each arm of a diamond sets differently, a loop counter) make states
//! unequal even when the program never needs the difference again, and the
//! path count then doubles at every merge. If the value is passed through an
//! operation that the verifier models as "unknown result" but that is the
//! identity at run time, the states become equal and are pruned.
//!
//! Two exact idioms are used (both measured on Linux 7.2.8):
//!
//! * **stack**: `*(u32 *)(slot + 4) = v; v = *(u32 *)(slot + 4)`. The 4-byte
//!   access sits in the upper half of an 8-byte slot, so the verifier does not
//!   treat it as a spill: the bytes become `STACK_MISC` and the load returns an
//!   unknown 32-bit scalar. It is the identity only when `v < 2^32`, which the
//!   pass proves with the `UpperZero` and `Magnitude` analyses; a value that is not provably
//!   32-bit never gets this idiom. A constant 0 is never given it either: the
//!   verifier records stores of zero as `STACK_ZERO` and would read back a
//!   known 0.
//! * **xor**: `u = <read of the uninitialised slot>; v = (v ^ u) ^ u`. `u` is
//!   an unknown scalar to the verifier (privileged loaders may read
//!   uninitialised stack), and the identity holds for every 64-bit `v`
//!   whatever `u` contains. It needs the same 8-byte slot, no analysis, and one
//!   extra live register for the duration of the two xors.
//!
//! * **rand** (`r`): the same xor identity with `u = bpf_get_prandom_u32()`, for programs
//!   whose frame has no room for an 8-byte slot (it needs a call, so values live across it
//!   are kept in callee-saved registers by the allocator).
//!
//! Where: **merge** puts the idiom right after the phi (the value is forgotten
//! for everything the phi dominates), **edge** puts it on every incoming edge
//! (splitting critical edges), so that the state at the merge itself is
//! already equal on all paths and the second path is pruned *at* the merge.
//!
//! Directive: `forget(AT:REG[:MODE[:PLACE]];...)`. `AT` is the bytecode index
//! of the first instruction of the join block, `REG` the bytecode register the
//! phi carries (as listed by [`candidates`]), `MODE` is `auto`/`a` (stack when
//! exact, else xor), `stack`/`s` (stack when exact, else skip) or `xor`/`x`;
//! `rand`/`r` (xor with a helper-supplied `u`, no stack slot); `PLACE` is `merge`/`m` or `edge`/`e` (default `edge`). A directive that no
//! longer names a phi is ignored, a phi that is certainly a pointer is skipped.
//!
//! A long list of directives does not fit the 4 KiB option limit, so the whole
//! candidate set can also be selected with a bit mask: `forget(set:HEX[:MODE[:PLACE]])`,
//! where hex digit `j` covers candidates `4j..4j+3` (bit `b` of the digit is
//! candidate `4j+b`) in the order of [`candidates`]; `forget(all[:MODE[:PLACE]])` selects every
//! candidate that is not a loop header. The tag of an instruction emitted for such a
//! selection is `TAG | candidate index`.
//!
//! The pass runs in the Instrument phase, after every optimising pass, so
//! nothing folds the idiom away, and it never changes what a run computes.
//! Whether the transformed program still verifies is for the kernel to say.
//! Instructions the pass emits carry `origin = TAG | directive index`, which
//! lets a driver recognise them in the output slot-to-origin table.

use crate::analysis::{Cfg, Class, Classes, DomTree, Magnitude, UpperZero};
use crate::error::{Error, Result};
use crate::facts::RetClass;
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Builder, Callee, FrameSlot, Function, InsnId, Op, Size, SlotId, Value, Width};
use crate::log::Level;
use crate::mem::FVec;
use crate::passes::util::{items, parse_u64};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "forget",
    phase: Phase::Instrument,
    after: &["clamp", "loop_counter"],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args,
    run,
};

/// Marks an instruction emitted by this pass in `Encoded::origins`.
pub const TAG: u32 = 0x4000_0000;

pub fn is_forget_origin(o: u32) -> bool {
    o != u32::MAX && o & TAG != 0
}

/// Index of the directive an origin tag belongs to.
pub fn directive_of(o: u32) -> u32 {
    o & !TAG
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Auto,
    Stack,
    Xor,
    /// Xor identity with a random `u` from a helper call (no stack slot).
    Rand,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Merge,
    Edge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Dir {
    at: u32,
    reg: u8,
    mode: Mode,
    place: Place,
}

/// One argument item: a single directive, or a selection over [`candidates`].
#[derive(Clone, Copy, Debug)]
enum Item<'a> {
    /// A single directive and, after `@START`, the function it applies to.
    One(Dir, Option<u32>),
    /// `set:HEX` (`Some(hex)`) or `all` (`None`), with the mode and placement and, after `@START`, the
    /// function (first slot) it applies to (programs with subprograms).
    Select(Option<&'a str>, Mode, Place, Option<u32>),
}

fn mode_place<'a>(it: &mut impl Iterator<Item = &'a str>) -> Result<(Mode, Place)> {
    let bad = || Error::invalid_input("forget: bad directive");
    let mode = match it.next().map(str::trim) {
        None | Some("auto") | Some("a") | Some("") => Mode::Auto,
        Some("stack") | Some("s") => Mode::Stack,
        Some("xor") | Some("x") => Mode::Xor,
        Some("rand") | Some("r") => Mode::Rand,
        Some(_) => return Err(bad()),
    };
    let place = match it.next().map(str::trim) {
        None | Some("edge") | Some("e") | Some("") => Place::Edge,
        Some("merge") | Some("m") => Place::Merge,
        Some(_) => return Err(bad()),
    };
    if it.next().is_some() {
        return Err(bad());
    }
    Ok((mode, place))
}

fn parse_item(item: &str) -> Result<Item<'_>> {
    let bad = || Error::invalid_input("forget: bad directive");
    let (item, func) = match item.rsplit_once('@') {
        Some((a, n)) => (a, Some(parse_u64(n.trim()).and_then(|v| u32::try_from(v).ok()).ok_or_else(bad)?)),
        None => (item, None),
    };
    let mut it = item.split(':');
    let head = it.clone().next().map(str::trim);
    if head == Some("all") {
        it.next();
        let (mode, place) = mode_place(&mut it)?;
        return Ok(Item::Select(None, mode, place, func));
    }
    if head == Some("set") {
        it.next();
        let hex = it.next().map(str::trim).filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit())).ok_or_else(bad)?;
        let (mode, place) = mode_place(&mut it)?;
        return Ok(Item::Select(Some(hex), mode, place, func));
    }
    parse(item).map(|d| Item::One(d, func))
}

fn parse(item: &str) -> Result<Dir> {
    let bad = || Error::invalid_input("forget: bad directive");
    let mut it = item.split(':');
    let at = it.next().and_then(parse_u64).and_then(|v| u32::try_from(v).ok()).ok_or_else(bad)?;
    let reg = it.next().and_then(parse_u64).and_then(|v| u8::try_from(v).ok()).filter(|&r| r <= 9).ok_or_else(bad)?;
    let (mode, place) = mode_place(&mut it)?;
    Ok(Dir { at, reg, mode, place })
}

fn check_args(arg: Option<&str>) -> Result<()> {
    for it in items(arg) {
        parse_item(it)?;
    }
    Ok(())
}

/// A phi the pass could forget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Bytecode index of the join block's first instruction.
    pub at: u32,
    /// Bytecode register carried by the phi.
    pub reg: u8,
    /// First slot of the function the candidate is in (0 for a single function).
    pub func: u32,
    /// The block is a loop header (some predecessor is dominated by it).
    pub loop_header: bool,
    /// Number of phi inputs.
    pub inputs: u16,
    /// Inputs that are constants.
    pub const_inputs: u16,
    /// The value is provably below 2^32 (the stack idiom is exact).
    pub fits32: bool,
    /// The class analysis proves the value is a scalar (not possibly a pointer).
    pub scalar: bool,
}

fn ret_class(cx: &PassCx<'_, '_>, op: &Op) -> RetClass {
    match op {
        Op::Call { callee: Callee::Helper(id), .. } => cx.facts.helper(*id).map_or(RetClass::Ptr, |s| s.ret),
        // Kfunc and unknown calls may return a referenced pointer.
        _ => RetClass::Ptr,
    }
}

fn definite_pointer(c: &Classes<'_>, v: Value) -> bool {
    matches!(c.of(v).class, Class::Ctx | Class::Stack | Class::Map | Class::MapValue | Class::Mem)
}

/// The leading phis of `b` as `(phi, register hint)`.
fn leading_phis<'h>(f: &Function<'h>, b: BlockId) -> Result<FVec<'h, (InsnId, Option<u8>)>> {
    let mut out = FVec::new(f.heap());
    for i in f.iter_block(b) {
        let d = f.insn(i)?;
        if !matches!(d.op, Op::Phi) {
            break;
        }
        out.push((i, d.hint))?;
    }
    Ok(out)
}

/// Phis at join blocks that the pass may forget. The function should be the
/// result of the optimising passes of the pipeline the directives will run in
/// (directive indices are only meaningful for that pipeline).
pub fn candidates<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>) -> Result<FVec<'h, Candidate>> {
    let cfg = Cfg::compute(f, cx.ctx)?;
    let dom = DomTree::compute(f, &cfg, cx.ctx)?;
    let classes = Classes::compute(f, &cfg, cx.ctx, &|op| ret_class(cx, op))?;
    let uz = UpperZero::compute(f, &cfg, cx.ctx)?;
    let mag = Magnitude::compute(f, &cfg, cx.ctx)?;
    let mut out = FVec::new(f.heap());
    for &b in cfg.rpo() {
        let Some(at) = f.block(b)?.origin else { continue };
        if f.preds(b)?.len() < 2 {
            continue;
        }
        let loop_header = f.preds(b)?.iter().any(|&p| dom.dominates(b, p));
        for &(phi, hint) in leading_phis(f, b)?.iter() {
            cx.ctx.tick()?;
            let Some(reg) = hint else { continue };
            if reg > 9 || definite_pointer(&classes, Value::Insn(phi)) {
                continue;
            }
            // At least two distinct inputs (ignoring self and undef).
            let mut first: Option<Value> = None;
            let mut distinct = false;
            let (mut n, mut nc) = (0u16, 0u16);
            for (v, _) in f.phi_inputs(phi) {
                n = n.saturating_add(1);
                if v.as_const().is_some() {
                    nc = nc.saturating_add(1);
                }
                if v == Value::Undef || v == Value::Insn(phi) {
                    continue;
                }
                match first {
                    None => first = Some(v),
                    Some(x) if x == v => {}
                    Some(_) => distinct = true,
                }
            }
            if !distinct {
                continue;
            }
            out.push(Candidate {
                at,
                reg,
                func: cx.opts.func_start,
                loop_header,
                inputs: n,
                const_inputs: nc,
                fits32: uz.of(Value::Insn(phi)) || mag.bits(Value::Insn(phi)) <= 32,
                scalar: classes.of(Value::Insn(phi)).class == Class::Scalar,
            })?;
        }
    }
    Ok(out)
}

fn find_phi(f: &Function<'_>, at: u32, reg: u8) -> Result<Option<InsnId>> {
    for b in f.blocks() {
        if f.block(b)?.origin != Some(at) {
            continue;
        }
        for &(phi, hint) in leading_phis(f, b)?.iter() {
            if hint == Some(reg) {
                return Ok(Some(phi));
            }
        }
    }
    Ok(None)
}

/// Which idiom: the 4-byte stack round trip, or the xor identity with `u` read from the uninitialised
/// slot or returned by `bpf_get_prandom_u32` (shared with the validation passes, `rt_guard`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Stack,
    XorSlot,
    XorRand,
}

/// `bpf_get_prandom_u32`.
const HELPER_PRANDOM: i32 = 7;

/// Emit the idiom for `v` at `at`; returns the forgotten value. `Stack` is the identity only for a value
/// below 2^32 other than the constant 0; `Stack` and `XorSlot` need `slot` (the xor identity holds
/// whatever the slot holds; the verifier reads it as unknown, uninitialised stack for privileged loaders).
/// Also used by `insn_budget` for its independent checks.
/// The emitted instructions carry `origin`.
pub fn idiom<'h>(f: &mut Function<'h>, slot: Option<SlotId>, at: At, v: Value, kind: Kind, origin: Option<u32>) -> Result<Value> {
    let mut b = Builder::new(f, at);
    b.set_origin(origin);
    let need = || Error::internal("forget: slot");
    if kind == Kind::XorRand {
        let u = b.call(Callee::Helper(HELPER_PRANDOM), &[])?;
        let t = b.bin(BinOp::Xor, Width::W64, v, u)?;
        b.bin(BinOp::Xor, Width::W64, t, u)
    } else if kind == Kind::XorSlot {
        let slot = slot.ok_or_else(need)?;
        let u = b.slot_load(slot)?;
        let t = b.bin(BinOp::Xor, Width::W64, v, u)?;
        b.bin(BinOp::Xor, Width::W64, t, u)
    } else {
        let slot = slot.ok_or_else(need)?;
        let a = b.slot_addr(slot, 4)?;
        b.store(Size::B4, a, 0, v)?;
        b.load(Size::B4, false, a, 0)
    }
}

/// For enforcement passes: a copy of the scalar `v` that the verifier knows
/// nothing about, equal to `v` at run time (the check is then made on the
/// copy, and the verifier cannot remove it). The stack idiom when `v` is
/// known to be below 2^32 (`small`), with the 8-byte slot `slot` created on
/// first use; otherwise the xor idiom with `bpf_get_prandom_u32`.
pub(crate) fn forget_scalar<'h>(f: &mut Function<'h>, slot: &mut Option<SlotId>, at: At, v: Value, small: bool, origin: Option<u32>) -> Result<Value> {
    if small && v != Value::Const(0) {
        let s = match *slot {
            Some(s) => s,
            None => {
                let s = f.add_slot(FrameSlot { size: 8, align: 8, may_hold_ptr: false })?;
                *slot = Some(s);
                s
            }
        };
        idiom(f, Some(s), at, v, Kind::Stack, origin)
    } else {
        idiom(f, None, at, v, Kind::XorRand, origin)
    }
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    // (tag index, directive)
    let mut dirs: FVec<'h, (u32, Dir)> = FVec::new(f.heap());
    for (n_items, it) in items(arg).enumerate() {
        let n_items = n_items as u32;
        match parse_item(it)? {
            Item::One(d, func) => {
                if func.is_some_and(|n| n != cx.opts.func_start) {
                    continue;
                }
                dirs.push((n_items, d))?
            }
            Item::Select(hex, mode, place, func) => {
                if func.is_some_and(|n| n != cx.opts.func_start) {
                    continue;
                }
                let cands = candidates(f, cx)?;
                for (k, c) in cands.iter().enumerate() {
                    let on = match hex {
                        None => !c.loop_header,
                        Some(h) => h
                            .as_bytes()
                            .get(k / 4)
                            .and_then(|&ch| (ch as char).to_digit(16))
                            .is_some_and(|nib| nib >> (k % 4) & 1 == 1),
                    };
                    if on {
                        dirs.push((k as u32, Dir { at: c.at, reg: c.reg, mode, place }))?;
                    }
                }
            }
        }
    }
    if dirs.is_empty() {
        return Ok(());
    }
    let cfg = Cfg::compute(f, cx.ctx)?;
    let classes = Classes::compute(f, &cfg, cx.ctx, &|op| ret_class(cx, op))?;
    let uz = UpperZero::compute(f, &cfg, cx.ctx)?;
    let mag = Magnitude::compute(f, &cfg, cx.ctx)?;
    let mut slot: Option<SlotId> = None;
    for &(k, ref d) in dirs.iter() {
        cx.ctx.tick()?;
        let tag = TAG | (k & !TAG);
        let Some(phi) = find_phi(f, d.at, d.reg)? else {
            crate::ctx_log!(cx.ctx, Level::Info, "forget: no phi for r{} at {}\n", d.reg, d.at);
            continue;
        };
        if definite_pointer(&classes, Value::Insn(phi)) {
            crate::ctx_log!(cx.ctx, Level::Info, "forget: r{} at {} is a pointer\n", d.reg, d.at);
            continue;
        }
        let blk = f.insn(phi)?.block();
        // Exactness test of the stack idiom for one value.
        let exact_stack = |v: Value| (uz.of(v) || mag.bits(v) <= 32) && v != Value::Const(0);
        // The slot is only created when an idiom needs it.
        let mut need_slot = |f: &mut Function<'h>, kind: Kind| -> Result<Option<SlotId>> {
            if kind == Kind::XorRand {
                return Ok(None);
            }
            if slot.is_none() {
                slot = Some(f.add_slot(FrameSlot { size: 8, align: 8, may_hold_ptr: false })?);
            }
            Ok(slot)
        };
        let kind_of = |mode: Mode, v: Value| -> Option<Kind> {
            match mode {
                Mode::Xor => Some(Kind::XorSlot),
                Mode::Rand => Some(Kind::XorRand),
                Mode::Auto if exact_stack(v) => Some(Kind::Stack),
                Mode::Auto => Some(Kind::XorSlot),
                Mode::Stack if exact_stack(v) => Some(Kind::Stack),
                Mode::Stack => None,
            }
        };
        match d.place {
            Place::Merge => {
                let v = Value::Insn(phi);
                let Some(kind) = kind_of(d.mode, v) else { continue };
                // Everything that reads the phi now reads the forgotten value.
                let mut users: FVec<'h, (InsnId, usize)> = FVec::new(f.heap());
                for o in f.uses(phi) {
                    users.push(f.locate_opnd(o)?)?;
                }
                let sl = need_slot(f, kind)?;
                let r = idiom(f, sl, At::AfterPhis(blk), v, kind, Some(tag))?;
                for &(u, i) in users.iter() {
                    f.set_operand(u, i, r)?;
                }
            }
            Place::Edge => {
                let mut ins: FVec<'h, (usize, Value, BlockId)> = FVec::new(f.heap());
                for (i, (v, p)) in f.phi_inputs(phi).enumerate() {
                    ins.push((i, v, p))?;
                }
                for &(i, v, p) in ins.iter() {
                    cx.ctx.tick()?;
                    if v == Value::Undef || v == Value::Insn(phi) || definite_pointer(&classes, v) {
                        continue;
                    }
                    let Some(kind) = kind_of(d.mode, v) else { continue };
                    // The predecessor may have changed when an earlier
                    // directive split this edge: ask the phi again.
                    let p = f.phi_inputs(phi).nth(i).map_or(p, |(_, b)| b);
                    let target = if f.successors(p)?.len() > 1 { f.split_edge(p, blk)? } else { p };
                    let sl = need_slot(f, kind)?;
                    let r = idiom(f, sl, At::BeforeTerminator(target), v, kind, Some(tag))?;
                    f.set_operand(phi, i, r)?;
                }
            }
        }
    }
    Ok(())
}
