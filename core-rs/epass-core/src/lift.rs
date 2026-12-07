//! Bytecode → SSA lifter.
//!
//! Iterative throughout (no recursion in the input size):
//! 1. decode slots (joining `ld_imm64` pairs), find block leaders and the
//!    bytecode CFG, keep the blocks reachable from pc 0 (refuse a program
//!    with code that is unreachable in the verifier's CFG: a subprogram);
//! 2. create IR blocks behind a synthetic entry block (pc 0 may be a loop
//!    header) with placeholder terminators, so IR CFG analyses apply;
//! 3. compute register liveness per block (11-bit masks) and place pruned
//!    phis at iterated dominance frontiers (Cytron et al.);
//! 4. rename in one dominator-tree walk with an explicit stack, translating
//!    each instruction with canonical constants (`mov32 K` zero-extends,
//!    64-bit immediates sign-extend, `w = w` is a zero extension).
//!
//! Unsupported instructions are hard errors; nothing is silently dropped.
//! libbpf-poisoned calls become `Poison` terminators and atomics/LD_ABS/IND
//! become `Opaque` pass-throughs.
//!
//! A program with subprograms is lifted one function at a time
//! ([`lift_function`]): the driver splits the bytecode at the function
//! starts, and each function is a standalone `Function` whose calls and
//! function references name their targets by index in the program's function
//! table ([`FuncEnv`]). `may_goto` is a two-way terminator with an opaque
//! condition.

use crate::analysis::{Cfg, DomTree};
use crate::bpf::{self, alu, class, jmp, mode, BpfInsn};
use crate::ctx::Ctx;
use crate::error::{Error, Result};
use crate::facts::{Facts, RetClass};
use crate::ir::func::At;
use crate::ir::verify::{opaque_signature, verify};
use crate::ir::{
    BinOp, BlockId, Builder, Callee, Cond, Function, InsnId, Op, Size, SwapKind, SymKind, Value,
    Width,
};
use crate::mem::{ChunkVec, FVec, Idx, IdxVec};

const NONE: u32 = u32::MAX;
/// Registers that can be redefined (r10 is read-only).
const NVARS: usize = 10;

/// Where one function sits in a program with subprograms.
#[derive(Clone, Copy, Debug)]
pub struct FuncEnv<'a> {
    /// First slot of every function of the whole program, strictly ascending;
    /// `starts[0]` is the main program.
    pub starts: &'a [u32],
    /// Index into `starts` of the function being lifted.
    pub index: usize,
    /// Per function (same order as `starts`): the argument registers it
    /// reads before writing them on some path, as a mask of r1..r5 (see
    /// [`param_mask`]). A bpf-to-bpf call requires the callee's parameters to
    /// be set: the verifier copies r1..r5 of the caller into the callee's
    /// frame and checks the callee's reads there, so a function that forwards
    /// a register to a callee without touching it needs it as much as the
    /// callee does. Empty (or too short): calls require nothing. Bit
    /// [`RETURNS_NOTHING`]: the function leaves r0 unset at every `exit`.
    pub params: &'a [u16],
}

impl FuncEnv<'_> {
    /// The function that starts at slot `pc` of the whole program.
    fn function_at(&self, pc: i64) -> Option<usize> {
        let pc = u32::try_from(pc).ok()?;
        self.starts.binary_search(&pc).ok()
    }

    /// The registers the verifier requires at a bpf-to-bpf call at slot `pc`
    /// of this function (the callee's parameters).
    fn call_requires(&self, pc: usize, i: BpfInsn) -> u16 {
        let Some(&base) = self.starts.get(self.index) else { return 0 };
        let target = i64::from(base) + pc as i64 + i64::from(i.imm) + 1;
        self.function_at(target).and_then(|t| self.params.get(t)).copied().unwrap_or(0) & R1_R5
    }
}

/// Bit of [`param_mask`] / [`FuncEnv::params`]: the function leaves r0
/// unset at every `exit` (a static function returning nothing, which the
/// verifier accepts). The verifier hands the callee's r0 back to the caller
/// (`prepare_func_exit`), so after a call to it r0 is not initialised.
pub const RETURNS_NOTHING: u16 = 1 << 15;

/// The parameters of a lifted function: the argument registers it reads
/// before writing them on some path (`%arg1..%arg5` in the IR), as a mask of
/// bits 1..5, and [`RETURNS_NOTHING`] when every `ret` of the function
/// returns `undef`.
pub fn param_mask(f: &Function<'_>) -> u16 {
    let mut m = 0u16;
    let (mut rets, mut undef_rets) = (0u32, 0u32);
    for b in f.blocks() {
        for i in f.iter_block(b) {
            if let Ok(Op::Ret) = f.op(i) {
                rets += 1;
                if f.operand(i, 0).is_ok_and(|v| v == Value::Undef) {
                    undef_rets += 1;
                }
            }
            for v in f.operands(i) {
                if let Value::Param(r) = v {
                    if (1..=5).contains(&r) {
                        m |= 1 << r;
                    }
                }
            }
        }
    }
    if rets > 0 && rets == undef_rets {
        m |= RETURNS_NOTHING;
    }
    m
}

fn bad(msg: &'static str, pc: usize) -> Error {
    Error::invalid_input(msg).at(pc as u32)
}

fn unsupported(msg: &'static str, pc: usize) -> Error {
    Error::unsupported(msg).at(pc as u32)
}

/// How a bytecode block ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Falls through to the next leader.
    Fall,
    /// Unconditional jump to pc.
    Jump(usize),
    /// Conditional jump: taken pc, fallthrough pc.
    Cond(usize, usize),
    Exit,
    Poison(i32),
    /// `may_goto`: taken pc (budget spent), fallthrough pc.
    MayGoto(usize, usize),
}

#[derive(Clone, Copy, Debug)]
struct BBlock {
    start: usize,
    /// One past the last slot.
    end: usize,
    /// pc of the terminating instruction (if `end` is not `Fall`).
    last: usize,
    kind: End,
    reachable: bool,
    ir: BlockId,
    uses: u16,
    defs: u16,
    live_in: u16,
    /// Like `uses` and `live_in`, counting only reads the verifier checks.
    uses_req: u16,
    live_in_req: u16,
    /// Like `uses` and `live_in`, counting only argument registers a call may
    /// read without the verifier requiring them: any of r1..r5 for a call
    /// whose signature is not known (a kfunc the host has no prototype
    /// for), the optional arguments of a known one (`trace_printk`).
    uses_unk: u16,
    live_in_unk: u16,
}

fn jump_target(pc: usize, off: i64, n: usize) -> Option<usize> {
    let t = (pc as i64).checked_add(off)?.checked_add(1)?;
    if t < 0 || t as usize >= n {
        None
    } else {
        Some(t as usize)
    }
}

fn is_cond(op: u8) -> bool {
    matches!(
        op,
        jmp::JEQ
            | jmp::JGT
            | jmp::JGE
            | jmp::JSET
            | jmp::JNE
            | jmp::JSGT
            | jmp::JSGE
            | jmp::JLT
            | jmp::JLE
            | jmp::JSLT
            | jmp::JSLE
    )
}

fn cond_of(op: u8) -> Option<Cond> {
    Some(match op {
        jmp::JEQ => Cond::Eq,
        jmp::JNE => Cond::Ne,
        jmp::JGT => Cond::Ugt,
        jmp::JGE => Cond::Uge,
        jmp::JLT => Cond::Ult,
        jmp::JLE => Cond::Ule,
        jmp::JSGT => Cond::Sgt,
        jmp::JSGE => Cond::Sge,
        jmp::JSLT => Cond::Slt,
        jmp::JSLE => Cond::Sle,
        jmp::JSET => Cond::Set,
        _ => return None,
    })
}

fn bit(r: u8) -> u16 {
    if (r as usize) < NVARS {
        1 << r
    } else {
        0
    }
}

const R1_R5: u16 = 0b11_1110;

/// Registers read and written by one instruction (r10 excluded): `(reads,
/// required reads, writes)`. The required reads are those the verifier
/// checks; the others (optional helper arguments, the arguments of a call
/// whose callee is not known here) may be unset.
fn regs_rw(i: BpfInsn, facts: &dyn Facts) -> (u16, u16, u16) {
    let (d, s) = (bit(i.dst), bit(i.src));
    let rw = |r: u16, w: u16| (r, r, w);
    match i.class() {
        class::ALU | class::ALU64 => match i.op() {
            alu::MOV => rw(if i.uses_reg() { s } else { 0 }, d),
            alu::NEG | alu::END => rw(d, d),
            _ => rw(d | if i.uses_reg() { s } else { 0 }, d),
        },
        class::LD => match i.mode() {
            mode::IMM => rw(0, d),
            mode::ABS => rw(bit(6), 1 | R1_R5),
            mode::IND => rw(bit(6) | s, 1 | R1_R5),
            _ => rw(0, 0),
        },
        class::LDX => rw(s, d),
        class::ST => rw(d, 0),
        class::STX => {
            if i.mode() == mode::ATOMIC {
                let sig = opaque_signature(i.to_u64());
                match sig {
                    Some(o) => rw(o.uses & 0x3ff, o.def.map_or(0, bit)),
                    None => rw(d | s, 0),
                }
            } else {
                rw(d | s, 0)
            }
        }
        class::JMP | class::JMP32 => match i.op() {
            jmp::JA | jmp::JCOND => rw(0, 0),
            jmp::EXIT => rw(1, 0),
            jmp::CALL => {
                let sig = match i.src {
                    bpf::call::HELPER => facts.helper(i.imm),
                    bpf::call::KFUNC => facts.kfunc(i.imm, i.off),
                    _ => None,
                };
                let mask = |n: u8| ((1u16 << n.min(5)) - 1) << 1;
                // A call whose signature is unknown (including a bpf-to-bpf
                // call) may read any argument register; none is required.
                let (all, req) = match sig {
                    Some(s) => (mask(s.nargs), mask(s.optional_from.min(s.nargs))),
                    None => (mask(5), 0),
                };
                (all, req, 1 | R1_R5)
            }
            _ => rw(d | if i.uses_reg() { s } else { 0 }, 0),
        },
        _ => rw(0, 0),
    }
}

/// Refuse an encoding whose fields the verifier reserves (Linux 6.12.120,
/// `kernel/bpf/verifier.c`: `check_alu_op`, `check_cond_jmp_op`,
/// `check_ld_imm`, `check_ld_abs`, `resolve_pseudo_ldimm64` for `BPF_LDX`,
/// and `do_check` for `BPF_ST`, `BPF_STX`, `BPF_CALL`, `BPF_JA`, `BPF_EXIT`).
/// The lifter rebuilds every instruction it models from the fields it
/// understands, so a field it ignored would be dropped: a program the
/// verifier rejects would come out loadable, and an encoding that a later
/// kernel gives a meaning (`BPF_JA | BPF_X`, an indirect jump) would come
/// out as something else. Instructions kept verbatim (`opaque`: `LD_ABS`,
/// `LD_IND`, atomics, `addr_space_cast`) keep their bits and are not
/// checked here; the ePass extension call (`src_reg` 6) is refused later
/// with its own message.
fn check_encoding(i: BpfInsn, pc: usize) -> Result<()> {
    let x = i.uses_reg();
    let div_mod = |op: u8| op == alu::DIV || op == alu::MOD;
    let ok = match i.class() {
        class::ALU | class::ALU64 => match i.op() {
            alu::NEG => !x && i.src == 0 && i.off == 0 && i.imm == 0,
            alu::END => i.src == 0 && i.off == 0 && matches!(i.imm, 16 | 32 | 64) && !(i.class() == class::ALU64 && x),
            // `lift_alu` checks the rest of `mov` (movsx widths,
            // addr_space_cast immediates).
            alu::MOV if x => i.imm == 0 || (i.class() == class::ALU64 && i.off == 1),
            alu::MOV => i.src == 0 && i.off == 0,
            op if op > alu::END => false,
            op => (if x { i.imm == 0 } else { i.src == 0 }) && (i.off == 0 || (i.off == 1 && div_mod(op))),
        },
        class::LD => match i.mode() {
            mode::IMM => i.size() == bpf::size::DW && i.off == 0,
            mode::ABS | mode::IND => true,
            _ => false,
        },
        class::LDX => matches!(i.mode(), mode::MEM | mode::MEMSX) && i.imm == 0,
        class::ST => i.mode() == mode::MEM && i.src == 0,
        class::STX => match i.mode() {
            mode::MEM => i.imm == 0,
            mode::ATOMIC => true,
            _ => false,
        },
        class::JMP | class::JMP32 => {
            let is32 = i.class() == class::JMP32;
            match i.op() {
                // The ePass extension call encodes its number in `dst`.
                jmp::CALL if i.src == bpf::call::ECALL => !is32 && !x,
                jmp::CALL => {
                    !is32
                        && !x
                        && i.dst == 0
                        && matches!(i.src, bpf::call::HELPER | bpf::call::LOCAL | bpf::call::KFUNC)
                        && (i.src == bpf::call::KFUNC || i.off == 0)
                }
                jmp::JA => !x && i.src == 0 && i.dst == 0 && if is32 { i.off == 0 } else { i.imm == 0 },
                jmp::EXIT => !is32 && !x && i.imm == 0 && i.src == 0 && i.dst == 0,
                // `check_may_goto` checks the rest.
                jmp::JCOND => !is32 && !x,
                op if is_cond(op) => {
                    if x {
                        i.imm == 0
                    } else {
                        i.src == 0
                    }
                }
                _ => false,
            }
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(bad("reserved fields or an unknown opcode", pc))
    }
}

/// Whether the signature of call `i` (a helper or kfunc call) is known.
fn call_is_known(i: BpfInsn, facts: &dyn Facts) -> bool {
    match i.src {
        bpf::call::HELPER => bpf::poison::is_poison(i.imm) || facts.helper(i.imm).is_some(),
        bpf::call::KFUNC => facts.kfunc(i.imm, i.off).is_some(),
        _ => false,
    }
}

/// Lift a program (one `BpfInsn` per slot) to a validated SSA function. The
/// program is a single function: calls to other functions are unsupported.
pub fn lift<'h>(prog: &[BpfInsn], facts: &dyn Facts, ctx: &Ctx<'h>) -> Result<Function<'h>> {
    lift_impl(prog, None, facts, ctx)
}

/// Lift one function (`code`, its slots) of a program with subprograms.
/// Register r1 is the context in the main program; in a subprogram r1..r5
/// are whatever the caller (or the kernel, for a callback) passes, and those
/// the function reads before writing become `%arg1..%arg5`.
pub fn lift_function<'h>(code: &[BpfInsn], env: &FuncEnv<'_>, facts: &dyn Facts, ctx: &Ctx<'h>) -> Result<Function<'h>> {
    lift_impl(code, Some(env), facts, ctx)
}

fn lift_impl<'h>(prog: &[BpfInsn], env: Option<&FuncEnv<'_>>, facts: &dyn Facts, ctx: &Ctx<'h>) -> Result<Function<'h>> {
    let heap = ctx.heap;
    let n = prog.len();
    if n == 0 {
        return Err(Error::invalid_input("empty program"));
    }
    if n > ctx.limits.max_insns as usize {
        return Err(Error::limit("program too large"));
    }
    let insn = |pc: usize| prog.get(pc).copied().ok_or(bad("pc out of range", pc));

    // ---- 1. slots, leaders, bytecode blocks ----
    // 0: normal, 1: ld_imm64 head, 2: ld_imm64 tail.
    let mut slot_kind: ChunkVec<'h, u8> = ChunkVec::filled(heap, n, 0)?;
    let mut leader: ChunkVec<'h, bool> = ChunkVec::filled(heap, n, false)?;
    let set = |v: &mut ChunkVec<'h, bool>, pc: usize| -> Result<()> {
        *v.get_mut(pc).ok_or(Error::internal("leader index"))? = true;
        Ok(())
    };
    set(&mut leader, 0)?;
    let mut pc = 0usize;
    while pc < n {
        ctx.tick()?;
        let i = insn(pc)?;
        check_encoding(i, pc)?;
        if i.code == (class::LD | mode::IMM | bpf::size::DW) {
            let t = prog.get(pc + 1).ok_or(bad("truncated ld_imm64", pc))?;
            if t.code != 0 || t.dst != 0 || t.src != 0 || t.off != 0 {
                return Err(bad("malformed ld_imm64", pc));
            }
            *slot_kind.get_mut(pc).ok_or(Error::internal("slot"))? = 1;
            *slot_kind.get_mut(pc + 1).ok_or(Error::internal("slot"))? = 2;
            pc += 2;
            continue;
        }
        if matches!(i.class(), class::JMP | class::JMP32) {
            let op = i.op();
            let ends = match op {
                jmp::JA => {
                    let off = if i.class() == class::JMP32 { i.imm as i64 } else { i.off as i64 };
                    let t = jump_target(pc, off, n).ok_or(bad("jump out of range", pc))?;
                    set(&mut leader, t)?;
                    true
                }
                _ if is_cond(op) => {
                    let t = jump_target(pc, i.off as i64, n).ok_or(bad("jump out of range", pc))?;
                    set(&mut leader, t)?;
                    true
                }
                jmp::JCOND => {
                    check_may_goto(i, pc)?;
                    let t = jump_target(pc, i.off as i64, n).ok_or(bad("jump out of range", pc))?;
                    set(&mut leader, t)?;
                    true
                }
                jmp::EXIT => true,
                jmp::CALL => i.src == bpf::call::HELPER && bpf::poison::is_poison(i.imm),
                _ => false,
            };
            if ends && pc + 1 < n {
                set(&mut leader, pc + 1)?;
            }
        }
        pc += 1;
    }
    // A jump into the second slot of an ld_imm64 is invalid.
    for pc in 0..n {
        if *leader.get(pc).unwrap_or(&false) && *slot_kind.get(pc).unwrap_or(&0) == 2 {
            return Err(bad("jump into the middle of ld_imm64", pc));
        }
    }

    let mut blocks: FVec<'h, BBlock> = FVec::new(heap);
    // pc -> bytecode block index (leaders only).
    let mut block_at: ChunkVec<'h, u32> = ChunkVec::filled(heap, n, NONE)?;
    let mut start = 0usize;
    while start < n {
        ctx.tick()?;
        let mut end = start + 1;
        while end < n && !*leader.get(end).unwrap_or(&true) {
            end += 1;
        }
        // Find the last instruction head in [start, end).
        let mut last = end - 1;
        if *slot_kind.get(last).unwrap_or(&0) == 2 {
            last -= 1;
        }
        let li = insn(last)?;
        let kind = if matches!(li.class(), class::JMP | class::JMP32) {
            match li.op() {
                jmp::JA => {
                    let off = if li.class() == class::JMP32 { li.imm as i64 } else { li.off as i64 };
                    End::Jump(jump_target(last, off, n).ok_or(bad("jump out of range", last))?)
                }
                op if is_cond(op) => End::Cond(
                    jump_target(last, li.off as i64, n).ok_or(bad("jump out of range", last))?,
                    last + 1,
                ),
                jmp::JCOND => End::MayGoto(
                    jump_target(last, li.off as i64, n).ok_or(bad("jump out of range", last))?,
                    last + 1,
                ),
                jmp::EXIT => End::Exit,
                jmp::CALL if li.src == bpf::call::HELPER && bpf::poison::is_poison(li.imm) => {
                    End::Poison(li.imm)
                }
                _ => End::Fall,
            }
        } else {
            End::Fall
        };
        let idx = blocks.len() as u32;
        *block_at.get_mut(start).ok_or(Error::internal("block_at"))? = idx;
        blocks.push(BBlock {
            start,
            end,
            last,
            kind,
            reachable: false,
            ir: BlockId(0),
            uses: 0,
            defs: 0,
            live_in: 0,
            uses_req: 0,
            live_in_req: 0,
            uses_unk: 0,
            live_in_unk: 0,
        })?;
        start = end;
    }
    let bidx = |pc: usize| -> Result<usize> {
        match block_at.get(pc) {
            Some(&b) if b != NONE => Ok(b as usize),
            _ => Err(Error::internal("not a leader")),
        }
    };
    // Successor block indices of a bytecode block.
    let succs_of = |b: &BBlock| -> Result<([usize; 2], usize)> {
        Ok(match b.kind {
            End::Fall => {
                if b.end >= n {
                    return Err(bad("program falls off the end", b.last));
                }
                ([bidx(b.end)?, 0], 1)
            }
            End::Jump(t) => ([bidx(t)?, 0], 1),
            End::Cond(t, f) | End::MayGoto(t, f) => {
                if f >= n {
                    return Err(bad("program falls off the end", b.last));
                }
                ([bidx(t)?, bidx(f)?], 2)
            }
            End::Exit | End::Poison(_) => ([0, 0], 0),
        })
    };

    // Reachability from pc 0.
    let mut work: FVec<'h, usize> = FVec::new(heap);
    work.push(0)?;
    if let Some(b0) = blocks.get_mut(0) {
        b0.reachable = true;
    }
    while let Some(b) = work.pop() {
        ctx.tick()?;
        let bb = *blocks.get(b).ok_or(Error::internal("block"))?;
        let (ss, k) = succs_of(&bb)?;
        for &s in ss.get(..k).unwrap_or(&[]) {
            let sb = blocks.get_mut(s).ok_or(Error::internal("block"))?;
            if !sb.reachable {
                sb.reachable = true;
                work.push(s)?;
            }
        }
    }

    // Code that no path from pc 0 reaches. The verifier rejects unreachable
    // instructions, so in an accepted program this is a subprogram that is
    // entered another way: the exception callback that a BTF decl tag names
    // on the main function (the kernel then requires its func_info record).
    // Dropping it would silently remove a function the program still
    // refers to, so refuse the program until subprograms are supported
    // (after translation, so that a more specific error such as a
    // bpf-to-bpf call is reported first).
    //
    // The verifier's CFG treats a libbpf-poisoned call as an ordinary call
    // that falls through (the code after it is only dead because a branch
    // before it is never taken), so reachability here continues past it even
    // though the IR block ends there.
    let mut unreachable_at: Option<usize> = None;
    {
        let mut seen: ChunkVec<'h, bool> = ChunkVec::filled(heap, blocks.len(), false)?;
        *seen.get_mut(0).ok_or(Error::internal("block"))? = true;
        work.push(0)?;
        while let Some(b) = work.pop() {
            ctx.tick()?;
            let bb = *blocks.get(b).ok_or(Error::internal("block"))?;
            let (mut next, mut k) = ([0usize; 2], 0usize);
            if let End::Poison(_) = bb.kind {
                if bb.end < n {
                    next = [bidx(bb.end)?, 0];
                    k = 1;
                }
            } else {
                (next, k) = succs_of(&bb)?;
            }
            for &s in next.get(..k).unwrap_or(&[]) {
                let sn = seen.get_mut(s).ok_or(Error::internal("block"))?;
                if !*sn {
                    *sn = true;
                    work.push(s)?;
                }
            }
        }
        for (k, b) in blocks.iter().enumerate() {
            if !*seen.get(k).unwrap_or(&true) {
                unreachable_at = Some(b.start);
                break;
            }
        }
    }

    // ---- 2. IR blocks with placeholder terminators ----
    let mut f = Function::new(heap)?;
    if let Some(e) = env {
        f.set_module_funcs(u32::try_from(e.starts.len()).map_err(|_| Error::limit("too many functions"))?);
        f.set_func_index(e.index as u32);
    }
    let entry = f.entry();
    for k in 0..blocks.len() {
        let b = blocks.get_mut(k).ok_or(Error::internal("block"))?;
        if b.reachable {
            let id = f.add_block()?;
            f.set_block_origin(id, Some(b.start as u32))?;
            if let Some(b) = blocks.get_mut(k) {
                b.ir = id;
            }
        }
    }
    let ir_of = |blocks: &FVec<'h, BBlock>, k: usize| -> Result<BlockId> {
        blocks.get(k).map(|b| b.ir).ok_or(Error::internal("block"))
    };
    let first = ir_of(&blocks, 0)?;
    f.insert(At::End(entry), Op::Br { target: first }, &[])?;
    for k in 0..blocks.len() {
        ctx.tick()?;
        let b = *blocks.get(k).ok_or(Error::internal("block"))?;
        if !b.reachable {
            continue;
        }
        let (op, nops) = match b.kind {
            End::Fall => (
                Op::Br {
                    target: ir_of(&blocks, bidx(b.end)?)?,
                },
                0,
            ),
            End::Jump(t) => (
                Op::Br {
                    target: ir_of(&blocks, bidx(t)?)?,
                },
                0,
            ),
            End::Cond(t, fpc) => {
                let tb = ir_of(&blocks, bidx(t)?)?;
                let fb = ir_of(&blocks, bidx(fpc)?)?;
                let li = insn(b.last)?;
                if tb == fb {
                    (Op::Br { target: tb }, 0)
                } else {
                    let cond = cond_of(li.op()).ok_or(bad("bad condition", b.last))?;
                    let w = if li.class() == class::JMP32 { Width::W32 } else { Width::W64 };
                    (Op::CondBr { cond, w, t: tb, f: fb }, 2)
                }
            }
            End::MayGoto(t, fpc) => (
                Op::MayGoto {
                    t: ir_of(&blocks, bidx(t)?)?,
                    f: ir_of(&blocks, bidx(fpc)?)?,
                },
                0,
            ),
            End::Exit => (Op::Ret, 1),
            End::Poison(imm) => (Op::Poison { imm }, 0),
        };
        let placeholder = [Value::Undef; 2];
        let t = f.insert(At::End(b.ir), op, placeholder.get(..nops).unwrap_or(&[]))?;
        if !matches!(b.kind, End::Fall) {
            f.set_origin(t, Some(b.last as u32))?;
        }
    }

    // ---- 3. liveness and phi placement ----
    for k in 0..blocks.len() {
        ctx.tick()?;
        let b = *blocks.get(k).ok_or(Error::internal("block"))?;
        if !b.reachable {
            continue;
        }
        let (mut uses, mut uses_req, mut uses_unk, mut defs) = (0u16, 0u16, 0u16, 0u16);
        let mut pc = b.start;
        while pc < b.end {
            let i = insn(pc)?;
            let (r, mut rq, w) = regs_rw(i, facts);
            if let Some(e) = env {
                if i.code == (class::JMP | jmp::CALL) && i.src == bpf::call::LOCAL {
                    rq |= e.call_requires(pc, i);
                }
            }
            uses |= r & !defs;
            uses_req |= rq & !defs;
            if i.code == (class::JMP | jmp::CALL) && i.src != bpf::call::LOCAL {
                // Every argument of a call of unknown signature, the
                // optional ones (`trace_printk` r3..r5) of a known one; a
                // libbpf poison call never runs (the verifier rejects any
                // path that reaches it) and passes nothing.
                let maybe = if i.src == bpf::call::HELPER && bpf::poison::is_poison(i.imm) {
                    0
                } else if call_is_known(i, facts) {
                    r & !rq
                } else {
                    R1_R5
                };
                uses_unk |= maybe & !defs;
            }
            defs |= w;
            pc += if *slot_kind.get(pc).unwrap_or(&0) == 1 { 2 } else { 1 };
        }
        if let Some(bm) = blocks.get_mut(k) {
            bm.uses = uses;
            bm.defs = defs;
            bm.live_in = uses;
            bm.uses_req = uses_req;
            bm.live_in_req = uses_req;
            bm.uses_unk = uses_unk;
            bm.live_in_unk = uses_unk;
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for k in (0..blocks.len()).rev() {
            ctx.tick()?;
            let b = *blocks.get(k).ok_or(Error::internal("block"))?;
            if !b.reachable {
                continue;
            }
            let (ss, cnt) = succs_of(&b)?;
            let (mut out, mut out_req, mut out_unk) = (0u16, 0u16, 0u16);
            for &s in ss.get(..cnt).unwrap_or(&[]) {
                out |= blocks.get(s).map_or(0, |x| x.live_in);
                out_req |= blocks.get(s).map_or(0, |x| x.live_in_req);
                out_unk |= blocks.get(s).map_or(0, |x| x.live_in_unk);
            }
            let li = b.uses | (out & !b.defs);
            let lr = b.uses_req | (out_req & !b.defs);
            let lu = b.uses_unk | (out_unk & !b.defs);
            if li != b.live_in || lr != b.live_in_req || lu != b.live_in_unk {
                if let Some(bm) = blocks.get_mut(k) {
                    bm.live_in = li;
                    bm.live_in_req = lr;
                    bm.live_in_unk = lu;
                }
                changed = true;
            }
        }
    }
    // IR block -> bytecode block (entry: NONE).
    let mut bc_of: IdxVec<'h, BlockId, u32> = IdxVec::filled(heap, f.block_id_bound(), NONE)?;
    for (k, b) in blocks.iter().enumerate() {
        if b.reachable {
            *bc_of.at_mut(b.ir)? = k as u32;
        }
    }

    let cfg = Cfg::compute(&f, ctx)?;
    let dom = DomTree::compute(&f, &cfg, ctx)?;
    // Dominance frontiers.
    let nb = f.block_id_bound();
    let mut df: IdxVec<'h, BlockId, FVec<'h, BlockId>> = IdxVec::new(heap);
    for _ in 0..nb {
        df.push(FVec::new(heap))?;
    }
    for &b in cfg.rpo() {
        let preds = f.preds(b)?;
        if preds.len() < 2 {
            continue;
        }
        let idom = dom.idom(b).ok_or(Error::internal("idom"))?;
        for &p in preds {
            let mut runner = p;
            while runner != idom {
                ctx.tick()?;
                df.at_mut(runner)?.push_unique(b)?;
                if runner == entry {
                    // idom(b) dominates every predecessor, so the walk must
                    // meet it before the root.
                    return Err(Error::internal("dominance frontier walk"));
                }
                runner = dom.idom(runner).ok_or(Error::internal("idom"))?;
            }
        }
    }
    // phi_of[block][reg]
    let mut phi_of: IdxVec<'h, BlockId, [u32; NVARS]> = IdxVec::filled(heap, nb, [NONE; NVARS])?;
    let mut inputs: FVec<'h, (Value, BlockId)> = FVec::new(heap);
    let mut in_work: IdxVec<'h, BlockId, u8> = IdxVec::filled(heap, nb, 0)?;
    for r in 0..NVARS {
        let mask = 1u16 << r;
        let mut wl: FVec<'h, BlockId> = FVec::new(heap);
        wl.push(entry)?;
        for b in blocks.iter() {
            if b.reachable && b.defs & mask != 0 {
                wl.push(b.ir)?;
            }
        }
        for &b in wl.iter() {
            *in_work.at_mut(b)? = 1;
        }
        while let Some(x) = wl.pop() {
            ctx.tick()?;
            let frontier = df.at(x)?.try_clone()?;
            for &y in frontier.iter() {
                let k = *bc_of.at(y)?;
                let live = blocks.get(k as usize).is_some_and(|b| b.live_in & mask != 0);
                let slot = phi_of.at_mut(y)?;
                let cell = slot.get_mut(r).ok_or(Error::internal("phi_of"))?;
                if live && *cell == NONE {
                    inputs.clear();
                    for &p in f.preds(y)? {
                        inputs.push((Value::Undef, p))?;
                    }
                    let phi = f.insert_phi(y, inputs.as_slice())?;
                    f.set_origin(phi, f.block(y)?.origin)?;
                    f.set_hint(phi, Some(r as u8))?;
                    if let Some(c) = phi_of.at_mut(y)?.get_mut(r) {
                        *c = phi.to_u32();
                    }
                    if *in_work.at(y)? == 0 {
                        *in_work.at_mut(y)? = 1;
                        wl.push(y)?;
                    }
                }
            }
        }
        for b in f.blocks() {
            *in_work.at_mut(b)? = 0;
        }
    }

    // Blocks that end the program (for `Guard`).
    let mut exits: FVec<'h, BlockId> = FVec::new(heap);
    for b in blocks.iter() {
        if b.reachable && matches!(b.kind, End::Exit | End::Poison(_)) {
            exits.push(b.ir)?;
        }
    }

    // ---- 4. renaming over the dominator tree ----
    // Children lists.
    let mut kids: IdxVec<'h, BlockId, FVec<'h, BlockId>> = IdxVec::new(heap);
    for _ in 0..nb {
        kids.push(FVec::new(heap))?;
    }
    for &b in cfg.rpo().iter().skip(1) {
        let d = dom.idom(b).ok_or(Error::internal("idom"))?;
        kids.at_mut(d)?.push(b)?;
    }
    let mut stacks: [FVec<'h, Value>; NVARS] = [
        FVec::new(heap),
        FVec::new(heap),
        FVec::new(heap),
        FVec::new(heap),
        FVec::new(heap),
        FVec::new(heap),
        FVec::new(heap),
        FVec::new(heap),
        FVec::new(heap),
        FVec::new(heap),
    ];
    // At program entry only r1 (the context) and r10 are initialized; the
    // verifier rejects any read of the others. Modelling them as undefined
    // (not as parameters) keeps ePass from reading them itself, e.g. when it
    // passes all five registers to a helper of unknown arity.
    //
    // A subprogram is entered with r1..r5 as its caller (or the kernel's
    // callback convention) left them, and which of them are set differs per
    // call site and per callback. Only the registers the function reads
    // before writing on some path (the reads the verifier checks) become
    // parameters: ePass copies a parameter out of its register at entry, so a
    // parameter the function does not need could be a register that is not
    // initialized there.
    let entry_params: u16 = match env {
        Some(e) if e.index != 0 => blocks.first().map_or(0, |b| b.live_in_req) & R1_R5,
        _ => 1 << 1,
    };
    // A subprogram that leaves an incoming argument register untouched up to
    // a call that may read it without the verifier requiring it (a call of
    // unknown signature: the verifier checks a kfunc's arguments against its
    // BTF prototype in the caller's registers; an optional `trace_printk`
    // argument the format string may use) may be forwarding a value to it.
    // That register is not a parameter, so codegen would not keep it: refuse
    // instead of passing the callee a different value. The main program is
    // exempt (r2..r5 are uninitialized at its entry).
    if env.is_some_and(|e| e.index != 0) && blocks.first().map_or(0, |b| b.live_in_unk) & R1_R5 & !entry_params != 0 {
        return Err(Error::unsupported("an incoming argument register reaches a call of unknown signature or an optional argument"));
    }
    for (r, st) in stacks.iter_mut().enumerate() {
        st.push(if entry_params & (1 << r) != 0 { Value::Param(r as u8) } else { Value::Undef })?;
    }
    // Walk frames: (block, entered, saved stack heights).
    let mut walk: FVec<'h, (BlockId, bool, [u32; NVARS])> = FVec::new(heap);
    walk.push((entry, false, [0; NVARS]))?;
    while let Some(&(b, entered, saved)) = walk.last() {
        ctx.tick()?;
        if entered {
            walk.pop();
            for (st, &h) in stacks.iter_mut().zip(saved.iter()) {
                st.truncate(h as usize);
            }
            continue;
        }
        let mut heights = [0u32; NVARS];
        for (h, st) in heights.iter_mut().zip(stacks.iter()) {
            *h = st.len() as u32;
        }
        if let Some(top) = walk.last_mut() {
            *top = (b, true, heights);
        }
        let phis = *phi_of.at(b)?;
        for (r, &p) in phis.iter().enumerate() {
            if p != NONE {
                stacks.get_mut(r).ok_or(Error::internal("stack"))?.push(Value::Insn(InsnId(p)))?;
            }
        }
        let k = *bc_of.at(b)?;
        if k != NONE {
            let bb = *blocks.get(k as usize).ok_or(Error::internal("block"))?;
            let mut before = [0usize; NVARS];
            for (h, st) in before.iter_mut().zip(stacks.iter()) {
                *h = st.len();
            }
            let g = Guard {
                dom: &dom,
                exits: &exits,
                block: b,
            };
            translate_block(&mut f, b, &bb, prog, &slot_kind, &mut stacks, facts, ctx, &g, env)?;
            hint_writes(&mut f, &stacks, &before)?;
        }
        // Fill successor phi inputs for the edge from b.
        for &s in f.successors(b)?.as_slice() {
            let sp = *phi_of.at(s)?;
            for (r, &p) in sp.iter().enumerate() {
                if p == NONE {
                    continue;
                }
                let v = *stacks
                    .get(r)
                    .and_then(|st| st.last())
                    .ok_or(Error::internal("stack"))?;
                let phi = InsnId(p);
                let mut idx = None;
                for (j, o) in f.operand_ids(phi)?.enumerate() {
                    if f.opnd(o)?.block == Some(b) {
                        idx = Some(j);
                        break;
                    }
                }
                let j = idx.ok_or(Error::internal("phi input for edge"))?;
                f.set_operand(phi, j, v)?;
            }
        }
        for &c in kids.at(b)?.iter().rev() {
            walk.push((c, false, [0; NVARS]))?;
        }
    }
    verify(&f, ctx, false)?;
    if let Some(pc) = unreachable_at {
        return Err(unsupported(
            "code unreachable from the entry (exception callback or subprogram)",
            pc,
        ));
    }
    Ok(f)
}

/// Decides whether a block is executed on every path to an exit.
///
/// A read of an uninitialized register (or a write to r10) is rejected by
/// the verifier only when the instruction is reached. The verifier prunes
/// branches it can prove are never taken, so a program it accepts may hold
/// such an instruction on a conditional path it proves dead
/// (verifier_bounds*.c, verifier_spill_fill.c, ...). A block that dominates
/// every exit runs on every feasible path, so there the instruction is a
/// real error and the lifter reports it; elsewhere it is lifted as a trap
/// ([`trap`]).
struct Guard<'a, 'h> {
    dom: &'a DomTree<'h>,
    exits: &'a FVec<'h, BlockId>,
    block: BlockId,
}

impl Guard<'_, '_> {
    fn unavoidable(&self) -> bool {
        !self.exits.is_empty() && self.exits.iter().all(|&e| self.dom.dominates(self.block, e))
    }
}

/// Stand in for an instruction the verifier rejects when reached: a call to
/// the invalid helper that libbpf uses as poison. The verifier then rejects
/// the output exactly when it would have rejected the original instruction
/// (iff the path is feasible), with a different message.
fn trap(bld: &mut Builder<'_, '_>) -> Result<()> {
    bld.emit(
        Op::Call {
            callee: Callee::Helper(bpf::poison::CORE_RELO),
            unknown_arity: false,
        },
        &[],
    )?;
    Ok(())
}

/// Read register `r` for a strict use. An undefined register is an input
/// error where the read is unavoidable, a trap and the value 0 elsewhere.
fn read(
    bld: &mut Builder<'_, '_>,
    g: &Guard<'_, '_>,
    stacks: &[FVec<'_, Value>; NVARS],
    r: u8,
    pc: usize,
) -> Result<Value> {
    let v = read_any(stacks, r)?;
    if v == Value::Undef {
        if g.unavoidable() {
            return Err(bad("read of an uninitialized register", pc));
        }
        trap(bld)?;
        return Ok(Value::Const(0));
    }
    Ok(v)
}

fn read_any(stacks: &[FVec<'_, Value>; NVARS], r: u8) -> Result<Value> {
    if r == bpf::R10 {
        return Ok(Value::FramePtr);
    }
    stacks
        .get(r as usize)
        .and_then(|s| s.last())
        .copied()
        .ok_or(Error::invalid_input("bad register"))
}

/// Define register `r`. A write to r10 is an error where it is unavoidable
/// (the verifier: "frame pointer is read only"), a trap elsewhere.
fn write(
    bld: &mut Builder<'_, '_>,
    g: &Guard<'_, '_>,
    stacks: &mut [FVec<'_, Value>; NVARS],
    r: u8,
    v: Value,
    pc: usize,
) -> Result<()> {
    if r == bpf::R10 && !g.unavoidable() {
        return trap(bld);
    }
    stacks
        .get_mut(r as usize)
        .ok_or(bad("write to r10 or an invalid register", pc))?
        .push(v)
}

/// Record the original register of every instruction result defined while
/// translating a block (the allocator tries it first).
fn hint_writes(f: &mut Function<'_>, stacks: &[FVec<'_, Value>; NVARS], before: &[usize; NVARS]) -> Result<()> {
    for (r, st) in stacks.iter().enumerate() {
        let from = before.get(r).copied().unwrap_or(0);
        for &v in st.as_slice().get(from..).unwrap_or(&[]) {
            if let Value::Insn(i) = v {
                if f.insn(i)?.hint.is_none() {
                    f.set_hint(i, Some(r as u8))?;
                }
            }
        }
    }
    Ok(())
}

fn sext32(imm: i32) -> u64 {
    imm as i64 as u64
}

fn zext32(imm: i32) -> u64 {
    imm as u32 as u64
}

#[allow(clippy::too_many_arguments)]
fn translate_block(
    f: &mut Function<'_>,
    b: BlockId,
    bb: &BBlock,
    prog: &[BpfInsn],
    slot_kind: &ChunkVec<'_, u8>,
    stacks: &mut [FVec<'_, Value>; NVARS],
    facts: &dyn Facts,
    ctx: &Ctx<'_>,
    g: &Guard<'_, '_>,
    env: Option<&FuncEnv<'_>>,
) -> Result<()> {
    let mut pc = bb.start;
    let body_end = if matches!(bb.kind, End::Fall) { bb.end } else { bb.last };
    while pc < body_end {
        ctx.tick()?;
        let i = prog.get(pc).copied().ok_or(bad("pc", pc))?;
        let wide = *slot_kind.get(pc).unwrap_or(&0) == 1;
        let mut bld = Builder::new(f, At::BeforeTerminator(b));
        bld.set_origin(Some(pc as u32));
        if i.dst > 10 || i.src > 10 {
            return Err(bad("bad register number", pc));
        }
        match i.class() {
            class::ALU | class::ALU64 => lift_alu(&mut bld, g, i, pc, stacks)?,
            class::LD => {
                if wide {
                    let hi = prog.get(pc + 1).map_or(0, |t| t.imm);
                    let imm64 = zext32(i.imm) | ((hi as u32 as u64) << 32);
                    let v = if i.src == 0 {
                        Value::Const(imm64)
                    } else {
                        let kind = SymKind::from_src_reg(i.src).ok_or(bad("bad ld_imm64 source", pc))?;
                        if kind == SymKind::Func {
                            // The immediate is a signed offset in slots from the
                            // slot after this instruction's first slot (the
                            // verifier reads `pc + imm + 1`); the IR names the
                            // callee by its index in the function table.
                            let Some(e) = env else {
                                return Err(unsupported("ld_imm64 of a function (callbacks)", pc));
                            };
                            if prog.get(pc + 1).is_some_and(|t| t.imm != 0) {
                                return Err(bad("function reference with a high immediate", pc));
                            }
                            let target = e.starts.get(e.index).map_or(-1, |&b| i64::from(b) + pc as i64 + i64::from(i.imm) + 1);
                            let callee = e.function_at(target).ok_or(bad("function reference is not a function start", pc))?;
                            bld.ldsym(SymKind::Func, callee as u64)?
                        } else {
                            bld.ldsym(kind, imm64)?
                        }
                    };
                    write(&mut bld, g, stacks, i.dst, v, pc)?;
                } else {
                    lift_opaque(&mut bld, g, i, pc, stacks)?;
                }
            }
            class::LDX => {
                let signed = match i.mode() {
                    mode::MEM => false,
                    mode::MEMSX => true,
                    _ => return Err(bad("bad load mode", pc)),
                };
                let size = size_of(i)?;
                if signed && size == Size::B8 {
                    return Err(bad("sign-extending 8-byte load", pc));
                }
                let base = read(&mut bld, g, stacks, i.src, pc)?;
                let v = bld.load(size, signed, base, i.off)?;
                write(&mut bld, g, stacks, i.dst, v, pc)?;
            }
            class::ST => {
                if i.mode() != mode::MEM {
                    return Err(bad("bad store mode", pc));
                }
                let base = read(&mut bld, g, stacks, i.dst, pc)?;
                bld.store(size_of(i)?, base, i.off, Value::Const(sext32(i.imm)))?;
            }
            class::STX => match i.mode() {
                mode::MEM => {
                    let base = read(&mut bld, g, stacks, i.dst, pc)?;
                    let v = read(&mut bld, g, stacks, i.src, pc)?;
                    bld.store(size_of(i)?, base, i.off, v)?;
                }
                mode::ATOMIC => lift_opaque(&mut bld, g, i, pc, stacks)?,
                _ => return Err(bad("bad store mode", pc)),
            },
            class::JMP | class::JMP32 => match i.op() {
                jmp::CALL if i.class() == class::JMP => lift_call(&mut bld, g, i, pc, stacks, facts, env)?,
                _ => return Err(bad("unexpected jump in block body", pc)),
            },
            _ => return Err(bad("unknown instruction class", pc)),
        }
        pc += if wide { 2 } else { 1 };
    }
    // Terminator operands.
    if let Some(t) = f.terminator(b)? {
        match f.op(t)? {
            Op::CondBr { w, .. } => {
                let li = prog.get(bb.last).copied().ok_or(bad("pc", bb.last))?;
                let mut bld = Builder::new(f, At::BeforeTerminator(b));
                bld.set_origin(Some(bb.last as u32));
                let a = read(&mut bld, g, stacks, li.dst, bb.last)?;
                let c = if li.uses_reg() {
                    read(&mut bld, g, stacks, li.src, bb.last)?
                } else {
                    Value::Const(match w {
                        Width::W64 => sext32(li.imm),
                        Width::W32 => zext32(li.imm),
                    })
                };
                f.set_operand(t, 0, a)?;
                f.set_operand(t, 1, c)?;
            }
            Op::Ret => {
                // r0 may be unset: a void struct_ops hook returns nothing
                // and the verifier accepts `exit` there. The output exits
                // the same way, so the verifier decides as it did before.
                let r0 = read_any(stacks, bpf::R0)?;
                f.set_operand(t, 0, r0)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn size_of(i: BpfInsn) -> Result<Size> {
    Ok(match i.size() {
        bpf::size::B => Size::B1,
        bpf::size::H => Size::B2,
        bpf::size::W => Size::B4,
        _ => Size::B8,
    })
}

fn lift_alu(
    bld: &mut Builder<'_, '_>,
    g: &Guard<'_, '_>,
    i: BpfInsn,
    pc: usize,
    stacks: &mut [FVec<'_, Value>; NVARS],
) -> Result<()> {
    let w = if i.class() == class::ALU64 { Width::W64 } else { Width::W32 };
    let imm = match w {
        Width::W64 => sext32(i.imm),
        Width::W32 => zext32(i.imm),
    };
    let op = i.op();
    match op {
        alu::MOV => {
            if !i.uses_reg() {
                if i.off != 0 || i.src != 0 {
                    return Err(bad("reserved fields in mov", pc));
                }
                return write(bld, g, stacks, i.dst, Value::Const(imm), pc);
            }
            if w == Width::W64 && i.off == 1 && opaque_signature(i.to_u64()).is_some() {
                // addr_space_cast (arena): kernel/bpf/verifier.c, check_alu_op
                // and the BPF_MOV case of the instruction check.
                return lift_opaque(bld, g, i, pc, stacks);
            }
            if i.imm != 0 {
                return Err(bad("reserved fields in mov", pc));
            }
            let s = read(bld, g, stacks, i.src, pc)?;
            let v = match (i.off, w) {
                (0, Width::W64) => s,
                (0, Width::W32) => match s {
                    Value::Const(c) => Value::Const(c & 0xffff_ffff),
                    _ => bld.ext(32, false, Width::W64, s)?,
                },
                (8, _) | (16, _) | (32, Width::W64) => bld.ext(i.off as u8, true, w, s)?,
                _ => return Err(bad("bad movsx width", pc)),
            };
            write(bld, g, stacks, i.dst, v, pc)
        }
        alu::NEG => {
            if i.uses_reg() || i.off != 0 {
                return Err(bad("reserved fields in neg", pc));
            }
            let a = read(bld, g, stacks, i.dst, pc)?;
            let v = bld.neg(w, a)?;
            write(bld, g, stacks, i.dst, v, pc)
        }
        alu::END => {
            let bits = match i.imm {
                16 | 32 | 64 => i.imm as u8,
                _ => return Err(bad("bad byte-swap width", pc)),
            };
            let kind = match (w, i.uses_reg()) {
                (Width::W32, false) => SwapKind::ToLe,
                (Width::W32, true) => SwapKind::ToBe,
                (Width::W64, false) => SwapKind::Swap,
                (Width::W64, true) => return Err(bad("reserved byte-swap encoding", pc)),
            };
            let a = read(bld, g, stacks, i.dst, pc)?;
            let v = bld.bswap(bits, kind, a)?;
            write(bld, g, stacks, i.dst, v, pc)
        }
        _ => {
            let bop = match (op, i.off) {
                (alu::ADD, 0) => BinOp::Add,
                (alu::SUB, 0) => BinOp::Sub,
                (alu::MUL, 0) => BinOp::Mul,
                (alu::DIV, 0) => BinOp::UDiv,
                (alu::DIV, 1) => BinOp::SDiv,
                (alu::MOD, 0) => BinOp::UMod,
                (alu::MOD, 1) => BinOp::SMod,
                (alu::OR, 0) => BinOp::Or,
                (alu::AND, 0) => BinOp::And,
                (alu::LSH, 0) => BinOp::Shl,
                (alu::RSH, 0) => BinOp::LShr,
                (alu::ARSH, 0) => BinOp::AShr,
                (alu::XOR, 0) => BinOp::Xor,
                _ => return Err(bad("unknown or reserved ALU operation", pc)),
            };
            let a = read(bld, g, stacks, i.dst, pc)?;
            let b = if i.uses_reg() {
                read(bld, g, stacks, i.src, pc)?
            } else {
                Value::Const(imm)
            };
            let v = bld.bin(bop, w, a, b)?;
            write(bld, g, stacks, i.dst, v, pc)
        }
    }
}

fn lift_opaque(
    bld: &mut Builder<'_, '_>,
    g: &Guard<'_, '_>,
    i: BpfInsn,
    pc: usize,
    stacks: &mut [FVec<'_, Value>; NVARS],
) -> Result<()> {
    let sig = opaque_signature(i.to_u64()).ok_or(unsupported("unsupported instruction", pc))?;
    let mut args = [Value::Undef; 11];
    let mut n = 0usize;
    for r in 0..=10u8 {
        if sig.uses & (1 << r) != 0 {
            if let Some(slot) = args.get_mut(n) {
                *slot = read(bld, g, stacks, r, pc)?;
            }
            n += 1;
        }
    }
    let id = bld.emit(Op::Opaque(sig), args.get(..n).unwrap_or(&[]))?;
    for r in 1..=5u8 {
        if sig.clobbers & (1 << r) != 0 {
            write(bld, g, stacks, r, Value::Undef, pc)?;
        }
    }
    if let Some(d) = sig.def {
        write(bld, g, stacks, d, Value::Insn(id), pc)?;
    }
    Ok(())
}

fn lift_call(
    bld: &mut Builder<'_, '_>,
    g: &Guard<'_, '_>,
    i: BpfInsn,
    pc: usize,
    stacks: &mut [FVec<'_, Value>; NVARS],
    facts: &dyn Facts,
    env: Option<&FuncEnv<'_>>,
) -> Result<()> {
    if i.src == bpf::call::LOCAL {
        return lift_local_call(bld, g, i, pc, stacks, env);
    }
    let (callee, sig) = match i.src {
        bpf::call::HELPER => (Callee::Helper(i.imm), facts.helper(i.imm)),
        bpf::call::KFUNC => (
            Callee::Kfunc {
                btf_id: i.imm,
                fd_idx: i.off,
            },
            facts.kfunc(i.imm, i.off),
        ),
        bpf::call::ECALL => return Err(unsupported("ecall", pc)),
        _ => return Err(bad("bad call source", pc)),
    };
    let mut args = [Value::Undef; 5];
    let (n, unknown) = match sig {
        Some(s) => {
            let n = (s.nargs as usize).min(5);
            for k in 0..n {
                let mut v = read_any(stacks, (k + 1) as u8)?;
                if v == Value::Undef && k < s.optional_from as usize {
                    // The verifier checks the declared arguments only when
                    // the call is reached (see `Guard`).
                    if g.unavoidable() {
                        return Err(bad("call argument register is uninitialized", pc));
                    }
                    trap(bld)?;
                    v = Value::Const(0);
                }
                if let Some(a) = args.get_mut(k) {
                    *a = v;
                }
            }
            (n, false)
        }
        None if facts.allow_unknown_calls() => {
            for (k, a) in args.iter_mut().enumerate() {
                *a = read_any(stacks, (k + 1) as u8)?;
            }
            (5, true)
        }
        None => return Err(unsupported("call with an unknown signature", pc)),
    };
    let id = bld.emit(
        Op::Call {
            callee,
            unknown_arity: unknown,
        },
        args.get(..n).unwrap_or(&[]),
    )?;
    for r in 1..=5u8 {
        write(bld, g, stacks, r, Value::Undef, pc)?;
    }
    // A call that returns nothing (`RET_VOID` helper, kfunc declared `void`)
    // leaves r0 not initialised for the verifier. The program cannot have
    // read it (the verifier would have rejected it, except for the `exit` of
    // a void struct_ops/LSM program), so r0 is undefined here: nothing in the
    // output may read it, in particular no phi copy at a shared exit.
    let void = matches!(sig, Some(s) if s.ret == RetClass::Void);
    write(bld, g, stacks, bpf::R0, if void { Value::Undef } else { Value::Insn(id) }, pc)
}

/// The fields of a `may_goto` the verifier accepts (`BPF_JMP | BPF_JCOND`,
/// `src_reg = BPF_MAY_GOTO`, no registers, no immediate).
fn check_may_goto(i: BpfInsn, pc: usize) -> Result<()> {
    if i.class() != class::JMP || i.src != 0 || i.dst != 0 || i.imm != 0 {
        return Err(bad("invalid may_goto encoding", pc));
    }
    Ok(())
}

/// A bpf-to-bpf call. The callee is opaque: it reads whichever of r1..r5 the
/// program has set, clobbers r0..r5 and returns in r0. Registers that are
/// not set at the call are passed as `undef` (nothing is emitted for them),
/// so ePass keeps every argument the original provided and invents none.
fn lift_local_call(
    bld: &mut Builder<'_, '_>,
    g: &Guard<'_, '_>,
    i: BpfInsn,
    pc: usize,
    stacks: &mut [FVec<'_, Value>; NVARS],
    env: Option<&FuncEnv<'_>>,
) -> Result<()> {
    let Some(e) = env else {
        return Err(unsupported("bpf-to-bpf call", pc));
    };
    if i.dst != 0 || i.off != 0 {
        return Err(bad("reserved fields in a bpf-to-bpf call", pc));
    }
    let base = e.starts.get(e.index).map_or(-1, |&b| i64::from(b));
    let target = base + pc as i64 + i64::from(i.imm) + 1;
    let callee = e.function_at(target).ok_or(bad("call target is not a function start", pc))?;
    if callee == e.index {
        return Err(unsupported("recursive call", pc));
    }
    let mut args = [Value::Undef; 5];
    for (k, a) in args.iter_mut().enumerate() {
        *a = read_any(stacks, (k + 1) as u8)?;
    }
    let id = bld.emit(
        Op::Call {
            callee: Callee::Local(crate::ir::FuncId(callee as u32)),
            unknown_arity: true,
        },
        &args,
    )?;
    for r in 1..=5u8 {
        write(bld, g, stacks, r, Value::Undef, pc)?;
    }
    // A callee that never sets r0 leaves it not initialised in the caller
    // (as a void helper does): the program cannot read it, and nothing in
    // the output may (no phi copy at a join, for instance).
    let nothing = e.params.get(callee).is_some_and(|&m| m & RETURNS_NOTHING != 0);
    write(bld, g, stacks, bpf::R0, if nothing { Value::Undef } else { Value::Insn(id) }, pc)
}
