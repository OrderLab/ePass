//! Run-time guards shared by the validation passes (`helper_check`, `ret_range`, `assert`): a compare and
//! a branch to a `throw` block, which `lower_throw` turns into `return throw_ret` (after releasing the
//! ring-buffer reservations that are outstanding there).
//!
//! The throw block is shared by all guards of a function, unless the function reserves ring-buffer memory:
//! then every guard gets its own block, so that `lower_throw` can release exactly the reservations that
//! are outstanding at that guard.

use crate::error::Result;
use crate::ir::func::At;
use crate::ir::{BinOp, BlockId, Cond, FrameSlot, Function, InsnId, Op, SlotId, Value, Width};
use crate::passes::forget::{idiom, Kind};
use crate::passes::util::{has_ringbuf_reserve, split_before};

/// Guard emitter of one function.
#[derive(Debug)]
pub struct Guards {
    shared: Option<BlockId>,
    per_guard: bool,
    /// Guards emitted so far.
    pub inserted: u32,
}

impl Guards {
    pub fn new(f: &Function<'_>) -> Result<Guards> {
        Ok(Guards { shared: None, per_guard: has_ringbuf_reserve(f)?, inserted: 0 })
    }

    /// `if a cond b: throw`, placed immediately in front of `at` (which must not be a phi). The inserted
    /// compare and the throw carry `origin`. Returns the instruction that is now `at`: `at` itself, or,
    /// when `at` was its block's terminator, the copy that the split put in the new block.
    #[allow(clippy::too_many_arguments)]
    pub fn guard<'h>(&mut self, f: &mut Function<'h>, at: InsnId, origin: Option<u32>, cond: Cond, w: Width, a: Value, b: Value) -> Result<InsnId> {
        let was_term = f.op(at)?.is_terminator();
        let (head, tail) = split_before(f, at)?;
        let eb = match (self.shared, self.per_guard) {
            (Some(e), false) => e,
            _ => {
                let e = f.add_block()?;
                let t = f.insert(At::End(e), Op::Throw, &[])?;
                f.set_origin(t, origin)?;
                if !self.per_guard {
                    self.shared = Some(e);
                }
                e
            }
        };
        let c = f.insert(At::End(head), Op::CondBr { cond, w, t: eb, f: tail }, &[a, b])?;
        f.set_origin(c, origin)?;
        self.inserted += 1;
        if was_term {
            return f.terminator(tail)?.ok_or(crate::error::Error::internal("guard: split lost the terminator"));
        }
        Ok(at)
    }
}

/// Parse a signed or unsigned decimal or `0x` number into its 64-bit pattern (`-1` is `u64::MAX`).
pub fn parse_i64_pattern(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix('-') {
        Some(r) => crate::passes::util::parse_u64(r).filter(|&v| v <= 1u64 << 63).map(|v| v.wrapping_neg()),
        None => crate::passes::util::parse_u64(s),
    }
}

/// `key=value` items of a pass argument, separated by `,` or `;`.
pub fn kv_items(arg: Option<&str>) -> impl Iterator<Item = (&str, Option<&str>)> {
    arg.unwrap_or("")
        .split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| match s.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (s, None),
        })
}

/// How an independent check makes the verifier forget the checked value (option `indep=`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Indep {
    /// The 4-byte stack round trip when the value provably fits in 32 bits, else the xor identity with
    /// the uninitialised ePass slot (a privileged load: the verifier lets it read uninitialised stack).
    Auto,
    /// Always the xor identity with the slot.
    Xor,
    /// The xor identity with `bpf_get_prandom_u32()` (no stack, any loader; a helper call per check).
    Rand,
}

/// Parse the value of `indep=`: `0` (none), `1`/`auto`, `xor`, `rand`.
pub fn parse_indep(v: Option<&str>) -> Option<Option<Indep>> {
    Some(match v? {
        "0" => None,
        "1" | "auto" => Some(Indep::Auto),
        "xor" => Some(Indep::Xor),
        "rand" => Some(Indep::Rand),
        _ => return None,
    })
}

/// Emits copies of values that the verifier knows nothing about, with the idioms of the `forget` pass;
/// one ePass slot per function, created on first need.
#[derive(Debug)]
pub struct Forgetter {
    mode: Indep,
    slot: Option<SlotId>,
}

impl Forgetter {
    pub fn new(mode: Indep) -> Forgetter {
        Forgetter { mode, slot: None }
    }

    fn slot<'h>(&mut self, f: &mut Function<'h>) -> Result<Option<SlotId>> {
        if self.slot.is_none() {
            self.slot = Some(f.add_slot(FrameSlot { size: 8, align: 8, may_hold_ptr: false })?);
        }
        Ok(self.slot)
    }

    /// A copy of `v` placed at `at`, equal to `v` at run time and unknown to the verifier. `bits`: an upper
    /// bound on the significant bits of `v` (64 when nothing is known). `auto` uses the stack round trip
    /// for `v + 1` and subtracts 1 when `v` has at most 31 bits: the stored value is never 0, which the
    /// verifier would record as `STACK_ZERO` and read back as a known 0 when it knows `v` is 0; otherwise
    /// the xor identity with the slot.
    pub fn copy<'h>(&mut self, f: &mut Function<'h>, at: At, v: Value, bits: u8, origin: Option<u32>) -> Result<Value> {
        let tag = origin.unwrap_or(0);
        match self.mode {
            Indep::Auto if bits <= 31 => {
                let slot = self.slot(f)?;
                let t = f.insert(at, Op::Bin { op: BinOp::Add, w: Width::W64 }, &[v, Value::Const(1)])?;
                f.set_origin(t, origin)?;
                let x = idiom(f, slot, At::After(t), Value::Insn(t), Kind::Stack, Some(tag))?;
                let xi = x.as_insn().ok_or(crate::error::Error::internal("forget copy"))?;
                let r = f.insert(At::After(xi), Op::Bin { op: BinOp::Sub, w: Width::W64 }, &[x, Value::Const(1)])?;
                f.set_origin(r, origin)?;
                Ok(Value::Insn(r))
            }
            Indep::Auto | Indep::Xor => {
                let slot = self.slot(f)?;
                idiom(f, slot, at, v, Kind::XorSlot, Some(tag))
            }
            Indep::Rand => idiom(f, None, at, v, Kind::XorRand, Some(tag)),
        }
    }

    /// `p + z` placed at `at`, where `z` is 0 at run time and to the verifier an unknown scalar in
    /// `[-1, 2^32 - 2]` (the stack round trip of 1, minus 1; bounded below, as pointer arithmetic needs):
    /// a copy of the pointer `p` whose offset the verifier does not know, so it cannot decide `copy == 0`.
    /// Only for a register type that allows arithmetic with an unknown scalar, and only a load with
    /// `CAP_PERFMON` may do it (and compare the result): measured on 6.12.120.
    pub fn ptr_copy<'h>(&mut self, f: &mut Function<'h>, at: At, p: Value, origin: Option<u32>) -> Result<Value> {
        let slot = self.slot(f)?;
        let one = idiom(f, slot, at, Value::Const(1), Kind::Stack, Some(origin.unwrap_or(0)))?;
        let one_i = one.as_insn().ok_or(crate::error::Error::internal("ptr_copy"))?;
        let z = f.insert(At::After(one_i), Op::Bin { op: BinOp::Sub, w: Width::W64 }, &[one, Value::Const(1)])?;
        f.set_origin(z, origin)?;
        let x = f.insert(At::After(z), Op::Bin { op: BinOp::Add, w: Width::W64 }, &[p, Value::Insn(z)])?;
        f.set_origin(x, origin)?;
        Ok(Value::Insn(x))
    }
}
