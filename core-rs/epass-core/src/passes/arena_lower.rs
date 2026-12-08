//! `arena_lower` (Finalize, loader-only): run an arena program on a kernel
//! without arena, or in a program type that cannot use one, by mapping the
//! whole arena onto the value of one array map.
//!
//! The loader replaces the arena map by a `BPF_MAP_TYPE_ARRAY` with one
//! entry (`BPF_F_MMAPABLE`, value size `size + pad + 4096`) before the
//! program is loaded and names it in the options:
//!
//! ```text
//! arena_lower(fd=<map fd>,size=<arena bytes, power of 2>,pad=4096,hdr=<byte offset of the allocator header>,
//!             [pages=<arena pages>,]alloc=<btf id of bpf_arena_alloc_pages>,free=<btf id of bpf_arena_free_pages>)
//! ```
//!
//! | value bytes | contents |
//! |---|---|
//! | `[0, size)` | the arena, same layout (globals at their arena offsets) |
//! | `[size, size + pad)` | slack for constant offsets |
//! | `[hdr, hdr + 40)` | allocator header: `u64 bump`, `u64 freelist` (`gen << 32 \| page offset`), `u64 n_alloc`, `u64 n_free`, `u64 n_fail` |
//!
//! `pad` defaults to 4096, `hdr` to `size + pad`; `alloc` and `free` are
//! optional (calls of kfuncs that are not named stay as they are). An
//! optional `pages=<n>` (default `size / 4096`) is the arena map's own page
//! count when `size` was rounded up to a power of 2: the allocator hands out
//! no page past it, so a program that exhausts its arena still does. The pass
//! compares the ids only: on a kernel without arena the loader relocates the
//! two kfuncs to sentinel ids and passes those. A call it replaces must pass
//! the arena map itself (an `ld_imm64` of map fd `fd`, directly or through
//! phis) as its first argument, as the verifier demands of the kfunc;
//! anything else is refused, before any rewriting, with the instruction's
//! index in the error.
//!
//! **Value form.** Every arena value becomes a 32-bit offset from the arena
//! start, in both of the program's address spaces (kernel and user
//! pointers are the same offset):
//! - `addr_space_cast` in either direction becomes a zero-extending move;
//! - `ld_imm64` of a map value of `fd` (an arena global, `BPF_PSEUDO_MAP_VALUE`
//!   as libbpf relocates `.addr_space.1`) becomes its offset, a constant;
//! - the alloc kfunc returns an offset, NULL stays 0.
//!
//! **Arena values** are the results of casts (the verifier types a cast's
//! result as an arena pointer whatever its operand was; a cast of a pointer
//! that is provably not an arena value, through phis and constant offsets an
//! `ld_imm64` of another map, the frame, the context or a helper's pointer
//! result, is refused: natively it names an arena page nothing backs,
//! lowered it would be an offset into the heap), those
//! `ld_imm64`s and the alloc kfunc, and what ALU operations, moves,
//! extensions and phis compute from them. A value that may also be another
//! pointer (a frame or map address, a helper's pointer result) is left
//! alone. Clang casts every `__arena` pointer right before it is
//! dereferenced, so a base that the analysis misses stays a dereference of a
//! scalar, which the verifier rejects.
//!
//! **Dereferences** `[b + k]` of `size` bytes with an arena value `b` (loads,
//! stores, and atomics, which are opaque instructions), with
//! `heap = ld_imm64 map_value(fd, 0)` and `MASK = size - 1`:
//!
//! | case | rewrite |
//! |---|---|
//! | `0 <= k <= pad - size` | `t = b & MASK; t = heap + t; [t + k]` |
//! | otherwise | `t = (b + k) & MASK; t = heap + t; [t + 0]` |
//!
//! The verifier sees a map-value pointer whose variable part is at most
//! `MASK`, so every access stays inside the map value. `heap` and `b & MASK`
//! are shared within a block. An arena access out of bounds wraps around
//! inside the arena instead of faulting, and a page that was never allocated
//! (or was freed) is ordinary map memory: a store to it is kept and read back
//! later, where natively the store is dropped and the load reads 0.
//!
//! **Page allocator**, inline at each call site, on the header:
//! - `bpf_arena_alloc_pages(map, addr, cnt, node, flags)`: `addr != 0`
//!   (fixed-address allocation is not supported), `flags != 0`, `cnt == 0` or
//!   more pages than the arena has return 0 and count in `n_fail`. One page is
//!   popped from the free list first (four `cmpxchg` tries on the
//!   generation-tagged head); more pages, an empty list or four lost races
//!   take `fetch_add(bump, cnt * 4096)`, which fails (rolled back, `n_fail`)
//!   past the arena (`pages`).
//! - `bpf_arena_free_pages(map, ptr, cnt)`: nothing for NULL, a pointer into
//!   page 0 or past the arena, or `cnt == 0`; at most 16 pages (the rest leak
//!   and count in `n_fail`) and none past the arena's end: each page is
//!   zeroed (`bpf_probe_read_kernel(page, 4096, NULL)`, which fails and
//!   clears its destination: one helper call for the verifier instead of a
//!   loop of 512 stores; it needs CAP_PERFMON and no lockdown of kernel
//!   reads) and linked to the next, and the run is pushed with four
//!   `cmpxchg` tries (pages that lose all four leak and count in `n_fail`).
//!   The first word of a free page holds the link; the run's first page is
//!   the next one a single-page allocation gets.
//!
//! The loader sets `bump` to the first free page after the globals (and
//! after anything else it places there; at least 4096: page 0 is never
//! handed out, and an empty list is offset 0).
//!
//! **Verification cost.** The verifier follows every branch of the inline
//! code at every call, keeps each one pending (8192 at most) and marks the
//! registers that branches and pointer arithmetic depend on as precise. The
//! allocator therefore merges its checks where one compare does, and reads
//! its non-constant arguments through a stack slot that it overwrites with an
//! atomic add of 0, so that the verifier knows nothing about them there: the
//! kfunc call it replaces marked none of the program's values precise, and a
//! loop of the program that converged before (an open-coded iterator,
//! `may_goto`) still does. A constant-bound loop around allocation calls
//! costs about 14 pending states and 600 processed instructions per
//! iteration, so the verifier gives up after a few hundred iterations.
//!
//! **Limits.** Pointers that the program stores are offsets, so user space
//! must read them as offsets. Arena kfuncs other than these two are not
//! lowered. The pass is refused in the kernel host (`pm::LOADER_ONLY`):
//! only a loader can substitute the map.

use crate::error::{Error, Result};
use crate::facts::RetClass;
use crate::ir::func::At;
use crate::ir::verify::opaque_signature;
use crate::ir::{BinOp, BlockId, Callee, Cond, FrameSlot, Function, InsnId, Op, OpaqueInsn, Size, SlotId, SymKind, Value, Width};
use crate::mem::{FVec, IdxVec};
use crate::passes::util::{parse_u64, split_before};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "arena_lower",
    phase: Phase::Finalize,
    after: &[],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |a| parse(a).map(|_| ()),
    run,
};

const PAGE: u64 = 4096;
/// Largest arena: the verifier refuses a map-value pointer whose variable
/// offset can reach `BPF_MAX_VAR_OFF` (`1 << 29`).
const MAX_SIZE: u64 = 1 << 29;
/// `bpf_probe_read_kernel`: a failed read (from NULL) zeroes the destination.
const PROBE_READ_KERNEL: i32 = 113;
/// Pages one free call releases at most.
const FREE_MAX: u64 = 16;
/// `cmpxchg` attempts per free-list operation.
const TRIES: usize = 4;
/// Header fields (byte offsets from `hdr`).
const H_BUMP: i16 = 0;
const H_LIST: i16 = 8;
const H_ALLOC: i16 = 16;
const H_FREE: i16 = 24;
const H_FAIL: i16 = 32;
const H_SIZE: u64 = 40;

/// The pass options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Args {
    fd: u32,
    size: u64,
    pad: u64,
    hdr: u64,
    /// Bytes the allocator hands out: the arena map's own size, which the
    /// power of 2 `size` may exceed.
    limit: u64,
    alloc: Option<i32>,
    free: Option<i32>,
}

impl Args {
    fn mask(&self) -> u64 {
        self.size - 1
    }
    fn page_mask(&self) -> u64 {
        self.mask() & !(PAGE - 1)
    }
    fn heap_sym(&self, off: u64) -> Op {
        Op::LdSym { kind: SymKind::MapValueFd, imm: u64::from(self.fd) | (off << 32) }
    }
}

fn parse(arg: Option<&str>) -> Result<Args> {
    let bad = |m: &'static str| Error::invalid_input(m);
    let mut fd = None;
    let mut size = None;
    let mut pad = None;
    let mut hdr = None;
    let mut pages = None;
    let mut alloc = None;
    let mut free = None;
    for item in arg.unwrap_or("").split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (k, v) = item.split_once('=').ok_or(bad("arena_lower: options are key=value"))?;
        let n = parse_u64(v).ok_or(bad("arena_lower: option value is not a number"))?;
        let id = || i32::try_from(n).map_err(|_| bad("arena_lower: kfunc id out of range"));
        let slot = match k.trim() {
            "fd" => &mut fd,
            "size" => &mut size,
            "pad" => &mut pad,
            "hdr" => &mut hdr,
            "pages" => &mut pages,
            "alloc" => {
                if alloc.replace(id()?).is_some() {
                    return Err(bad("arena_lower: option given twice"));
                }
                continue;
            }
            "free" => {
                if free.replace(id()?).is_some() {
                    return Err(bad("arena_lower: option given twice"));
                }
                continue;
            }
            _ => return Err(bad("arena_lower: unknown option")),
        };
        if slot.replace(n).is_some() {
            return Err(bad("arena_lower: option given twice"));
        }
    }
    let fd = u32::try_from(fd.ok_or(bad("arena_lower: fd= is required"))?).map_err(|_| bad("arena_lower: bad fd"))?;
    let size = size.ok_or(bad("arena_lower: size= is required"))?;
    if !size.is_power_of_two() || !(PAGE..=MAX_SIZE).contains(&size) {
        return Err(bad("arena_lower: size must be a power of 2 from 4096 to 2^29"));
    }
    let pad = pad.unwrap_or(PAGE);
    if !(8..=1 << 20).contains(&pad) {
        return Err(bad("arena_lower: pad must be 8 to 2^20"));
    }
    let hdr = hdr.unwrap_or(size + pad);
    // The header lies in the last page of the value, past the slack.
    if hdr < size + pad || hdr % 8 != 0 || hdr + H_SIZE > size + pad + PAGE {
        return Err(bad("arena_lower: hdr must be 8-aligned in [size + pad, size + pad + 4096 - 40]"));
    }
    let limit = match pages {
        None => size,
        Some(n) if n >= 1 && n <= size / PAGE => n * PAGE,
        Some(_) => return Err(bad("arena_lower: pages must be 1 to size / 4096")),
    };
    Ok(Args { fd, size, pad, hdr, limit, alloc, free })
}

// ------------------------------------------------------------------ analysis

const ARENA: u8 = 1;
/// Possibly another pointer (frame, map, context, helper result).
const OTHER: u8 = 2;

fn is_cast(raw: u64) -> bool {
    raw as u8 == 0xbf && (raw >> 16) as u16 == 1
}

fn value_flags(f: &Function<'_>, fl: &IdxVec<'_, InsnId, u8>, v: Value) -> u8 {
    match v {
        Value::Insn(i) => fl.get(i).copied().unwrap_or(0),
        Value::FramePtr => OTHER,
        // r1 of the main function is the context.
        Value::Param(_) if !f.is_sub() => OTHER,
        _ => 0,
    }
}

/// What `i` is by itself (not from its operands).
fn seed(f: &Function<'_>, cx: &PassCx<'_, '_>, a: &Args, i: InsnId) -> Result<u8> {
    Ok(match f.op(i)? {
        Op::Opaque(o) if is_cast(o.raw) => ARENA,
        Op::LdSym { kind: SymKind::MapValueFd, imm } if imm as u32 == a.fd => ARENA,
        Op::LdSym { kind: SymKind::Func, .. } => 0,
        Op::LdSym { .. } | Op::SlotAddr { .. } => OTHER,
        Op::Call { callee: Callee::Kfunc { btf_id, fd_idx }, .. } => {
            if Some(btf_id) == a.alloc {
                ARENA
            } else {
                match cx.facts.kfunc(btf_id, fd_idx).map(|s| s.ret) {
                    Some(RetClass::Scalar | RetClass::Void) => 0,
                    _ => OTHER,
                }
            }
        }
        Op::Call { callee: Callee::Helper(id), .. } => match cx.facts.helper(id).map(|s| s.ret) {
            Some(RetClass::MapValueOrNull | RetClass::MemOrNull | RetClass::Ptr) => OTHER,
            _ => 0,
        },
        _ => 0,
    })
}

/// Whether `op` passes the class of its operands on to its result. A cast
/// does not: whatever it converts, the verifier types its result as an arena
/// pointer (the low 32 bits of the operand), and so does the lowering.
fn propagates(op: Op) -> bool {
    matches!(op, Op::Bin { .. } | Op::Ext { .. } | Op::Phi)
}

/// Arena / other-pointer flags of every instruction: the seeds, closed under
/// [`propagates`] (a worklist over the use lists).
#[inline(never)]
fn classify<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, a: &Args) -> Result<IdxVec<'h, InsnId, u8>> {
    let heap = f.heap();
    let mut fl: IdxVec<'h, InsnId, u8> = IdxVec::filled(heap, f.insn_id_bound(), 0)?;
    let mut work: FVec<'h, InsnId> = FVec::new(heap);
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            work.push(i)?;
        }
    }
    while let Some(i) = work.pop() {
        cx.ctx.tick()?;
        let op = f.op(i)?;
        let mut new = seed(f, cx, a, i)?;
        if propagates(op) {
            for v in f.operands(i) {
                new |= value_flags(f, &fl, v);
            }
        }
        let cur = fl.at_mut(i)?;
        if new & !*cur == 0 {
            continue;
        }
        *cur |= new;
        for o in f.uses(i) {
            let user = f.opnd(o)?.user;
            if propagates(f.op(user)?) {
                work.push(user)?;
            }
        }
    }
    Ok(fl)
}

// ------------------------------------------------------------ dereferences

/// Base register and offset of an opaque memory instruction (atomics,
/// load-acquire, store-release), and its access size.
fn opaque_mem(o: &OpaqueInsn) -> Option<(u8, i16, u64)> {
    let code = o.raw as u8;
    if !matches!(code, 0xc3 | 0xcb | 0xd3 | 0xdb) {
        return None;
    }
    let dst = ((o.raw >> 8) & 0xf) as u8;
    let src = ((o.raw >> 12) & 0xf) as u8;
    let imm = (o.raw >> 32) as u32;
    let size = match code & 0x18 {
        0x00 => 4,
        0x08 => 2,
        0x10 => 1,
        _ => 8,
    };
    // load-acquire reads `src + off`; every other one addresses `dst + off`.
    let base = if imm == 0x100 { src } else { dst };
    Some((base, (o.raw >> 16) as u16 as i16, size))
}

/// Operand index of register `r` of an opaque instruction.
fn opnd_of(uses: u16, r: u8) -> usize {
    (uses & ((1u16 << r) - 1)).count_ones() as usize
}

/// One dereference to rewrite.
#[derive(Clone, Copy, Debug)]
struct Access {
    insn: InsnId,
    base: Value,
    off: i16,
    size: u64,
    /// The verifier wants an atomic's variable offset aligned to its size.
    atomic: bool,
}

/// Per-block reuse of `heap` and of masked bases.
struct BlockCache<'h> {
    block: Option<BlockId>,
    heap: Option<Value>,
    /// (base, constant added before masking, mask, `heap + masked`)
    ptrs: FVec<'h, (Value, i64, u64, Value)>,
}

fn emit(f: &mut Function<'_>, at: InsnId, op: Op, args: &[Value]) -> Result<Value> {
    let origin = f.insn(at)?.origin;
    let id = f.insert(At::Before(at), op, args)?;
    f.set_origin(id, origin)?;
    Ok(Value::Insn(id))
}

/// The map-value pointer and offset that replace `[base + off]` of `size`
/// bytes in front of `at`. An atomic's variable offset is masked to a
/// multiple of its size (the verifier refuses a misaligned one), and its
/// constant offset stays only if it is a multiple too.
#[allow(clippy::too_many_arguments)]
fn masked<'h>(f: &mut Function<'h>, c: &mut BlockCache<'h>, a: &Args, at: InsnId, base: Value, off: i16, size: u64, atomic: bool) -> Result<(Value, i16)> {
    let b = f.insn(at)?.block();
    if c.block != Some(b) {
        c.block = Some(b);
        c.heap = None;
        c.ptrs.clear();
    }
    let align = if atomic { size } else { 1 };
    let mask = a.mask() & !(align - 1);
    let k = i64::from(off);
    let near = k >= 0 && (k as u64) + size <= a.pad && (k as u64).is_multiple_of(align);
    let (add, keep) = if near { (0, off) } else { (k, 0) };
    if let Some(&(_, _, _, p)) = c.ptrs.iter().find(|(v, kk, m, _)| *v == base && *kk == add && *m == mask) {
        return Ok((p, keep));
    }
    let heap = match c.heap {
        Some(h) => h,
        None => {
            let h = emit(f, at, a.heap_sym(0), &[])?;
            c.heap = Some(h);
            h
        }
    };
    let w = Width::W64;
    let sum = if add == 0 { base } else { emit(f, at, Op::Bin { op: BinOp::Add, w }, &[base, Value::Const(add as u64)])? };
    let t = emit(f, at, Op::Bin { op: BinOp::And, w }, &[sum, Value::Const(mask)])?;
    let p = emit(f, at, Op::Bin { op: BinOp::Add, w }, &[heap, t])?;
    c.ptrs.push((base, add, mask, p))?;
    Ok((p, keep))
}

/// Find the dereferences of arena values.
#[inline(never)]
fn collect_accesses<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, fl: &IdxVec<'h, InsnId, u8>) -> Result<(FVec<'h, Access>, usize)> {
    let mut out: FVec<'h, Access> = FVec::new(f.heap());
    let mut mixed = 0usize;
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let (base, off, size, atomic) = match f.op(i)? {
                Op::Load { size, off, .. } | Op::Store { size, off } => (f.operand(i, 0)?, off, u64::from(size.bytes()), false),
                Op::Opaque(o) => match opaque_mem(&o) {
                    Some((r, off, size)) if r != 10 && o.uses & (1 << r) != 0 => (f.operand(i, opnd_of(o.uses, r))?, off, size, true),
                    _ => continue,
                },
                _ => continue,
            };
            let fb = value_flags(f, fl, base);
            if fb & ARENA == 0 {
                continue;
            }
            if fb & OTHER != 0 {
                mixed += 1;
                continue;
            }
            out.push(Access { insn: i, base, off, size, atomic })?;
        }
    }
    Ok((out, mixed))
}

/// Rewrite an opaque memory instruction to address `p + off`. Its base
/// register gets a register of its own if it shared one with another
/// operand (the replacement is a new instruction).
fn rewrite_opaque(f: &mut Function<'_>, i: InsnId, o: OpaqueInsn, p: Value, off: i16) -> Result<()> {
    let (r, _, _) = opaque_mem(&o).ok_or(Error::internal("arena_lower: not a memory instruction"))?;
    let dst = ((o.raw >> 8) & 0xf) as u8;
    let src = ((o.raw >> 12) & 0xf) as u8;
    let imm = (o.raw >> 32) as u32;
    let mut others = o.uses & !(1u16 << r);
    if r == dst && (src == dst || (imm == 0xf1 && dst == 0)) {
        // The base register is also the value (or the expected value of a
        // cmpxchg): the value keeps it, the base moves.
        others = o.uses;
    }
    let nr = if others & (1 << r) == 0 {
        r
    } else {
        (1..10u8)
            .find(|&x| o.uses & (1 << x) == 0 && o.def != Some(x))
            .ok_or(Error::internal("arena_lower: no register for an atomic's base"))?
    };
    let mut raw = (o.raw & !0xffff_0000u64) | (u64::from(off as u16) << 16);
    if nr != r {
        raw = if r == dst { (raw & !0x0f00) | (u64::from(nr) << 8) } else { (raw & !0xf000) | (u64::from(nr) << 12) };
    }
    let sig = opaque_signature(raw).ok_or(Error::internal("arena_lower: rewritten atomic has no signature"))?;
    // Operands of the new instruction in register order.
    let mut args = [Value::Undef; 11];
    let mut n = 0usize;
    for x in 0..=10u8 {
        if sig.uses & (1 << x) == 0 {
            continue;
        }
        let v = if x == nr {
            p
        } else {
            f.operand(i, opnd_of(o.uses, x))?
        };
        *args.get_mut(n).ok_or(Error::internal("arena_lower: operands"))? = v;
        n += 1;
    }
    if sig.uses == o.uses && nr == r {
        f.set_op(i, Op::Opaque(sig))?;
        return f.set_operand(i, opnd_of(o.uses, r), p);
    }
    let origin = f.insn(i)?.origin;
    let id = f.insert(At::Before(i), Op::Opaque(sig), args.get(..n).unwrap_or(&[]))?;
    f.set_origin(id, origin)?;
    if sig.def.is_some() {
        f.replace_all_uses(i, Value::Insn(id))?;
    }
    for k in 0..f.operand_count(i)? {
        f.set_operand(i, k, Value::Undef)?;
    }
    f.remove(i)
}

#[inline(never)]
fn rewrite_accesses<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, a: &Args, list: &FVec<'h, Access>, made: &mut FVec<'h, InsnId>) -> Result<()> {
    let mut c = BlockCache { block: None, heap: None, ptrs: FVec::new(f.heap()) };
    for acc in list.iter() {
        cx.ctx.tick()?;
        let (p, off) = masked(f, &mut c, a, acc.insn, acc.base, acc.off, acc.size, acc.atomic)?;
        if let Value::Insn(pi) = p {
            made.push(pi)?;
        }
        match f.op(acc.insn)? {
            Op::Load { size, signed, .. } => {
                f.set_op(acc.insn, Op::Load { size, signed, off })?;
                f.set_operand(acc.insn, 0, p)?;
            }
            Op::Store { size, .. } => {
                f.set_op(acc.insn, Op::Store { size, off })?;
                f.set_operand(acc.insn, 0, p)?;
            }
            Op::Opaque(o) => rewrite_opaque(f, acc.insn, o, p, off)?,
            _ => return Err(Error::internal("arena_lower: access changed")),
        }
    }
    Ok(())
}

/// Casts become zero-extending moves, arena globals their offsets (the
/// `ld_imm64`s of the input: `fl` predates the pass's own map-value loads).
#[inline(never)]
fn rewrite_values<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, a: &Args, fl: &IdxVec<'h, InsnId, u8>) -> Result<(usize, usize)> {
    let mut casts: FVec<'h, InsnId> = FVec::new(f.heap());
    let mut globals: FVec<'h, (InsnId, u64)> = FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            match f.op(i)? {
                Op::Opaque(o) if is_cast(o.raw) => casts.push(i)?,
                Op::LdSym { kind: SymKind::MapValueFd, imm } if imm as u32 == a.fd && fl.get(i).is_some_and(|&x| x & ARENA != 0) => {
                    globals.push((i, imm >> 32))?
                }
                _ => {}
            }
        }
    }
    for &i in casts.iter() {
        f.set_op(i, Op::Ext { from: 32, signed: false, w: Width::W64 })?;
    }
    for &(i, off) in globals.iter() {
        f.replace_all_uses(i, Value::Const(off))?;
        f.remove(i)?;
    }
    Ok((casts.len(), globals.len()))
}

/// Fold the pass's arithmetic on constants (an arena global's offset), and
/// `heap + constant` into one `ld_imm64` of the map value at that offset.
#[inline(never)]
fn fold<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, a: &Args, fl: &IdxVec<'h, InsnId, u8>, made: &FVec<'h, InsnId>) -> Result<()> {
    let mut todo: FVec<'h, InsnId> = FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if fl.get(i).copied().unwrap_or(0) & ARENA != 0 && matches!(f.op(i)?, Op::Bin { .. } | Op::Ext { .. }) {
                todo.push(i)?;
            }
        }
    }
    // The masks and sums `masked` built: operands of the recorded pointers.
    for &p in made.iter() {
        if !f.is_insn(p) {
            continue;
        }
        if let Value::Insn(t) = f.operand(p, 1)? {
            if let Value::Insn(s) = f.operand(t, 0)? {
                if matches!(f.op(s)?, Op::Bin { .. }) {
                    todo.push(s)?;
                }
            }
            todo.push(t)?;
        }
    }
    // Chains are short; a few rounds fold them in any order.
    for _ in 0..4 {
        let mut changed = false;
        for &i in todo.iter() {
            cx.ctx.tick()?;
            if !f.is_insn(i) {
                continue;
            }
            let v = match f.op(i)? {
                Op::Bin { op, w } => match (f.operand(i, 0)?, f.operand(i, 1)?) {
                    (Value::Const(x), Value::Const(y)) => crate::ir::eval::bin(op, w, x, y),
                    _ => continue,
                },
                Op::Ext { from, signed, w } => match f.operand(i, 0)? {
                    Value::Const(x) => crate::ir::eval::ext(from, signed, w, x),
                    _ => continue,
                },
                _ => continue,
            };
            f.replace_all_uses(i, Value::Const(v))?;
            for k in 0..f.operand_count(i)? {
                f.set_operand(i, k, Value::Undef)?;
            }
            f.remove(i)?;
            changed = true;
        }
        if !changed {
            break;
        }
    }
    for &p in made.iter() {
        cx.ctx.tick()?;
        if !f.is_insn(p) {
            continue;
        }
        let Value::Const(t) = f.operand(p, 1)? else { continue };
        let h = f.operand(p, 0)?;
        let origin = f.insn(p)?.origin;
        let id = f.insert(At::Before(p), a.heap_sym(t), &[])?;
        f.set_origin(id, origin)?;
        f.replace_all_uses(p, Value::Insn(id))?;
        f.set_operand(p, 0, Value::Undef)?;
        f.set_operand(p, 1, Value::Undef)?;
        f.remove(p)?;
        // `heap` itself may now be unused (it is not pure, so dce would keep it).
        if let Value::Insn(hi) = h {
            if f.is_insn(hi) && f.use_count(hi)? == 0 && matches!(f.op(hi)?, Op::LdSym { .. }) {
                f.remove(hi)?;
            }
        }
    }
    Ok(())
}

// --------------------------------------------------------------- allocator

/// Code builder for the allocator: every instruction carries the call's
/// origin.
struct Gen {
    origin: Option<u32>,
    a: Args,
    /// The function's scratch slot of [`Gen::launder`].
    slot: SlotId,
}

impl Gen {
    /// The value of `v`, without the verifier's knowledge of it: stored to a
    /// stack slot, overwritten there by an atomic add of 0 (a write of
    /// unknown data for the verifier) and loaded again. The inline
    /// allocator branches on its arguments and adds the freed pointer to the
    /// map value; without this, the verifier would mark the program's own
    /// values precise through them (a branch whose outcome it knows, pointer
    /// arithmetic) where the kfunc call marked nothing, and a loop of the
    /// program (an open-coded iterator, `may_goto`) that converged before
    /// would then be explored iteration by iteration.
    fn launder(&self, f: &mut Function<'_>, b: BlockId, v: Value) -> Result<Value> {
        if matches!(v, Value::Const(_)) {
            return Ok(v);
        }
        let s = self.ins(f, b, Op::SlotAddr { slot: self.slot, off: 0 }, &[])?;
        self.store(f, b, s, 0, v)?;
        self.atomic(f, b, 0x00, s, 0, Value::Const(0), Value::Undef)?;
        self.load(f, b, s, 0)
    }

    fn ins(&self, f: &mut Function<'_>, b: BlockId, op: Op, args: &[Value]) -> Result<Value> {
        let id = f.insert(At::BeforeTerminator(b), op, args)?;
        f.set_origin(id, self.origin)?;
        Ok(Value::Insn(id))
    }
    /// `x op y`, folded when both are constants (the call's arguments
    /// usually are).
    fn bin(&self, f: &mut Function<'_>, b: BlockId, op: BinOp, x: Value, y: Value) -> Result<Value> {
        if let (Value::Const(p), Value::Const(q)) = (x, y) {
            return Ok(Value::Const(crate::ir::eval::bin(op, Width::W64, p, q)));
        }
        self.ins(f, b, Op::Bin { op, w: Width::W64 }, &[x, y])
    }
    fn zext32(&self, f: &mut Function<'_>, b: BlockId, x: Value) -> Result<Value> {
        if let Value::Const(p) = x {
            return Ok(Value::Const(p & 0xffff_ffff));
        }
        self.ins(f, b, Op::Ext { from: 32, signed: false, w: Width::W64 }, &[x])
    }
    fn hdr(&self, f: &mut Function<'_>, b: BlockId) -> Result<Value> {
        self.ins(f, b, self.a.heap_sym(self.a.hdr), &[])
    }
    fn heap(&self, f: &mut Function<'_>, b: BlockId) -> Result<Value> {
        self.ins(f, b, self.a.heap_sym(0), &[])
    }
    fn load(&self, f: &mut Function<'_>, b: BlockId, base: Value, off: i16) -> Result<Value> {
        self.ins(f, b, Op::Load { size: Size::B8, signed: false, off }, &[base])
    }
    fn store(&self, f: &mut Function<'_>, b: BlockId, base: Value, off: i16, v: Value) -> Result<()> {
        self.ins(f, b, Op::Store { size: Size::B8, off }, &[base, v]).map(|_| ())
    }
    /// `BPF_STX | BPF_ATOMIC | BPF_DW` on `[base + off]` with base in r1 and
    /// the value in r2 (r0 holds the expected value of a cmpxchg).
    #[allow(clippy::too_many_arguments)]
    fn atomic(&self, f: &mut Function<'_>, b: BlockId, imm: u32, base: Value, off: i16, v: Value, expect: Value) -> Result<Value> {
        let raw = 0xdb | (1 << 8) | (2 << 12) | (u64::from(off as u16) << 16) | (u64::from(imm) << 32);
        let sig = opaque_signature(raw).ok_or(Error::internal("arena_lower: atomic"))?;
        if sig.uses & 1 != 0 {
            self.ins(f, b, Op::Opaque(sig), &[expect, base, v])
        } else {
            self.ins(f, b, Op::Opaque(sig), &[base, v])
        }
    }
    fn count(&self, f: &mut Function<'_>, b: BlockId, field: i16, v: Value) -> Result<()> {
        let h = self.hdr(f, b)?;
        self.atomic(f, b, 0x00, h, field, v, Value::Undef).map(|_| ())
    }
    fn br(&self, f: &mut Function<'_>, b: BlockId, t: BlockId) -> Result<()> {
        let id = f.insert(At::End(b), Op::Br { target: t }, &[])?;
        f.set_origin(id, self.origin)
    }
    #[allow(clippy::too_many_arguments)]
    fn condbr(&self, f: &mut Function<'_>, b: BlockId, cond: Cond, x: Value, y: Value, t: BlockId, e: BlockId) -> Result<()> {
        if let (Value::Const(p), Value::Const(q)) = (x, y) {
            // The dead side is removed with the other unreachable blocks.
            return self.br(f, b, if crate::ir::eval::cond(cond, Width::W64, p, q) { t } else { e });
        }
        let id = f.insert(At::End(b), Op::CondBr { cond, w: Width::W64, t, f: e }, &[x, y])?;
        f.set_origin(id, self.origin)
    }
    /// `((old >> 32) + 1) << 32 | low`: the next generation of a list head.
    fn next_head(&self, f: &mut Function<'_>, b: BlockId, old: Value, low: Value) -> Result<Value> {
        let g = self.bin(f, b, BinOp::LShr, old, Value::Const(32))?;
        let g = self.bin(f, b, BinOp::Add, g, Value::Const(1))?;
        let g = self.bin(f, b, BinOp::Shl, g, Value::Const(32))?;
        self.bin(f, b, BinOp::Or, g, low)
    }
}

/// The kfunc calls to lower, with their kind (true: alloc).
#[inline(never)]
fn collect_calls<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, a: &Args) -> Result<FVec<'h, (InsnId, bool)>> {
    let mut out: FVec<'h, (InsnId, bool)> = FVec::new(f.heap());
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            if let Op::Call { callee: Callee::Kfunc { btf_id, .. }, .. } = f.op(i)? {
                if Some(btf_id) == a.alloc {
                    out.push((i, true))?;
                } else if Some(btf_id) == a.free {
                    out.push((i, false))?;
                }
            }
        }
    }
    Ok(out)
}

fn arg(f: &Function<'_>, call: InsnId, k: usize) -> Result<Value> {
    match f.operand(call, k) {
        Ok(Value::Undef) | Err(_) => Err(Error::unsupported("arena_lower: arena kfunc call without its arguments").at(call.0)),
        Ok(v) => Ok(v),
    }
}

/// `bpf_arena_alloc_pages(map, addr, cnt, node, flags)` inline. `call` is
/// the first instruction of `tail`.
#[inline(never)]
fn lower_alloc(f: &mut Function<'_>, g: &Gen, head: BlockId, tail: BlockId, call: InsnId) -> Result<()> {
    let a = g.a;
    let (addr, cnt, flags) = (arg(f, call, 1)?, arg(f, call, 2)?, arg(f, call, 4)?);
    let (addr, cnt, flags) = (g.launder(f, head, addr)?, g.launder(f, head, cnt)?, g.launder(f, head, flags)?);
    let mut inputs: FVec<'_, (Value, BlockId)> = FVec::new(f.heap());
    let fail = f.add_block()?;
    let bump = f.add_block()?;
    let b1 = f.add_block()?;
    let b3 = f.add_block()?;
    // Every branch is one more state the verifier keeps pending (8192 at
    // most) at each call: the checks are merged where one compare does.
    let bad = g.bin(f, head, BinOp::Or, addr, flags)?;
    g.condbr(f, head, Cond::Ne, bad, Value::Const(0), fail, b1)?;
    // cnt == 0 or more pages than the arena has: cnt - 1 >= pages (unsigned).
    let c = g.zext32(f, b1, cnt)?;
    let c1 = g.bin(f, b1, BinOp::Sub, c, Value::Const(1))?;
    g.condbr(f, b1, Cond::Uge, c1, Value::Const(a.limit / PAGE), fail, b3)?;
    // One page: the free list first.
    let mut pop = f.add_block()?;
    g.condbr(f, b3, Cond::Ne, c, Value::Const(1), bump, pop)?;
    for k in 0..TRIES {
        let h = g.hdr(f, pop)?;
        let old = g.load(f, pop, h, H_LIST)?;
        let off = g.bin(f, pop, BinOp::And, old, Value::Const(a.page_mask()))?;
        let q = f.add_block()?;
        g.condbr(f, pop, Cond::Eq, off, Value::Const(0), bump, q)?;
        let heap = g.heap(f, q)?;
        let p = g.bin(f, q, BinOp::Add, heap, off)?;
        let nxt = g.load(f, q, p, 0)?;
        let nxt = g.bin(f, q, BinOp::And, nxt, Value::Const(a.page_mask()))?;
        let new = g.next_head(f, q, old, nxt)?;
        let r = g.atomic(f, q, 0xf1, h, H_LIST, new, old)?;
        let ok = f.add_block()?;
        let retry = if k + 1 < TRIES { f.add_block()? } else { bump };
        g.condbr(f, q, Cond::Eq, r, old, ok, retry)?;
        g.store(f, ok, p, 0, Value::Const(0))?;
        g.count(f, ok, H_ALLOC, Value::Const(1))?;
        g.br(f, ok, tail)?;
        inputs.push((off, ok))?;
        pop = retry;
    }
    // Bump allocation; a failure gives its pages back. (A header that user
    // space corrupted can wrap `end`; the result is masked like every arena
    // offset, so it stays inside the arena, and the mask gives both kinds of
    // result the same range, which lets the verifier prune the paths that
    // join after the call.)
    let n = g.bin(f, bump, BinOp::Shl, c, Value::Const(12))?;
    let h = g.hdr(f, bump)?;
    let old = g.atomic(f, bump, 0x01, h, H_BUMP, n, Value::Undef)?;
    let roll = f.add_block()?;
    let end = g.bin(f, bump, BinOp::Add, old, n)?;
    let bok = f.add_block()?;
    g.condbr(f, bump, Cond::Ugt, end, Value::Const(a.limit), roll, bok)?;
    g.count(f, bok, H_ALLOC, c)?;
    let res = g.bin(f, bok, BinOp::And, old, Value::Const(a.page_mask()))?;
    g.br(f, bok, tail)?;
    inputs.push((res, bok))?;
    let neg = g.bin(f, roll, BinOp::Sub, Value::Const(0), n)?;
    g.count(f, roll, H_BUMP, neg)?;
    g.br(f, roll, fail)?;
    g.count(f, fail, H_FAIL, Value::Const(1))?;
    g.br(f, fail, tail)?;
    inputs.push((Value::Const(0), fail))?;
    let phi = f.insert_phi(tail, inputs.as_slice())?;
    f.set_origin(phi, g.origin)?;
    f.replace_all_uses(call, Value::Insn(phi))?;
    Ok(())
}

/// `bpf_arena_free_pages(map, ptr, cnt)` inline: the pages are zeroed and
/// linked into a chain in a loop with one branch per page, and the chain goes
/// onto the free list with one `cmpxchg` (four tries), so that the verifier
/// has few branches to follow per call.
#[inline(never)]
fn lower_free(f: &mut Function<'_>, g: &Gen, head: BlockId, tail: BlockId, call: InsnId) -> Result<()> {
    let a = g.a;
    let (ptr, cnt) = (arg(f, call, 1)?, arg(f, call, 2)?);
    let (ptr, cnt) = (g.launder(f, head, ptr)?, g.launder(f, head, cnt)?);
    let f2 = f.add_block()?;
    let f3 = f.add_block()?;
    // NULL, a pointer into page 0 (never handed out) or past the arena: one
    // unsigned compare of `page - 4096` (every branch is a state the verifier
    // keeps pending).
    let po = g.bin(f, head, BinOp::And, ptr, Value::Const(0xffff_f000))?;
    let p1 = g.bin(f, head, BinOp::Sub, po, Value::Const(PAGE))?;
    g.condbr(f, head, Cond::Uge, p1, Value::Const(a.limit - PAGE), tail, f2)?;
    let c = g.zext32(f, f2, cnt)?;
    g.condbr(f, f2, Cond::Eq, c, Value::Const(0), tail, f3)?;
    let (m2, n) = if c == Value::Const(1) {
        // One page always fits (po is page-aligned and below the end).
        (f3, Value::Const(1))
    } else {
        free_count(f, g, f3, c, po)?
    };
    let heap = g.heap(f, m2)?;
    let lh = f.add_block()?;
    g.br(f, m2, lh)?;
    free_pages(f, g, lh, m2, tail, heap, po, n)?;
    // `free` returns nothing; a reader of r0 after it (only possible when
    // the kfunc's prototype is unknown) sees 0.
    f.replace_all_uses(call, Value::Const(0))?;
    Ok(())
}

/// The pages a free releases: at most FREE_MAX (the rest leak) and none past
/// the arena's end. Returns the block that continues and the count.
fn free_count(f: &mut Function<'_>, g: &Gen, f3: BlockId, c: Value, po: Value) -> Result<(BlockId, Value)> {
    let a = g.a;
    let trunc = f.add_block()?;
    let m1 = f.add_block()?;
    g.condbr(f, f3, Cond::Ugt, c, Value::Const(FREE_MAX), trunc, m1)?;
    let lost = g.bin(f, trunc, BinOp::Sub, c, Value::Const(FREE_MAX))?;
    g.count(f, trunc, H_FAIL, lost)?;
    g.br(f, trunc, m1)?;
    let nn = phi(f, g, m1, &[(c, f3), (Value::Const(FREE_MAX), trunc)])?;
    let room = g.bin(f, m1, BinOp::Sub, Value::Const(a.limit), po)?;
    let room = g.bin(f, m1, BinOp::LShr, room, Value::Const(12))?;
    let cl = f.add_block()?;
    let m2 = f.add_block()?;
    g.condbr(f, m1, Cond::Ugt, nn, room, cl, m2)?;
    // Here room < nn <= 16, so `room & 15` is room; a verifier that does not
    // narrow one register by a compare with another (before Linux 6.8) would
    // otherwise see up to 4096 pages and follow the loop that far.
    let room15 = g.bin(f, cl, BinOp::And, room, Value::Const(FREE_MAX - 1))?;
    g.br(f, cl, m2)?;
    let n = phi(f, g, m2, &[(nn, m1), (room15, cl)])?;
    Ok((m2, n))
}

/// Zero, link and push the pages `[po, po + n * 4096)`; `lh` is the empty
/// loop header that `m2` branches to.
#[allow(clippy::too_many_arguments)]
fn free_pages(f: &mut Function<'_>, g: &Gen, lh: BlockId, m2: BlockId, tail: BlockId, heap: Value, po: Value, n: Value) -> Result<()> {
    let a = g.a;
    // Per page: zero it with `bpf_probe_read_kernel(page, 4096, NULL)`,
    // which fails and clears its destination (one helper call for the
    // verifier; a loop of 512 stores costs it about 770 instructions per
    // page on every path through the call site), then link it to the next.
    let i = loop_phi(f, g, lh, &[(Value::Const(0), m2)])?;
    let p = loop_phi(f, g, lh, &[(po, m2)])?;
    let pm = g.bin(f, lh, BinOp::And, p, Value::Const(a.page_mask()))?;
    let q = g.bin(f, lh, BinOp::Add, heap, pm)?;
    let zero = Op::Call { callee: Callee::Helper(PROBE_READ_KERNEL), unknown_arity: false };
    g.ins(f, lh, zero, &[q, Value::Const(PAGE), Value::Const(0)])?;
    let i2 = g.bin(f, lh, BinOp::Add, i, Value::Const(1))?;
    let p2 = g.bin(f, lh, BinOp::Add, p, Value::Const(PAGE))?;
    let link = f.add_block()?;
    let mut push = f.add_block()?;
    g.condbr(f, lh, Cond::Ult, i2, n, link, push)?;
    g.store(f, link, q, 0, p2)?;
    g.br(f, link, lh)?;
    if let (Value::Insn(pi), Value::Insn(ii)) = (p, i) {
        f.add_phi_input(pi, p2, link)?;
        f.add_phi_input(ii, i2, link)?;
    }
    // The chain [po .. q] goes onto the list: q links to the old head.
    let pushed = f.add_block()?;
    let leak = f.add_block()?;
    for k in 0..TRIES {
        let h = g.hdr(f, push)?;
        let old = g.load(f, push, h, H_LIST)?;
        let rest = g.bin(f, push, BinOp::And, old, Value::Const(a.page_mask()))?;
        g.store(f, push, q, 0, rest)?;
        let new = g.next_head(f, push, old, po)?;
        let r = g.atomic(f, push, 0xf1, h, H_LIST, new, old)?;
        let retry = if k + 1 < TRIES { f.add_block()? } else { leak };
        g.condbr(f, push, Cond::Eq, r, old, pushed, retry)?;
        push = retry;
    }
    g.count(f, pushed, H_FREE, n)?;
    g.br(f, pushed, tail)?;
    g.count(f, leak, H_FAIL, n)?;
    g.br(f, leak, tail)
}

/// A phi at the head of `b` from those `inputs` whose block is a
/// predecessor (a branch on constants has only one edge), or the value itself
/// when that leaves one.
fn phi(f: &mut Function<'_>, g: &Gen, b: BlockId, inputs: &[(Value, BlockId)]) -> Result<Value> {
    let mut live = [(Value::Undef, b); 2];
    let mut n = 0usize;
    for &(v, p) in inputs {
        if f.preds(b)?.contains(&p) {
            *live.get_mut(n).ok_or(Error::internal("arena_lower: phi"))? = (v, p);
            n += 1;
        }
    }
    match live.get(..n).unwrap_or(&[]) {
        [] => Ok(Value::Undef),
        [(v, _)] => Ok(*v),
        l => loop_phi(f, g, b, l),
    }
}

/// A phi at the head of `b` (a loop header gets its back edge later).
fn loop_phi(f: &mut Function<'_>, g: &Gen, b: BlockId, inputs: &[(Value, BlockId)]) -> Result<Value> {
    let id = f.insert_phi(b, inputs)?;
    f.set_origin(id, g.origin)?;
    Ok(Value::Insn(id))
}

#[inline(never)]
fn lower_calls<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, a: &Args) -> Result<(usize, usize)> {
    let calls = collect_calls(f, cx, a)?;
    let (mut na, mut nf) = (0, 0);
    if calls.is_empty() {
        return Ok((0, 0));
    }
    let slot = f.add_slot(FrameSlot { size: 8, align: 8, may_hold_ptr: false })?;
    for &(call, is_alloc) in calls.iter() {
        cx.ctx.tick()?;
        let g = Gen { origin: f.insn(call)?.origin, a: *a, slot };
        let (head, tail) = split_before(f, call)?;
        if is_alloc {
            lower_alloc(f, &g, head, tail, call)?;
            na += 1;
        } else {
            lower_free(f, &g, head, tail, call)?;
            nf += 1;
        }
        for k in 0..f.operand_count(call)? {
            f.set_operand(call, k, Value::Undef)?;
        }
        f.remove(call)?;
    }
    if !calls.is_empty() {
        crate::ir::cleanup::remove_unreachable(f, cx.ctx)?;
    }
    Ok((na, nf))
}

/// Whether `v` is the arena map: the value of an `ld_imm64` of map fd `fd`,
/// directly or through phis (a register move is no instruction in the IR).
fn is_arena_map<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, a: &Args, v: Value) -> Result<bool> {
    let mut work: FVec<'h, Value> = FVec::new(f.heap());
    let mut seen: FVec<'h, InsnId> = FVec::new(f.heap());
    work.push(v)?;
    while let Some(v) = work.pop() {
        cx.ctx.tick()?;
        let Value::Insn(i) = v else { return Ok(false) };
        if !seen.push_unique(i)? {
            continue;
        }
        match f.op(i)? {
            Op::LdSym { kind: SymKind::MapFd, imm } if imm as u32 == a.fd => {}
            Op::Phi => {
                for (x, _) in f.phi_inputs(i) {
                    work.push(x)?;
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// The kfunc calls the pass replaces must name the arena map: the verifier
/// rejects another map, or a pointer that is not a trusted map, as their
/// first argument, and the inline code would ignore it, so a program that is
/// ill-typed natively would load with a different meaning. Checked before
/// anything is rewritten.
#[inline(never)]
fn check_map_args<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, a: &Args) -> Result<()> {
    let calls = collect_calls(f, cx, a)?;
    for &(call, _) in calls.iter() {
        let m = f.operand(call, 0).unwrap_or(Value::Undef);
        if !is_arena_map(f, cx, a, m)? {
            let at = f.insn(call)?.origin.map_or(u32::MAX, |o| o.saturating_add(cx.opts.func_start));
            crate::ctx_log!(
                cx.ctx,
                crate::Level::Error,
                "arena_lower: insn {}: the map argument of the arena kfunc call is not the arena map (fd {})\n",
                at,
                a.fd
            );
            return Err(Error::invalid_input("arena_lower: an arena kfunc call's map argument is not the arena map").at(at));
        }
    }
    Ok(())
}

/// Whether `v` may be a pointer that is not an arena value: some value it is
/// built from through phis and constant offsets (a register move is no
/// instruction in the IR) is a map value or map of another map, the frame,
/// an ePass slot, the context, or a helper's pointer result. Values of
/// unknown origin (loaded from memory, a subprogram's arguments) are not.
fn is_foreign_pointer<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, a: &Args, v: Value) -> Result<bool> {
    let mut work: FVec<'h, Value> = FVec::new(f.heap());
    let mut seen: FVec<'h, InsnId> = FVec::new(f.heap());
    work.push(v)?;
    while let Some(v) = work.pop() {
        cx.ctx.tick()?;
        let i = match v {
            Value::FramePtr => return Ok(true),
            // r1 of the main function is the context
            Value::Param(1) if !f.is_sub() => return Ok(true),
            Value::Insn(i) => i,
            _ => continue,
        };
        if !seen.push_unique(i)? {
            continue;
        }
        match f.op(i)? {
            Op::LdSym { kind: SymKind::MapFd | SymKind::MapValueFd, imm } if imm as u32 == a.fd => {}
            Op::LdSym { kind: SymKind::MapFd | SymKind::MapValueFd | SymKind::MapIdx | SymKind::MapValueIdx | SymKind::BtfId, .. }
            | Op::SlotAddr { .. } => return Ok(true),
            Op::Call { callee: Callee::Helper(id), .. } => {
                if matches!(cx.facts.helper(id).map(|s| s.ret), Some(RetClass::MapValueOrNull | RetClass::MemOrNull | RetClass::Ptr)) {
                    return Ok(true);
                }
            }
            Op::Phi => {
                for (x, _) in f.phi_inputs(i) {
                    work.push(x)?;
                }
            }
            Op::Bin { op: BinOp::Add | BinOp::Sub, w: Width::W64 } => match (f.operand(i, 0)?, f.operand(i, 1)?) {
                (x, Value::Const(_)) => work.push(x)?,
                (Value::Const(_), x) => work.push(x)?,
                _ => {}
            },
            _ => {}
        }
    }
    Ok(false)
}

/// An `addr_space_cast` of a pointer that is not an arena value: natively the
/// result is an arena address that no page backs (the access faults and is
/// dropped); lowered, the pointer's low 32 bits would be a heap offset and
/// the program would write over its own heap. Refused, before anything is
/// rewritten, with the instruction's index in the error.
#[inline(never)]
fn check_casts<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, a: &Args) -> Result<()> {
    for b in f.blocks() {
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let Op::Opaque(o) = f.op(i)? else { continue };
            if !is_cast(o.raw) || !is_foreign_pointer(f, cx, a, f.operand(i, 0)?)? {
                continue;
            }
            let at = f.insn(i)?.origin.map_or(u32::MAX, |o| o.saturating_add(cx.opts.func_start));
            crate::ctx_log!(
                cx.ctx,
                crate::Level::Error,
                "arena_lower: insn {}: addr_space_cast of a pointer that is not an arena value (another map, the stack, the context or a helper's pointer)\n",
                at
            );
            return Err(Error::invalid_input("arena_lower: addr_space_cast of a pointer that is not an arena value").at(at));
        }
    }
    Ok(())
}

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let a = parse(arg)?;
    check_map_args(f, cx, &a)?;
    check_casts(f, cx, &a)?;
    let fl = classify(f, cx, &a)?;
    let (accesses, mixed) = collect_accesses(f, cx, &fl)?;
    let mut made: FVec<'h, InsnId> = FVec::new(f.heap());
    rewrite_accesses(f, cx, &a, &accesses, &mut made)?;
    let (casts, globals) = rewrite_values(f, cx, &a, &fl)?;
    fold(f, cx, &a, &fl, &made)?;
    let (allocs, frees) = lower_calls(f, cx, &a)?;
    if mixed > 0 {
        crate::ctx_log!(cx.ctx, crate::Level::Warn, "arena_lower: {} accesses through a value that may be an arena or another pointer are left alone\n", mixed);
    }
    crate::ctx_log!(
        cx.ctx,
        crate::Level::Info,
        "arena_lower: {} accesses, {} casts, {} globals, {} alloc and {} free calls lowered\n",
        accesses.len(),
        casts,
        globals,
        allocs,
        frees
    );
    Ok(())
}
