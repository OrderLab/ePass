//! `heap_asan` (Instrument, enforcement): an address sanitizer for BPF arena
//! memory, with its shadow inside the program's own arena.
//!
//! The loader enlarges the arena and initialises the sanitizer regions; this
//! pass only adds code. Every value it adds is an ordinary arena value (the
//! result of an `addr_space_cast`, or arithmetic on one), so a later
//! lowering of the arena (`arena_lower`) maps the shadow accesses like any
//! other access.
//!
//! **Options** (`heap_asan(key=value,...)`, numbers decimal or `0x`):
//!
//! | key | meaning |
//! |---|---|
//! | `sh` | arena offset of the shadow (required) |
//! | `hdr` | arena offset of the sanitizer header page (required) |
//! | `ulo` | `(u32)user_vm_start` (default 0; 0 under lowering) |
//! | `lim` | arena bytes the shadow covers, from offset 0: an access at offset `>= lim` is a violation (default: no compare) |
//! | `uhi` | `user_vm_start >> 32`: turns on the upper-bits check at every `addr_space_cast(.,0,1)` |
//! | `alloc=@I:A` | the program's object allocator: the function starting at instruction `I` of the whole program, size in argument `A` (1..5) |
//! | `free=@I:A` | its free: pointer in argument `A` |
//! | `skip=@I[,@I...]` | functions that are not instrumented (the allocator's own code) |
//! | `rz` | redzone bytes on each side of an object (default 16, multiple of 8, 8..=256) |
//! | `q` | quarantine slots per CPU (default 64; 0 frees at once) |
//! | `ncpu` | number of per-CPU quarantine rings (default 1, at most 504) |
//! | `mode` | `throw` (default): record, then abort; `report`: record and continue |
//! | `elide` | `1` (default): skip checks proven redundant (E1-E3); `0`: check every access |
//! | `palloc`, `pfree` | btf ids of `bpf_arena_alloc_pages` / `bpf_arena_free_pages` (the sentinels `0x7ffffff1` / `0x7ffffff2` are always recognised) |
//! | `glob` | end offset of the arena globals (elision E1: a constant address in `[0, glob)`) |
//! | `fd` | the arena map's fd: only `ld_imm64` map values of this map are arena globals, for E1 and the NULL test (default: any map value) |
//!
//! **Shadow.** One byte per 8-byte granule at `ulo + sh + ((p - ulo) >> 3)`
//! for the arena kernel-form address `p`: `0x00` addressable, `0xF1` never
//! allocated, `0xFA` redzone, `0xFD` freed, `0xF8` sanitizer memory. Objects
//! are rounded up to 8 bytes; accesses are assumed naturally aligned, so an
//! access of up to 8 bytes lies in one granule and one shadow byte is
//! checked.
//!
//! **Check per access** `[b + k]` of an arena base `b`: `b == 0` is a NULL
//! dereference (tested when `ulo == 0` or `lim` is absent; otherwise the
//! `lim` compare catches it and the report classifies it); `d = b + k - ulo`,
//! `d >= lim` is out of the arena; otherwise the shadow byte must be 0. A
//! constant offset `k` outside +-4 GiB from the base (the `+2^32` alias,
//! which clang computes on the kernel form and native arena arithmetic
//! truncates to 32 bits) is an upper-bits violation of every non-NULL base.
//!
//! **Report mode in loops the verifier iterates to a fixed point** (a loop
//! with a `may_goto` or a kfunc call, such as an open-coded iterator): the
//! checks are computed as flags without a branch and the record goes to the
//! header fields or, after the first violation, to scratch words at
//! `hdr + 40`. A violation path that branched off and rejoined would leave
//! its values in registers and spill slots, and the verifier compares whole
//! states (liveness does not count) at every pruning point of such a loop,
//! so each check of the body would double the states of an iteration. In
//! other code report mode branches as throw mode does. The branch-free `lim`
//! test takes the 32-bit offset (what native arena arithmetic computes), so
//! under lowering it misses a non-constant offset of 4 GiB or more that the
//! branching check catches.
//!
//! **Header** at `hdr`: `u64 count, first_kind, first_pc, first_addr`; per-CPU
//! quarantine cursors `u64` at `hdr + 64 + 8*j`; the quarantine rings
//! (`q` slots of 8 bytes per CPU) at `hdr + 4096`. Kinds: 1 NULL, 2 out of
//! arena, 3 upper bits, the shadow byte (`0xF1`, `0xFA`, `0xFD`, `0xF8`) for
//! accesses (plus `0x100` for a store), `0x10` double free, `0x11` invalid
//! free. `first_pc` is the instruction index in the whole program as given
//! to ePass; `first_addr` the arena offset of the access (for kind 3 the
//! user pointer). The counter is not atomic.
//!
//! **Allocator interposition**, at calls in instrumented functions:
//! `alloc(n)` becomes `c = alloc(round8(n) + 2*rz)`; if `c != 0` the size
//! word `n` is stored at `c`, the redzones are poisoned `0xFA` and the object
//! unpoisoned, and the program gets `c + rz`. `free(p)`: a shadow byte `0xFD`
//! at `p` is a double free, any other nonzero byte, or a byte before `p`
//! that is not `0xFA`, an invalid free; otherwise the whole chunk is poisoned
//! `0xFD` and `c = p - rz` goes into the quarantine ring of the current CPU;
//! an evicted chunk is handed to the real free (with the other arguments of
//! the call being interposed). `free(NULL)` goes to the real free unchanged.
//! Without `alloc`/`free` the pass works at page level only: a successful
//! `bpf_arena_alloc_pages` unpoisons its pages, `bpf_arena_free_pages`
//! poisons them `0xFD` (both also in object mode, in instrumented
//! functions). Shadow ranges are written with 8-byte stores; a range of
//! variable length is written by a bounded loop: objects up to 4 KiB at an
//! alloc, the first 1 KiB of a chunk at a free, page ranges up to 256 pages
//! per call (the rest is left as it was).
//!
//! **Elision** (`elide=1`, within an extended basic block, reset at calls):
//! E1 a constant address inside the globals (`glob`); E2 a granule already
//! checked through the same SSA base (bases are assumed 8-aligned); E3 a
//! constant offset below the constant size of the object just returned by
//! the interposed alloc, after the program's null check of it. The counts
//! are logged at `verbose=2`.
//!
//! **Limits.** A `throw` in a subprogram returns `throw_ret` from that
//! subprogram (the ePass trap); the caller continues. Accesses through a
//! pointer that is not derived from an `addr_space_cast` in the same
//! function (a kernel-form pointer passed as an argument) are not checked;
//! clang casts before every arena access. NULL plus a variable index is
//! caught only when `ulo != 0`. With `ulo == 0` (a lowered arena) the
//! first global sits at kernel-form address 0: an access through a pointer
//! derived from a global's `ld_imm64` address (plus any index) is never
//! taken for NULL, but a pointer to it that the program reloads from memory
//! is.

use crate::analysis::{Cfg, DomTree};
use crate::error::{Error, Result};
use crate::ir::func::At;
use crate::ir::verify::opaque_signature;
use crate::ir::{BinOp, BlockId, Callee, Cond, Function, InsnId, Op, Size, SymKind, Value, Width};
use crate::mem::{BitSet, FVec, IdxVec};
use crate::passes::util::{parse_u64, split_before};
use crate::pm::{PassCx, PassInfo, Phase};

pub const INFO: PassInfo = PassInfo {
    name: "heap_asan",
    phase: Phase::Instrument,
    // Its code carries the origin of the access it guards: directive passes
    // that look instructions up by origin run first.
    after: &["clamp", "divmod_range", "loop_counter", "forget", "flip"],
    before: &[],
    default_on: false,
    user_controllable: true,
    mandatory: false,
    check_args: |arg| Conf::parse(arg).map(|_| ()),
    run,
};

/// Sentinel btf ids of the page kfuncs on kernels without arena.
pub const SENTINEL_ALLOC: i32 = 0x7fff_fff1;
pub const SENTINEL_FREE: i32 = 0x7fff_fff2;

/// Violation kinds (`first_kind`).
pub const KIND_NULL: u64 = 1;
pub const KIND_OUT: u64 = 2;
pub const KIND_UPPER: u64 = 3;
pub const KIND_DOUBLE_FREE: u64 = 0x10;
pub const KIND_INVALID_FREE: u64 = 0x11;
pub const KIND_WRITE: u64 = 0x100;

/// Shadow bytes.
pub const SH_REDZONE: u8 = 0xfa;
pub const SH_FREED: u8 = 0xfd;

/// Header layout.
const HDR_CURSORS: i16 = 64;
const HDR_RING: i16 = 4096;
const MAX_NCPU: u64 = 504;
/// u64 shadow stores of a variable-length unpoisoning (4 KiB of object).
const VAR_CAP: u64 = 64;
/// u64 shadow stores of the poisoning at a free (the size comes from the
/// size word, so the verifier walks all of them at every free): 1 KiB of
/// chunk; the rest of a larger object stays addressable until it is reused.
const FREE_CAP: u64 = 16;
/// Pages a page-level (un)poisoning loop covers per call.
const PAGE_CAP: u64 = 256;
/// Constant fills up to this many shadow bytes are straight-line code.
const UNROLL_BYTES: u64 = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Conf {
    sh: u64,
    hdr: u64,
    ulo: u64,
    lim: Option<u64>,
    uhi: Option<u64>,
    palloc: i32,
    pfree: i32,
    glob: u64,
    alloc: Option<(u32, u8)>,
    free: Option<(u32, u8)>,
    rz: u64,
    q: u64,
    ncpu: u64,
    report: bool,
    elide: bool,
    /// The arena map's fd: only its `ld_imm64` map values are arena globals.
    fd: Option<u32>,
}

fn bad() -> Error {
    Error::invalid_input("heap_asan: bad option")
}

/// `@I:A`.
fn parse_site(v: &str) -> Result<(u32, u8)> {
    let v = v.strip_prefix('@').ok_or_else(bad)?;
    let (i, a) = v.split_once(':').ok_or_else(bad)?;
    let i = u32::try_from(parse_u64(i).ok_or_else(bad)?).map_err(|_| bad())?;
    let a = parse_u64(a).ok_or_else(bad)?;
    if !(1..=5).contains(&a) {
        return Err(Error::invalid_input("heap_asan: argument index must be 1..5"));
    }
    Ok((i, a as u8))
}

fn parse_at(v: &str) -> Result<u32> {
    let v = v.trim().strip_prefix('@').ok_or_else(bad)?;
    u32::try_from(parse_u64(v).ok_or_else(bad)?).map_err(|_| bad())
}

impl Conf {
    fn parse(arg: Option<&str>) -> Result<Conf> {
        let mut c = Conf {
            sh: u64::MAX,
            hdr: u64::MAX,
            ulo: 0,
            lim: None,
            uhi: None,
            palloc: SENTINEL_ALLOC,
            pfree: SENTINEL_FREE,
            glob: 0,
            alloc: None,
            free: None,
            rz: 16,
            q: 64,
            ncpu: 1,
            report: false,
            elide: true,
            fd: None,
        };
        let mut in_skip = false;
        for it in arg.unwrap_or("").split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if it.starts_with('@') {
                if !in_skip {
                    return Err(bad());
                }
                parse_at(it)?;
                continue;
            }
            in_skip = false;
            let (k, v) = it.split_once('=').ok_or_else(bad)?;
            let (k, v) = (k.trim(), v.trim());
            let num = || parse_u64(v).ok_or_else(bad);
            let u32v = || -> Result<u64> {
                let n = parse_u64(v).ok_or_else(bad)?;
                if n > u64::from(u32::MAX) {
                    return Err(Error::invalid_input("heap_asan: value must fit in 32 bits"));
                }
                Ok(n)
            };
            match k {
                "sh" => c.sh = u32v()?,
                "hdr" => c.hdr = u32v()?,
                "ulo" => c.ulo = u32v()?,
                "lim" => {
                    let n = num()?;
                    if n > 1 << 32 {
                        return Err(Error::invalid_input("heap_asan: lim above 4 GiB"));
                    }
                    c.lim = Some(n);
                }
                "uhi" => c.uhi = Some(u32v()?),
                "palloc" => c.palloc = i32::try_from(num()?).map_err(|_| bad())?,
                "pfree" => c.pfree = i32::try_from(num()?).map_err(|_| bad())?,
                "glob" => c.glob = u32v()?,
                "fd" => c.fd = Some(u32::try_from(u32v()?).map_err(|_| bad())?),
                "alloc" => c.alloc = Some(parse_site(v)?),
                "free" => c.free = Some(parse_site(v)?),
                "skip" => {
                    parse_at(v)?;
                    in_skip = true;
                }
                "rz" => {
                    let n = num()?;
                    if n % 8 != 0 || !(8..=256).contains(&n) {
                        return Err(Error::invalid_input("heap_asan: rz must be a multiple of 8 in 8..256"));
                    }
                    c.rz = n;
                }
                "q" => {
                    let n = num()?;
                    if n > 1 << 16 {
                        return Err(Error::invalid_input("heap_asan: q too large"));
                    }
                    c.q = n;
                }
                "ncpu" => {
                    let n = num()?;
                    if !(1..=MAX_NCPU).contains(&n) {
                        return Err(Error::invalid_input("heap_asan: ncpu must be 1..504"));
                    }
                    c.ncpu = n;
                }
                "mode" => {
                    c.report = match v {
                        "throw" => false,
                        "report" => true,
                        _ => return Err(Error::invalid_input("heap_asan: mode must be throw or report")),
                    }
                }
                "elide" => {
                    c.elide = match v {
                        "0" => false,
                        "1" => true,
                        _ => return Err(bad()),
                    }
                }
                _ => return Err(Error::invalid_input("heap_asan: unknown option")),
            }
        }
        if c.sh == u64::MAX || c.hdr == u64::MAX {
            return Err(Error::invalid_input("heap_asan: sh and hdr are required"));
        }
        Ok(c)
    }

    /// The explicit NULL compare per access (without it, `lim` traps NULL).
    fn null_check(&self) -> bool {
        self.ulo == 0 || self.lim.is_none()
    }
}

/// Whether the function starting at `start` is listed in `skip`.
fn skipped(arg: Option<&str>, start: u32) -> bool {
    let mut in_skip = false;
    for it in arg.unwrap_or("").split(',').map(str::trim) {
        let at = if let Some(v) = it.strip_prefix("skip=") {
            in_skip = true;
            v
        } else if it.starts_with('@') && in_skip {
            it
        } else {
            in_skip = false;
            continue;
        };
        if parse_at(at).ok() == Some(start) {
            return true;
        }
    }
    false
}

/// `addr_space_cast(src, 0, 1)` (user -> kernel form).
fn is_cast_k(raw: u64) -> bool {
    raw as u8 == 0xbf && (raw >> 16) as u16 == 1 && (raw >> 32) as u32 == 1
}

/// What to instrument, collected before any edit.
#[derive(Clone, Copy, Debug)]
enum Site {
    /// A load, store or atomic through an arena base.
    Access { insn: InsnId, base: usize, off: i64, write: bool, root: Value, alias: bool, global: bool, flat: bool },
    /// `addr_space_cast(.,0,1)` (upper-bits check).
    Cast { insn: InsnId, flat: bool },
    Alloc { insn: InsnId },
    Free { insn: InsnId },
    PageAlloc { insn: InsnId },
    PageFree { insn: InsnId },
}

#[derive(Clone, Copy, Debug, Default)]
struct Stats {
    checks: u32,
    e1: u32,
    e2: u32,
    e3: u32,
    casts: u32,
    allocs: u32,
    frees: u32,
    pages: u32,
}

/// An entry of the elision state of an extended block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    /// Granule `g` (offset from the root divided by 8) of `root` is checked.
    Checked { root: Value, g: i64 },
    /// `call` is an interposed alloc of `n8` bytes; `nonnull` once the
    /// program's own null check of it has passed.
    Fresh { call: InsnId, n8: u64, nonnull: bool },
}

const MAX_KNOWN: usize = 16;

fn run<'h>(f: &mut Function<'h>, cx: &PassCx<'_, 'h>, arg: Option<&str>) -> Result<()> {
    let c = Conf::parse(arg)?;
    let start = cx.opts.func_start;
    if skipped(arg, start) {
        crate::ctx_log!(cx.ctx, crate::Level::Info, "heap_asan: function @{} skipped\n", start);
        return Ok(());
    }
    let mut st = Stats::default();
    let sites = collect(f, cx, &c, &mut st)?;
    for &s in sites.iter() {
        cx.ctx.tick()?;
        match s {
            Site::Access { insn, base, off, write, root, alias, global, flat } => {
                check_access(f, &c, start, insn, base, off, write, root, alias, global, flat)?
            }
            Site::Cast { insn, flat } => check_cast(f, &c, start, insn, flat)?,
            Site::Alloc { insn } => interpose_alloc(f, &c, insn)?,
            Site::Free { insn } => interpose_free(f, &c, start, insn)?,
            Site::PageAlloc { insn } => page_alloc(f, &c, insn)?,
            Site::PageFree { insn } => page_free(f, &c, insn)?,
        }
    }
    log_stats(cx, start, &st);
    Ok(())
}

#[inline(never)]
fn log_stats(cx: &PassCx<'_, '_>, start: u32, st: &Stats) {
    crate::ctx_log!(
        cx.ctx,
        crate::Level::Info,
        "heap_asan: function @{}: {} checks inserted, {} elided (E1 {}, E2 {}, E3 {}), {} cast checks, {} alloc, {} free, {} page sites\n",
        start,
        st.checks,
        st.e1 + st.e2 + st.e3,
        st.e1,
        st.e2,
        st.e3,
        st.casts,
        st.allocs,
        st.frees,
        st.pages
    );
}

/// Values derived from an `addr_space_cast(.,0,1)` through arithmetic and
/// phis (the verifier keeps `PTR_TO_ARENA` through any ALU operation whose
/// destination is one), and among them those derived from the address of
/// an arena global (never NULL, even where it is 0).
#[inline(never)]
fn arena_values<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, c: &Conf, cfg: &Cfg<'h>) -> Result<(BitSet<'h>, BitSet<'h>)> {
    let mut a = BitSet::new(f.heap(), f.insn_id_bound())?;
    let mut g = BitSet::new(f.heap(), f.insn_id_bound())?;
    let is = |a: &BitSet<'_>, v: Value| matches!(v, Value::Insn(i) if a.contains(i.0 as usize));
    loop {
        let mut changed = false;
        for &b in cfg.rpo() {
            for i in f.iter_block(b) {
                cx.ctx.tick()?;
                let (ya, yg) = match f.op(i)? {
                    Op::Opaque(o) if is_cast_k(o.raw) => (true, global_offset(f, c, f.operand(i, 0)?)?.is_some()),
                    Op::Bin { op, .. } => {
                        let (x, y) = (f.operand(i, 0)?, f.operand(i, 1)?);
                        let add = op == BinOp::Add;
                        (is(&a, x) || (add && is(&a, y)), is(&g, x) || (add && is(&g, y)))
                    }
                    Op::Phi => (f.operands(i).any(|v| is(&a, v)), f.operands(i).any(|v| is(&g, v))),
                    _ => (false, false),
                };
                if ya && !a.contains(i.0 as usize) {
                    a.insert(i.0 as usize)?;
                    changed = true;
                }
                if yg && !g.contains(i.0 as usize) {
                    g.insert(i.0 as usize)?;
                    changed = true;
                }
            }
        }
        if !changed {
            return Ok((a, g));
        }
    }
}

/// Blocks of loops the verifier iterates to a fixed point (a `may_goto`, or a
/// kfunc call such as an open-coded iterator's `next`, in the loop): there it
/// compares whole states, dead registers and spill slots included, at every
/// pruning point, so a report path that rejoins with different values in
/// them keeps the loop from converging. Report-mode checks there are
/// branch-free. In other loops (bounded, explored iteration by iteration)
/// the branching form is cheaper.
#[inline(never)]
fn converging_loops<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, cfg: &Cfg<'h>) -> Result<BitSet<'h>> {
    let heap = f.heap();
    let nb = f.block_id_bound();
    let mut out = BitSet::new(heap, nb)?;
    let dom = DomTree::compute(f, cfg, cx.ctx)?;
    let mut body = BitSet::new(heap, nb)?;
    let mut work: FVec<'h, BlockId> = FVec::new(heap);
    for &b in cfg.rpo() {
        for &h in f.successors(b)?.as_slice() {
            cx.ctx.tick()?;
            if !dom.dominates(h, b) {
                continue;
            }
            // The natural loop of the back edge b -> h.
            body.clear();
            body.insert(h.0 as usize)?;
            work.clear();
            if body.insert(b.0 as usize)? {
                work.push(b)?;
            }
            while let Some(x) = work.pop() {
                for &p in f.preds(x)? {
                    cx.ctx.tick()?;
                    if cfg.is_reachable(p) && body.insert(p.0 as usize)? {
                        work.push(p)?;
                    }
                }
            }
            let mut converging = false;
            for x in body.iter() {
                let blk = BlockId(x as u32);
                for i in f.iter_block(blk) {
                    if matches!(f.op(i)?, Op::MayGoto { .. } | Op::Call { callee: Callee::Kfunc { .. }, .. }) {
                        converging = true;
                    }
                }
            }
            if converging {
                for x in body.iter() {
                    out.insert(x)?;
                }
            }
        }
    }
    Ok(out)
}

/// `v = root + k` through 64-bit adds and subtracts of constants.
fn decompose(f: &Function<'_>, v: Value) -> Result<(Value, i64)> {
    let (mut cur, mut k) = (v, 0i64);
    for _ in 0..16 {
        let Value::Insn(i) = cur else { break };
        let (op, x, y) = match f.op(i)? {
            Op::Bin { op: op @ (BinOp::Add | BinOp::Sub), w: Width::W64 } => (op, f.operand(i, 0)?, f.operand(i, 1)?),
            _ => break,
        };
        match (op, x, y) {
            (BinOp::Add, x, Value::Const(c)) | (BinOp::Add, Value::Const(c), x) => {
                k = k.wrapping_add(c as i64);
                cur = x;
            }
            (BinOp::Sub, x, Value::Const(c)) => {
                k = k.wrapping_sub(c as i64);
                cur = x;
            }
            _ => break,
        }
    }
    Ok((cur, k))
}

/// The arena-global offset `v` names, when `v` is the address of an arena
/// global plus a constant (`ld_imm64 map_value` of the arena).
fn global_offset(f: &Function<'_>, c: &Conf, v: Value) -> Result<Option<i64>> {
    map_value_offset(f, c.fd, v)
}

/// The offset `v` names, when `v` is an `ld_imm64` map value (of map `fd`
/// when given) plus a constant.
fn map_value_offset(f: &Function<'_>, fd: Option<u32>, v: Value) -> Result<Option<i64>> {
    let (r, k) = decompose(f, v)?;
    let Value::Insn(i) = r else { return Ok(None) };
    Ok(match f.op(i)? {
        Op::LdSym { kind: SymKind::MapValueFd | SymKind::MapValueIdx, imm } if fd.is_none_or(|fd| imm as u32 == fd) => {
            Some(((imm >> 32) as i64).wrapping_add(k))
        }
        _ => None,
    })
}

/// Base operand index, offset, size and whether it writes, of an atomic.
fn atomic_access(o: &crate::ir::OpaqueInsn) -> Option<(usize, i64, u32, bool)> {
    let code = o.raw as u8;
    if code & 0x07 != 0x03 || code & 0xe0 != 0xc0 {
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
    let (reg, write) = match imm {
        0x100 => (src, false),
        _ => (dst, true),
    };
    if o.uses & (1 << reg) == 0 {
        return None;
    }
    let index = (o.uses & ((1u16 << reg) - 1)).count_ones() as usize;
    Some((index, i64::from((o.raw >> 16) as u16 as i16), size, write))
}

/// Collect the sites of a function, deciding elision on the way.
#[inline(never)]
fn collect<'h>(f: &Function<'h>, cx: &PassCx<'_, 'h>, c: &Conf, st: &mut Stats) -> Result<FVec<'h, Site>> {
    let heap = f.heap();
    let cfg = Cfg::compute(f, cx.ctx)?;
    let (arena, glob) = arena_values(f, cx, c, &cfg)?;
    let flat = if c.report { converging_loops(f, cx, &cfg)? } else { BitSet::new(heap, 0)? };
    let is_arena = |v: Value| matches!(v, Value::Insn(i) if arena.contains(i.0 as usize));
    let mut sites: FVec<'h, Site> = FVec::new(heap);
    // Elision state at the end of every processed block (pool ranges).
    let mut ends: IdxVec<'h, BlockId, (u32, u32)> = IdxVec::filled(heap, f.block_id_bound(), (u32::MAX, 0))?;
    let mut pool: FVec<'h, Known> = FVec::new(heap);
    let mut cur: FVec<'h, Known> = FVec::new(heap);
    for &b in cfg.rpo() {
        cur.clear();
        if c.elide {
            inherit(f, b, &ends, &pool, &mut cur)?;
        }
        for i in f.iter_block(b) {
            cx.ctx.tick()?;
            let op = f.op(i)?;
            match op {
                Op::Call { callee, .. } => {
                    cur.clear();
                    let kind = classify_call(c, cx.starts, callee);
                    match kind {
                        Some(CallKind::Alloc) => {
                            st.allocs += 1;
                            sites.push(Site::Alloc { insn: i })?;
                            if let Some((_, a)) = c.alloc {
                                if let Value::Const(n) = f.operand(i, usize::from(a - 1))? {
                                    cur.push(Known::Fresh { call: i, n8: n.saturating_add(7) & !7, nonnull: false })?;
                                }
                            }
                        }
                        Some(CallKind::Free) => {
                            st.frees += 1;
                            sites.push(Site::Free { insn: i })?;
                        }
                        Some(CallKind::PageAlloc) => {
                            st.pages += 1;
                            sites.push(Site::PageAlloc { insn: i })?;
                        }
                        Some(CallKind::PageFree) => {
                            st.pages += 1;
                            sites.push(Site::PageFree { insn: i })?;
                        }
                        None => {}
                    }
                }
                Op::Opaque(o) if is_cast_k(o.raw) => {
                    if c.uhi.is_some() {
                        let x = f.operand(i, 0)?;
                        let (r, _) = decompose(f, x)?;
                        // A map value of any map is a pointer to the verifier,
                        // which refuses the shift of the check: an arena global
                        // needs none, and the accesses through a cast of another
                        // map's value are checked like any other.
                        let known = matches!(r, Value::Const(_)) || map_value_offset(f, None, x)?.is_some();
                        if !known {
                            st.casts += 1;
                            sites.push(Site::Cast { insn: i, flat: c.report && flat.contains(b.0 as usize) })?;
                        }
                    }
                }
                Op::Load { size, off, .. } | Op::Store { size, off } => {
                    let base = f.operand(i, 0)?;
                    if is_arena(base) {
                        let write = matches!(op, Op::Store { .. });
                        let fl = c.report && flat.contains(b.0 as usize);
                        access(f, c, st, &mut cur, &mut sites, &glob, fl, i, 0, base, i64::from(off), size.bytes(), write)?;
                    }
                }
                Op::Opaque(o) => {
                    if let Some((k, off, size, write)) = atomic_access(&o) {
                        let base = f.operand(i, k)?;
                        if is_arena(base) {
                            let fl = c.report && flat.contains(b.0 as usize);
                            access(f, c, st, &mut cur, &mut sites, &glob, fl, i, k, base, off, size, write)?;
                        }
                    }
                }
                _ => {}
            }
        }
        if c.elide {
            let s = u32::try_from(pool.len()).map_err(|_| Error::limit("heap_asan: elision state"))?;
            for &k in cur.iter() {
                pool.push(k)?;
            }
            *ends.at_mut(b)? = (s, cur.len() as u32);
        }
    }
    Ok(sites)
}

/// The elision state at the start of `b`: its single predecessor's state at
/// the end, if that was processed already (not across a back edge).
fn inherit<'h>(f: &Function<'h>, b: BlockId, ends: &IdxVec<'h, BlockId, (u32, u32)>, pool: &FVec<'h, Known>, cur: &mut FVec<'h, Known>) -> Result<()> {
    let preds = f.preds(b)?;
    let [p] = preds else { return Ok(()) };
    let p = *p;
    let (s, n) = *ends.at(p)?;
    if s == u32::MAX {
        return Ok(());
    }
    // The program's null check `if (x ==/!= 0)` of a fresh alloc result on
    // the edge into `b`.
    let mut nonnull_of: Option<Value> = None;
    if let Some(t) = f.terminator(p)? {
        if let Op::CondBr { cond, t: tb, f: fb, .. } = f.op(t)? {
            if f.operand(t, 1)? == Value::Const(0) {
                let x = f.operand(t, 0)?;
                if (cond == Cond::Eq && fb == b && tb != b) || (cond == Cond::Ne && tb == b && fb != b) {
                    nonnull_of = Some(x);
                }
            }
        }
    }
    for k in s..s + n {
        let mut e = *pool.get(k as usize).ok_or(Error::internal("heap_asan: elision pool"))?;
        if let Known::Fresh { call, nonnull, .. } = &mut e {
            if nonnull_of == Some(Value::Insn(*call)) {
                *nonnull = true;
            }
        }
        cur.push(e)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallKind {
    Alloc,
    Free,
    PageAlloc,
    PageFree,
}

fn classify_call(c: &Conf, starts: &[u32], callee: Callee) -> Option<CallKind> {
    match callee {
        Callee::Local(fid) => {
            let s = *starts.get(fid.0 as usize)?;
            if c.alloc.map(|a| a.0) == Some(s) {
                Some(CallKind::Alloc)
            } else if c.free.map(|a| a.0) == Some(s) {
                Some(CallKind::Free)
            } else {
                None
            }
        }
        Callee::Kfunc { btf_id, .. } => {
            if btf_id == c.palloc || btf_id == SENTINEL_ALLOC {
                Some(CallKind::PageAlloc)
            } else if btf_id == c.pfree || btf_id == SENTINEL_FREE {
                Some(CallKind::PageFree)
            } else {
                None
            }
        }
        Callee::Helper(_) => None,
    }
}

/// One arena access: decide elision, record the site.
#[allow(clippy::too_many_arguments)]
fn access<'h>(
    f: &Function<'h>,
    c: &Conf,
    st: &mut Stats,
    cur: &mut FVec<'h, Known>,
    sites: &mut FVec<'h, Site>,
    glob: &BitSet<'h>,
    flat: bool,
    i: InsnId,
    opnd: usize,
    base: Value,
    off: i64,
    size: u32,
    write: bool,
) -> Result<()> {
    let (root, k0) = decompose(f, base)?;
    let k = k0.wrapping_add(off);
    let g = k.div_euclid(8);
    // A constant offset outside +-4 GiB: the address differs from its base
    // in the upper half, which native arena arithmetic (32-bit) drops: the
    // `+2^32` alias. Reported as an upper-bits violation.
    let alias = !(-(1i64 << 32) < k && k < (1i64 << 32));
    // A base derived from the address of an arena global (plus any index)
    // is not NULL, even where a global sits at arena offset 0 and `ulo` is 0
    // (a lowered arena).
    let global = matches!(root, Value::Insn(r) if glob.contains(r.0 as usize));
    if c.elide && !alias {
        // E1: a constant address inside the globals.
        if let Value::Insn(r) = root {
            if let Op::Opaque(o) = f.op(r)? {
                if is_cast_k(o.raw) && c.glob > 0 {
                    if let Some(go) = global_offset(f, c, f.operand(r, 0)?)? {
                        let a = go.wrapping_add(k);
                        if a >= 0 && a.saturating_add(i64::from(size)) <= c.glob as i64 {
                            st.e1 += 1;
                            return Ok(());
                        }
                    }
                }
                // E3: inside the object just returned by the alloc.
                if is_cast_k(o.raw) {
                    let (x, kx) = decompose(f, f.operand(r, 0)?)?;
                    let a = kx.wrapping_add(k);
                    let inside = cur.iter().any(|e| match *e {
                        Known::Fresh { call, n8, nonnull: true } => {
                            x == Value::Insn(call) && a >= 0 && a.saturating_add(i64::from(size)) <= n8 as i64
                        }
                        _ => false,
                    });
                    if inside {
                        st.e3 += 1;
                        remember(cur, root, g)?;
                        return Ok(());
                    }
                }
            }
        }
        // E2: the same granule of the same base.
        if cur.contains(&Known::Checked { root, g }) {
            st.e2 += 1;
            return Ok(());
        }
        remember(cur, root, g)?;
    }
    st.checks += 1;
    sites.push(Site::Access { insn: i, base: opnd, off, write, root, alias, global, flat })
}

fn remember<'h>(cur: &mut FVec<'h, Known>, root: Value, g: i64) -> Result<()> {
    if cur.len() >= MAX_KNOWN {
        cur.remove(0);
    }
    cur.push(Known::Checked { root, g })
}

// ------------------------------------------------------------------ building

/// Appends to blocks under construction (no terminator yet).
struct Em<'f, 'h> {
    f: &'f mut Function<'h>,
    origin: Option<u32>,
}

impl<'f, 'h> Em<'f, 'h> {
    fn ins(&mut self, b: BlockId, op: Op, args: &[Value]) -> Result<InsnId> {
        let at = if op.is_terminator() { At::End(b) } else { At::BeforeTerminator(b) };
        let i = self.f.insert(at, op, args)?;
        self.f.set_origin(i, self.origin)?;
        Ok(i)
    }
    fn val(&mut self, b: BlockId, op: Op, args: &[Value]) -> Result<Value> {
        self.ins(b, op, args).map(Value::Insn)
    }
    fn bin(&mut self, b: BlockId, op: BinOp, x: Value, y: Value) -> Result<Value> {
        self.val(b, Op::Bin { op, w: Width::W64 }, &[x, y])
    }
    /// `x + k` (nothing for 0).
    fn add(&mut self, b: BlockId, x: Value, k: i64) -> Result<Value> {
        if k == 0 {
            return Ok(x);
        }
        self.bin(b, BinOp::Add, x, Value::Const(k as u64))
    }
    fn load(&mut self, b: BlockId, size: Size, base: Value, off: i16) -> Result<Value> {
        self.val(b, Op::Load { size, signed: false, off }, &[base])
    }
    fn store(&mut self, b: BlockId, size: Size, base: Value, off: i16, v: Value) -> Result<()> {
        self.ins(b, Op::Store { size, off }, &[base, v]).map(|_| ())
    }
    fn block(&mut self) -> Result<BlockId> {
        let b = self.f.add_block()?;
        self.f.set_block_origin(b, self.origin)?;
        Ok(b)
    }
    fn br(&mut self, b: BlockId, t: BlockId) -> Result<()> {
        self.ins(b, Op::Br { target: t }, &[]).map(|_| ())
    }
    fn condbr(&mut self, b: BlockId, cond: Cond, x: Value, y: Value, t: BlockId, e: BlockId) -> Result<()> {
        self.ins(b, Op::CondBr { cond, w: Width::W64, t, f: e }, &[x, y]).map(|_| ())
    }
    /// `if a cond b` the check fails: go on at `ok` otherwise. The failing
    /// edge gets a block of its own (the phi input `kind` of `cold`) that
    /// codegen lays out as the fallthrough, so the verifier explores the
    /// short violation path first and keeps no state of it pending while it
    /// walks the rest of the program.
    #[allow(clippy::too_many_arguments)]
    fn fail(
        &mut self,
        cur: BlockId,
        cond: Cond,
        a: Value,
        b: Value,
        ok: BlockId,
        cold: BlockId,
        kind: Value,
        ins: &mut [(Value, BlockId)],
        n: &mut usize,
    ) -> Result<()> {
        let nc = cond.negated().ok_or(Error::internal("heap_asan: condition"))?;
        let fb = self.block()?;
        self.condbr(cur, nc, a, b, ok, fb)?;
        self.br(fb, cold)?;
        put(ins, n, kind, fb)
    }

    /// `addr_space_cast(v, 0, 1)`: the kernel form of an arena pointer.
    fn cast(&mut self, b: BlockId, v: Value) -> Result<Value> {
        let raw: u64 = 0xbf | (1 << 8) | (1 << 12) | (1 << 16) | (1 << 32);
        let sig = opaque_signature(raw).ok_or(Error::internal("heap_asan: cast signature"))?;
        self.val(b, Op::Opaque(sig), &[v])
    }
    /// Shadow byte address of the arena offset `t` (an arena value).
    fn shadow(&mut self, b: BlockId, t: Value, c: &Conf) -> Result<Value> {
        let u = self.bin(b, BinOp::LShr, t, Value::Const(3))?;
        self.add(b, u, (c.ulo + c.sh) as i64)
    }
    /// The sanitizer header (kernel form).
    fn header(&mut self, b: BlockId, c: &Conf) -> Result<Value> {
        self.cast(b, Value::Const(c.ulo + c.hdr))
    }

    /// Record a violation in `b`; returns the (unterminated) block after it.
    fn record(&mut self, b: BlockId, c: &Conf, kind: Value, pc: u64, addr: Value) -> Result<BlockId> {
        let h = self.header(b, c)?;
        let n = self.load(b, Size::B8, h, 0)?;
        let n1 = self.bin(b, BinOp::Add, n, Value::Const(1))?;
        self.store(b, Size::B8, h, 0, n1)?;
        let first = self.block()?;
        let done = self.block()?;
        self.condbr(b, Cond::Ne, n, Value::Const(0), done, first)?;
        self.store(first, Size::B8, h, 8, kind)?;
        self.store(first, Size::B8, h, 16, Value::Const(pc))?;
        self.store(first, Size::B8, h, 24, addr)?;
        self.br(first, done)?;
        Ok(done)
    }

    /// `k` where `flag` (0 or 1) is 0, `kk` where it is 1, without a branch.
    fn select(&mut self, b: BlockId, k: Value, kk: u64, flag: Value) -> Result<Value> {
        let m = self.bin(b, BinOp::Sub, Value::Const(0), flag)?;
        let x = self.bin(b, BinOp::Xor, k, Value::Const(kk))?;
        let y = self.bin(b, BinOp::And, x, m)?;
        self.bin(b, BinOp::Xor, k, y)
    }

    /// 1 where the scalar `x` is 0, else 0 (`x < 2^63`).
    fn is_zero(&mut self, b: BlockId, x: Value) -> Result<Value> {
        let d = self.bin(b, BinOp::Sub, x, Value::Const(1))?;
        self.bin(b, BinOp::LShr, d, Value::Const(63))
    }

    /// The low 32 bits of an arena value as a scalar (`w = w`).
    fn scalar32(&mut self, b: BlockId, x: Value) -> Result<Value> {
        self.val(b, Op::Ext { from: 32, signed: false, w: Width::W64 }, &[x])
    }

    /// Report mode: count `v` (0 or 1) and, if it is the first violation,
    /// record `kind`, `pc`, `addr`, all without a branch: the fields of a
    /// violation that is not the first go to scratch words at `hdr + 40`.
    /// A report that branched to a block of its own and rejoined would leave
    /// what it computed in registers and spill slots, which the verifier
    /// compares at every pruning point of a loop it is still iterating
    /// (liveness does not count there), so every check in a loop body would
    /// double the states of each iteration.
    #[allow(clippy::too_many_arguments)]
    fn record_flat(&mut self, b: BlockId, c: &Conf, v: Value, kind: Value, pc: u64, addr: Value, anchor: Value) -> Result<()> {
        let z = self.bin(b, BinOp::And, anchor, Value::Const(0))?;
        let h = self.bin(b, BinOp::Add, z, Value::Const(c.ulo + c.hdr))?;
        let n = self.load(b, Size::B8, h, 0)?;
        let n1 = self.bin(b, BinOp::Add, n, v)?;
        self.store(b, Size::B8, h, 0, n1)?;
        let nz = self.is_zero(b, n)?;
        let first = self.bin(b, BinOp::And, v, nz)?;
        let other = self.bin(b, BinOp::Xor, first, Value::Const(1))?;
        let o = self.bin(b, BinOp::Shl, other, Value::Const(5))?;
        let d = self.bin(b, BinOp::Add, h, o)?;
        self.store(b, Size::B8, d, 8, kind)?;
        self.store(b, Size::B8, d, 16, Value::Const(pc))?;
        self.store(b, Size::B8, d, 24, addr)
    }

    /// End a violation path: abort, or go on at `cont`.
    fn finish(&mut self, b: BlockId, c: &Conf, cont: BlockId) -> Result<()> {
        if c.report {
            self.br(b, cont)
        } else {
            self.ins(b, Op::Throw, &[]).map(|_| ())
        }
    }

    /// `for i in 0..min(n, cap) { body }` from `b`. Returns the exit block.
    /// `body(em, block, i)` returns its last block. A variable `n` is tested
    /// after the constant `cap` (which the verifier decides, the counter
    /// being a known constant in each iteration), so the loop needs no
    /// clamped copy of `n` and its exits differ only in dead values.
    fn counted(
        &mut self,
        b: BlockId,
        n: Value,
        cap: u64,
        body: &mut dyn FnMut(&mut Em<'_, 'h>, BlockId, Value) -> Result<BlockId>,
    ) -> Result<BlockId> {
        let n = match n {
            Value::Const(k) => Value::Const(k.min(cap)),
            v => v,
        };
        if n == Value::Const(0) {
            return Ok(b);
        }
        let hdr = self.block()?;
        self.br(b, hdr)?;
        let i = self.f.insert_phi(hdr, &[(Value::Const(0), b)])?;
        self.f.set_origin(i, self.origin)?;
        let iv = Value::Insn(i);
        let lb = self.block()?;
        // The exit is the fallthrough: the verifier walks the rest of the
        // program once, then each further iteration ends in a pruned exit.
        let exit = if matches!(n, Value::Const(_)) {
            let ex = self.block()?;
            self.condbr(hdr, Cond::Ult, iv, n, lb, ex)?;
            ex
        } else {
            let (h2, ex1, ex2, join) = (self.block()?, self.block()?, self.block()?, self.block()?);
            self.condbr(hdr, Cond::Ult, iv, n, h2, ex1)?;
            self.condbr(h2, Cond::Ult, iv, Value::Const(cap), lb, ex2)?;
            self.br(ex1, join)?;
            self.br(ex2, join)?;
            join
        };
        let last = body(self, lb, iv)?;
        let i2 = self.bin(last, BinOp::Add, iv, Value::Const(1))?;
        self.br(last, hdr)?;
        self.f.add_phi_input(i, i2, last)?;
        Ok(exit)
    }

    /// Fill `len` shadow bytes at `base + off` with `byte` (constant length).
    fn fill_const(&mut self, b: BlockId, base: Value, off: i64, len: u64, byte: u8) -> Result<BlockId> {
        let pat = u64::from_le_bytes([byte; 8]);
        let mut b = b;
        let mut base = base;
        let mut off = off;
        let mut len = len;
        if len > UNROLL_BYTES || !(-(1 << 14)..=(1 << 14)).contains(&off) {
            base = self.add(b, base, off)?;
            off = 0;
        }
        if len > UNROLL_BYTES {
            let words = len / 8;
            let base0 = base;
            b = self.counted(b, Value::Const(words), u64::MAX, &mut |em, lb, i| {
                let o = em.bin(lb, BinOp::Shl, i, Value::Const(3))?;
                let p = em.bin(lb, BinOp::Add, base0, o)?;
                em.store(lb, Size::B8, p, 0, Value::Const(pat))?;
                Ok(lb)
            })?;
            base = self.add(b, base, (words * 8) as i64)?;
            len %= 8;
        }
        while len > 0 {
            let (size, n) = match len {
                8.. => (Size::B8, 8),
                4..=7 => (Size::B4, 4),
                2..=3 => (Size::B2, 2),
                _ => (Size::B1, 1),
            };
            let v = pat >> (64 - 8 * n);
            let o = i16::try_from(off).map_err(|_| Error::internal("heap_asan: fill offset"))?;
            self.store(b, size, base, o, Value::Const(v))?;
            off += n as i64;
            len -= n;
        }
        Ok(b)
    }

    /// Fill `len` (a value) shadow bytes at `base` with `byte`: 8-byte stores
    /// for at most `VAR_CAP` words, then the last `len % 8` bytes.
    fn fill_var(&mut self, b: BlockId, base: Value, len: Value, byte: u8, cap: u64) -> Result<BlockId> {
        if let Value::Const(n) = len {
            return self.fill_const(b, base, 0, n, byte);
        }
        let pat = u64::from_le_bytes([byte; 8]);
        let words = self.bin(b, BinOp::LShr, len, Value::Const(3))?;
        let b = self.counted(b, words, cap, &mut |em, lb, i| {
            let o = em.bin(lb, BinOp::Shl, i, Value::Const(3))?;
            let p = em.bin(lb, BinOp::Add, base, o)?;
            em.store(lb, Size::B8, p, 0, Value::Const(pat))?;
            Ok(lb)
        })?;
        let whole = self.bin(b, BinOp::And, len, Value::Const(!7))?;
        let base2 = self.bin(b, BinOp::Add, base, whole)?;
        let rest = self.bin(b, BinOp::And, len, Value::Const(7))?;
        self.counted(b, rest, 7, &mut |em, lb, i| {
            let p = em.bin(lb, BinOp::Add, base2, i)?;
            em.store(lb, Size::B1, p, 0, Value::Const(u64::from(byte)))?;
            Ok(lb)
        })
    }

    /// (Un)poison `cnt` pages of shadow at `s` (512 bytes each, 64 stores).
    fn fill_pages(&mut self, b: BlockId, s: Value, cnt: Value, byte: u8) -> Result<BlockId> {
        let pat = u64::from_le_bytes([byte; 8]);
        self.counted(b, cnt, PAGE_CAP, &mut |em, lb, i| {
            let o = em.bin(lb, BinOp::Shl, i, Value::Const(9))?;
            let p = em.bin(lb, BinOp::Add, s, o)?;
            for w in 0..64i16 {
                em.store(lb, Size::B8, p, w * 8, Value::Const(pat))?;
            }
            Ok(lb)
        })
    }
}

/// Append a phi input to a fixed array.
fn put(arr: &mut [(Value, BlockId)], n: &mut usize, v: Value, b: BlockId) -> Result<()> {
    *arr.get_mut(*n).ok_or(Error::internal("heap_asan: phi inputs"))? = (v, b);
    *n += 1;
    Ok(())
}

fn pc_of(origin: Option<u32>, start: u32) -> u64 {
    origin.map_or(u64::from(u32::MAX), |o| u64::from(o) + u64::from(start))
}

/// The shadow check in front of one access.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn check_access(
    f: &mut Function<'_>,
    c: &Conf,
    start: u32,
    i: InsnId,
    opnd: usize,
    off: i64,
    write: bool,
    root: Value,
    alias: bool,
    global: bool,
    flat: bool,
) -> Result<()> {
    let origin = f.insn(i)?.origin;
    let base = f.operand(i, opnd)?;
    let (head, tail) = split_before(f, i)?;
    let mut em = Em { f, origin };
    let w = if write { KIND_WRITE } else { 0 };
    let t = em.add(head, base, off.wrapping_sub(c.ulo as i64))?;
    if flat {
        // The checks of throw mode, as flags, in priority order (a later one
        // overrides the kind of an earlier one).
        // An address past `lim` reads a shadow byte outside the shadow: a
        // faulting arena load (0) natively, a masked one when lowered; the
        // flag of the `lim` test decides.
        let s = em.shadow(head, t, c)?;
        let sb = em.load(head, Size::B1, s, 0)?;
        let s255 = em.bin(head, BinOp::Add, sb, Value::Const(255))?;
        let mut v = em.bin(head, BinOp::LShr, s255, Value::Const(8))?;
        let mut kind = sb;
        if let Some(lim) = c.lim {
            let ts = em.scalar32(head, t)?;
            let d = em.bin(head, BinOp::Sub, Value::Const(lim.wrapping_sub(1)), ts)?;
            let vo = em.bin(head, BinOp::LShr, d, Value::Const(63))?;
            kind = em.select(head, kind, KIND_OUT, vo)?;
            v = em.bin(head, BinOp::Or, v, vo)?;
        }
        if !global {
            let rs = em.scalar32(head, root)?;
            let vn = em.is_zero(head, rs)?;
            kind = em.select(head, kind, KIND_NULL, vn)?;
            v = em.bin(head, BinOp::Or, v, vn)?;
            if alias {
                let va = em.bin(head, BinOp::Xor, vn, Value::Const(1))?;
                kind = em.select(head, kind, KIND_UPPER, va)?;
                v = em.bin(head, BinOp::Or, v, va)?;
            }
        } else if alias {
            kind = Value::Const(KIND_UPPER);
            v = Value::Const(1);
        }
        if w != 0 {
            kind = em.bin(head, BinOp::Or, kind, Value::Const(w))?;
        }
        em.record_flat(head, c, v, kind, pc_of(origin, start), t, t)?;
        return em.br(head, tail);
    }
    let cold = em.block()?;
    let mut inputs: [(Value, BlockId); 4] = [(Value::Undef, head); 4];
    let mut n = 0usize;
    let mut cur = head;
    if alias {
        let nb = em.block()?;
        em.fail(cur, Cond::Ne, root, Value::Const(0), nb, cold, Value::Const(KIND_UPPER | w), &mut inputs, &mut n)?;
        cur = nb;
    }
    let null_check = c.null_check() && !global;
    if null_check {
        let nb = em.block()?;
        em.fail(cur, Cond::Eq, root, Value::Const(0), nb, cold, Value::Const(KIND_NULL | w), &mut inputs, &mut n)?;
        cur = nb;
    }
    if let Some(lim) = c.lim {
        let nb = em.block()?;
        em.fail(cur, Cond::Uge, t, Value::Const(lim), nb, cold, Value::Const(KIND_OUT | w), &mut inputs, &mut n)?;
        cur = nb;
    }
    let s = em.shadow(cur, t, c)?;
    let sb = em.load(cur, Size::B1, s, 0)?;
    em.fail(cur, Cond::Ne, sb, Value::Const(0), tail, cold, sb, &mut inputs, &mut n)?;
    let kind = em.f.insert_phi(cold, inputs.get(..n).unwrap_or(&[]))?;
    em.f.set_origin(kind, origin)?;
    let mut kind = Value::Insn(kind);
    if w != 0 {
        kind = em.bin(cold, BinOp::Or, kind, Value::Const(w))?;
    }
    let mut rec = cold;
    if !null_check && !global {
        // A violation through a NULL base is reported as NULL.
        let nul = em.block()?;
        let r = em.block()?;
        em.condbr(cold, Cond::Eq, root, Value::Const(0), nul, r)?;
        em.br(nul, r)?;
        let k = em.f.insert_phi(r, &[(kind, cold), (Value::Const(KIND_NULL | w), nul)])?;
        em.f.set_origin(k, origin)?;
        kind = Value::Insn(k);
        rec = r;
    }
    let done = em.record(rec, c, kind, pc_of(origin, start), t)?;
    em.finish(done, c, tail)
}

/// The upper-bits check in front of `addr_space_cast(x, 0, 1)`.
#[inline(never)]
fn check_cast(f: &mut Function<'_>, c: &Conf, start: u32, i: InsnId, flat: bool) -> Result<()> {
    let Some(uhi) = c.uhi else { return Ok(()) };
    let origin = f.insn(i)?.origin;
    let x = f.operand(i, 0)?;
    if flat {
        // Without a branch (see `record_flat`), after the cast, whose
        // result gives the header address.
        let nxt = next_of(f, i)?;
        let (head, tail) = split_before(f, nxt)?;
        let mut em = Em { f, origin };
        let neg = em.bin(head, BinOp::Sub, Value::Const(0), x)?;
        let or = em.bin(head, BinOp::Or, x, neg)?;
        let nz = em.bin(head, BinOp::LShr, or, Value::Const(63))?;
        let hi = em.bin(head, BinOp::LShr, x, Value::Const(32))?;
        let d = em.bin(head, BinOp::Xor, hi, Value::Const(uhi))?;
        let dz = em.is_zero(head, d)?;
        let dn = em.bin(head, BinOp::Xor, dz, Value::Const(1))?;
        let v = em.bin(head, BinOp::And, nz, dn)?;
        em.record_flat(head, c, v, Value::Const(KIND_UPPER), pc_of(origin, start), x, Value::Insn(i))?;
        return em.br(head, tail);
    }
    let (head, tail) = split_before(f, i)?;
    let mut em = Em { f, origin };
    let hi = em.bin(head, BinOp::LShr, x, Value::Const(32))?;
    let nz = em.block()?;
    let cold = em.block()?;
    em.condbr(head, Cond::Eq, hi, Value::Const(uhi), tail, nz)?;
    em.condbr(nz, Cond::Eq, x, Value::Const(0), tail, cold)?;
    let done = em.record(cold, c, Value::Const(KIND_UPPER), pc_of(origin, start), x)?;
    em.finish(done, c, tail)
}

/// The instruction after `i` (a call is never a terminator).
fn next_of(f: &Function<'_>, i: InsnId) -> Result<InsnId> {
    f.next(i)?.ok_or(Error::internal("heap_asan: call at the end of a block"))
}

/// `alloc(n)` -> `alloc(round8(n) + 2*rz)`, size word, redzones.
#[inline(never)]
fn interpose_alloc(f: &mut Function<'_>, c: &Conf, call: InsnId) -> Result<()> {
    let Some((_, a)) = c.alloc else { return Ok(()) };
    let origin = f.insn(call)?.origin;
    let k = usize::from(a - 1);
    let n = f.operand(call, k)?;
    let rzb = c.rz / 8;
    // The request, in front of the call.
    let req = match n {
        Value::Const(v) => Value::Const((v.saturating_add(7) & !7).saturating_add(2 * c.rz)),
        _ => {
            let r7 = f.insert(At::Before(call), Op::Bin { op: BinOp::Add, w: Width::W64 }, &[n, Value::Const(7)])?;
            f.set_origin(r7, origin)?;
            let n8 = f.insert(At::Before(call), Op::Bin { op: BinOp::And, w: Width::W64 }, &[Value::Insn(r7), Value::Const(!7)])?;
            f.set_origin(n8, origin)?;
            let rq = f.insert(At::Before(call), Op::Bin { op: BinOp::Add, w: Width::W64 }, &[Value::Insn(n8), Value::Const(2 * c.rz)])?;
            f.set_origin(rq, origin)?;
            Value::Insn(rq)
        }
    };
    f.set_operand(call, k, req)?;
    let nxt = next_of(f, call)?;
    let (head, tail) = split_before(f, nxt)?;
    let mut em = Em { f, origin };
    let work = em.block()?;
    let wend = em.block()?;
    let res = em.f.insert_phi(tail, &[(Value::Const(0), head), (Value::Undef, wend)])?;
    em.f.set_origin(res, origin)?;
    em.f.replace_all_uses(call, Value::Insn(res))?;
    let cv = Value::Insn(call);
    em.condbr(head, Cond::Eq, cv, Value::Const(0), tail, work)?;
    let kp = em.cast(work, cv)?;
    em.store(work, Size::B8, kp, 0, n)?;
    let t = em.add(work, kp, -(c.ulo as i64))?;
    let s = em.shadow(work, t, c)?;
    let mut b = em.fill_const(work, s, 0, rzb, SH_REDZONE)?;
    match n {
        Value::Const(v) => {
            let g = (v.saturating_add(7) & !7) / 8;
            b = em.fill_const(b, s, rzb as i64, g, 0)?;
            b = em.fill_const(b, s, (rzb + g) as i64, rzb, SH_REDZONE)?;
        }
        _ => {
            let r7 = em.bin(b, BinOp::Add, n, Value::Const(7))?;
            let g = em.bin(b, BinOp::LShr, r7, Value::Const(3))?;
            let d = em.add(b, s, rzb as i64)?;
            b = em.fill_var(b, d, g, 0, VAR_CAP)?;
            let r = em.bin(b, BinOp::Add, d, g)?;
            b = em.fill_const(b, r, 0, rzb, SH_REDZONE)?;
        }
    }
    em.br(b, wend)?;
    let out = em.add(wend, cv, c.rz as i64)?;
    em.br(wend, tail)?;
    em.f.set_operand(res, 1, out)?;
    Ok(())
}

/// `free(p)`: checks, poisoning, quarantine.
#[inline(never)]
fn interpose_free(f: &mut Function<'_>, c: &Conf, start: u32, call: InsnId) -> Result<()> {
    let Some((_, a)) = c.free else { return Ok(()) };
    let origin = f.insn(call)?.origin;
    let Op::Call { callee, unknown_arity } = f.op(call)? else { return Err(Error::internal("heap_asan: free site")) };
    let k = usize::from(a - 1);
    let p = f.operand(call, k)?;
    let nargs = f.operand_count(call)?;
    let mut args = [Value::Undef; 5];
    for (j, slot) in args.iter_mut().enumerate().take(nargs.min(5)) {
        *slot = f.operand(call, j)?;
    }
    let (head, _) = split_before(f, call)?;
    let nxt = next_of(f, call)?;
    let (orig, tail) = split_before(f, nxt)?;
    let used = f.use_count(call)? > 0;
    let mut em = Em { f, origin };
    em.br(orig, tail)?;
    let chk = em.block()?;
    let ev = em.block()?;
    let cold = em.block()?;
    let mut ins: [(Value, BlockId); 4] = [(Value::Undef, head); 4];
    let mut ni = 0usize;
    em.condbr(head, Cond::Ne, p, Value::Const(0), chk, orig)?;
    let kp = em.cast(chk, p)?;
    let t = em.add(chk, kp, -(c.ulo as i64))?;
    let mut cur = chk;
    let invalid = Value::Const(KIND_INVALID_FREE);
    if let Some(lim) = c.lim {
        let nb = em.block()?;
        em.fail(cur, Cond::Uge, t, Value::Const(lim), nb, cold, invalid, &mut ins, &mut ni)?;
        cur = nb;
    }
    let s = em.shadow(cur, t, c)?;
    let sb = em.load(cur, Size::B1, s, 0)?;
    let c2 = em.block()?;
    em.fail(cur, Cond::Eq, sb, Value::Const(u64::from(SH_FREED)), c2, cold, Value::Const(KIND_DOUBLE_FREE), &mut ins, &mut ni)?;
    let c3 = em.block()?;
    em.fail(c2, Cond::Ne, sb, Value::Const(0), c3, cold, invalid, &mut ins, &mut ni)?;
    // The granule before an object is the last one of its left redzone.
    let before = em.load(c3, Size::B1, s, -1)?;
    let c4 = em.block()?;
    em.fail(c3, Cond::Ne, before, Value::Const(u64::from(SH_REDZONE)), c4, cold, invalid, &mut ins, &mut ni)?;
    // Poison the whole chunk.
    let rz16 = i16::try_from(c.rz).map_err(|_| Error::internal("heap_asan: rz"))?;
    let n = em.load(c4, Size::B8, kp, -rz16)?;
    let r7 = em.bin(c4, BinOp::Add, n, Value::Const(7))?;
    let g = em.bin(c4, BinOp::LShr, r7, Value::Const(3))?;
    let total = em.add(c4, g, (2 * (c.rz / 8)) as i64)?;
    let cs = em.add(c4, s, -((c.rz / 8) as i64))?;
    let b = em.fill_var(c4, cs, total, SH_FREED, FREE_CAP)?;
    let chunk = em.add(b, p, -(c.rz as i64))?;
    // The chunk to hand to the real free now, and the block without one.
    let (evicted, noev) = if c.q == 0 {
        em.br(b, ev)?;
        (chunk, None)
    } else {
        let noev = em.block()?;
        let j = if c.ncpu == 1 {
            Value::Const(0)
        } else {
            let cpu = em.val(b, Op::Call { callee: Callee::Helper(8), unknown_arity: false }, &[])?;
            if c.ncpu.is_power_of_two() {
                em.bin(b, BinOp::And, cpu, Value::Const(c.ncpu - 1))?
            } else {
                em.bin(b, BinOp::UMod, cpu, Value::Const(c.ncpu))?
            }
        };
        let h = em.header(b, c)?;
        let j8 = em.bin(b, BinOp::Shl, j, Value::Const(3))?;
        let cur_p = em.bin(b, BinOp::Add, h, j8)?;
        let idx = em.load(b, Size::B8, cur_p, HDR_CURSORS)?;
        let slot = if c.q.is_power_of_two() {
            em.bin(b, BinOp::And, idx, Value::Const(c.q - 1))?
        } else {
            em.bin(b, BinOp::UMod, idx, Value::Const(c.q))?
        };
        let jq = em.bin(b, BinOp::Mul, j, Value::Const(c.q))?;
        let e = em.bin(b, BinOp::Add, jq, slot)?;
        let e8 = em.bin(b, BinOp::Shl, e, Value::Const(3))?;
        let ring = em.bin(b, BinOp::Add, h, e8)?;
        let old = em.load(b, Size::B8, ring, HDR_RING)?;
        em.store(b, Size::B8, ring, HDR_RING, chunk)?;
        let idx1 = em.bin(b, BinOp::Add, idx, Value::Const(1))?;
        em.store(b, Size::B8, cur_p, HDR_CURSORS, idx1)?;
        em.condbr(b, Cond::Eq, old, Value::Const(0), noev, ev)?;
        em.br(noev, tail)?;
        (old, Some(noev))
    };
    // The real free of the evicted chunk.
    let mut eargs = args;
    if let Some(slot) = eargs.get_mut(k) {
        *slot = evicted;
    }
    let r = em.val(ev, Op::Call { callee, unknown_arity }, eargs.get(..nargs.min(5)).unwrap_or(&[]))?;
    em.br(ev, tail)?;
    // Violations.
    let kind = em.f.insert_phi(cold, ins.get(..ni).unwrap_or(&[]))?;
    em.f.set_origin(kind, origin)?;
    let done = em.record(cold, c, Value::Insn(kind), pc_of(origin, start), t)?;
    em.finish(done, c, tail)?;
    if used {
        // The free's own result: the real free's where it ran, else 0.
        let mut phi_in: [(Value, BlockId); 4] = [(Value::Undef, orig); 4];
        let mut m = 1usize;
        put(&mut phi_in, &mut m, r, ev)?;
        if let Some(nb) = noev {
            put(&mut phi_in, &mut m, Value::Const(0), nb)?;
        }
        if c.report {
            put(&mut phi_in, &mut m, Value::Const(0), done)?;
        }
        let res = em.f.insert_phi(tail, phi_in.get(..m).unwrap_or(&[]))?;
        em.f.set_origin(res, origin)?;
        em.f.replace_all_uses(call, Value::Insn(res))?;
        em.f.set_operand(res, 0, Value::Insn(call))?;
    }
    Ok(())
}

/// A successful `bpf_arena_alloc_pages(map, addr, cnt, ...)` unpoisons its pages.
#[inline(never)]
fn page_alloc(f: &mut Function<'_>, c: &Conf, call: InsnId) -> Result<()> {
    let origin = f.insn(call)?.origin;
    let cnt = f.operand(call, 2)?;
    let nxt = next_of(f, call)?;
    let (head, tail) = split_before(f, nxt)?;
    let mut em = Em { f, origin };
    let work = em.block()?;
    let cv = Value::Insn(call);
    em.condbr(head, Cond::Eq, cv, Value::Const(0), tail, work)?;
    let kp = em.cast(work, cv)?;
    let t = em.add(work, kp, -(c.ulo as i64))?;
    let s = em.shadow(work, t, c)?;
    let b = em.fill_pages(work, s, cnt, 0)?;
    em.br(b, tail)
}

/// `bpf_arena_free_pages(map, ptr, cnt)` poisons its pages first.
#[inline(never)]
fn page_free(f: &mut Function<'_>, c: &Conf, call: InsnId) -> Result<()> {
    let origin = f.insn(call)?.origin;
    let p = f.operand(call, 1)?;
    let cnt = f.operand(call, 2)?;
    let (head, tail) = split_before(f, call)?;
    let mut em = Em { f, origin };
    let work = em.block()?;
    em.condbr(head, Cond::Eq, p, Value::Const(0), tail, work)?;
    let kp = em.cast(work, p)?;
    let t0 = em.add(work, kp, -(c.ulo as i64))?;
    let t = em.bin(work, BinOp::And, t0, Value::Const(!4095))?;
    let mut cur = work;
    if let Some(lim) = c.lim {
        let nb = em.block()?;
        em.condbr(cur, Cond::Uge, t, Value::Const(lim), tail, nb)?;
        cur = nb;
    }
    let s = em.shadow(cur, t, c)?;
    let b = em.fill_pages(cur, s, cnt, SH_FREED)?;
    em.br(b, tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options() {
        let c = Conf::parse(Some("sh=0x1000,hdr=8192,ulo=0x40000000,lim=4096,uhi=0x1000,alloc=@10:1,free=@20:1,skip=@10,@20,rz=32,q=8,ncpu=4,mode=report,elide=0")).unwrap();
        assert_eq!(c.sh, 0x1000);
        assert_eq!(c.hdr, 8192);
        assert_eq!(c.ulo, 0x4000_0000);
        assert_eq!(c.lim, Some(4096));
        assert_eq!(c.uhi, Some(0x1000));
        assert_eq!(c.alloc, Some((10, 1)));
        assert_eq!(c.free, Some((20, 1)));
        assert_eq!((c.rz, c.q, c.ncpu, c.report, c.elide), (32, 8, 4, true, false));
        assert!(!c.null_check());
        let s = Some("sh=1,hdr=2,skip=@10,@20,rz=16");
        assert!(skipped(s, 10) && skipped(s, 20) && !skipped(s, 0) && !skipped(s, 16));
        for bad in [
            "",
            "sh=1",
            "hdr=1",
            "sh=1,hdr=2,rz=12",
            "sh=1,hdr=2,mode=x",
            "sh=1,hdr=2,alloc=@1:6",
            "sh=1,hdr=2,alloc=1:1",
            "sh=1,hdr=2,@5",
            "sh=1,hdr=2,ncpu=0",
            "sh=1,hdr=2,bogus=1",
            "sh=0x100000000,hdr=2",
        ] {
            assert!(Conf::parse(Some(bad)).is_err(), "{bad}");
        }
        let d = Conf::parse(Some("sh=1,hdr=2")).unwrap();
        assert_eq!((d.rz, d.q, d.ncpu, d.report, d.elide, d.lim, d.uhi, d.fd), (16, 64, 1, false, true, None, None, None));
        assert_eq!(Conf::parse(Some("sh=1,hdr=2,fd=7")).unwrap().fd, Some(7));
        assert!(d.null_check());
    }

    #[test]
    fn atomics_name_their_base() {
        // lock *(u64 *)(r3 - 8) += r2
        let raw = 0xdb | (3 << 8) | (2 << 12) | ((-8i16 as u16 as u64) << 16);
        let o = opaque_signature(raw).unwrap();
        assert_eq!(atomic_access(&o), Some((1, -8, 8, true)));
    }
}
