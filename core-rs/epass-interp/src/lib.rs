//! Reference eBPF interpreter: the semantic oracle for ePass tests.
//!
//! It shares no code with the compiler under test. Semantics follow RFC 9669
//! (BPF ISA) for ISA v1–v4: ALU32/ALU64 including sdiv/smod and movsx,
//! byte swaps, JMP/JMP32 including JSET and `gotol`, sign-extending loads,
//! atomics, LD_IMM64 pseudo sources, LD_ABS/IND, bpf-to-bpf calls, and a
//! deterministic model of common helpers.
//!
//! Callbacks (functions whose address the program takes with `ld_imm64` +
//! `BPF_PSEUDO_FUNC`) run when the helper or kfunc that receives them would
//! run them: synchronously for `bpf_loop`, `bpf_for_each_map_elem`,
//! `bpf_find_vma`, `bpf_user_ringbuf_drain` and the `less` function of
//! `bpf_rbtree_add_impl`; after the program returns, each in a frame of its
//! own, for `bpf_timer_set_callback` + `bpf_timer_start` and the work-queue
//! kfuncs; and on `bpf_throw` for the exception callback. Kfuncs have no
//! fixed ids, so a test names the ones it uses in [`Input::kfuncs`].
//!
//! An arena (`BPF_MAP_TYPE_ARENA`, [`Input::arena`]) is modelled as the
//! kernel implements it: `addr_space_cast`, arena globals (`ld_imm64` of a
//! map value of the arena map), accesses through kernel-form pointers (the
//! low 32 bits of the user address) and the page allocator kfuncs. Every
//! arena page is accessible (no fault on a page that was never allocated).
//!
//! A run returns r0 (or a fault), the final ctx and stack bytes, which stack
//! bytes were written, and a trace of observable helper effects (arguments of
//! known helpers, perf/ringbuf output, map updates). Two programs are
//! equivalent for a given input when all of these agree (see [`compare`]).

pub mod asm;

use std::collections::BTreeMap;
use std::fmt;

/// Stack bytes per frame.
pub const STACK_SIZE: u64 = 512;
/// Maximum call depth (main frame included).
pub const MAX_FRAMES: u64 = 8;

/// Base address of the program context.
pub const CTX_BASE: u64 = 0x1000_0000;
/// Top (exclusive) of the main frame; frame k has r10 = STACK_TOP - k*512.
pub const STACK_TOP: u64 = 0x7000_0000;
/// Base of the map-value address space.
pub const MAPVAL_BASE: u64 = 0x2000_0000;
/// Base of map handles (value of an `ld_imm64 map_fd`).
pub const MAP_HANDLE_BASE: u64 = 0x5000_0000_0000;
/// Base of symbolic BTF-id / function values.
pub const SYM_BASE: u64 = 0x6000_0000_0000;
/// Poison written into r1..r5 after every helper call.
pub const CLOBBER_BASE: u64 = 0xdead_0000_0000_0000;
/// Initial stack fill byte (so reads of unwritten stack are deterministic).
pub const STACK_FILL: u8 = 0xaa;

/// A decoded instruction slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub code: u8,
    pub dst: u8,
    pub src: u8,
    pub off: i16,
    pub imm: i32,
}

impl Insn {
    pub fn decode(raw: u64) -> Insn {
        Insn {
            code: raw as u8,
            dst: ((raw >> 8) & 0xf) as u8,
            src: ((raw >> 12) & 0xf) as u8,
            off: (raw >> 16) as u16 as i16,
            imm: (raw >> 32) as u32 as i32,
        }
    }

    pub fn encode(self) -> u64 {
        (self.code as u64)
            | (((self.dst & 0xf) | ((self.src & 0xf) << 4)) as u64) << 8
            | (self.off as u16 as u64) << 16
            | (self.imm as u32 as u64) << 32
    }
}

/// Map definition for the helper model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapDef {
    pub key_size: u32,
    pub value_size: u32,
}

impl Default for MapDef {
    fn default() -> Self {
        MapDef {
            key_size: 4,
            value_size: 64,
        }
    }
}

/// An arena map for one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArenaDef {
    /// The map's fd (or index) in `ld_imm64`: a map value of it is an arena
    /// global, `user_base + off`.
    pub fd: u32,
    /// Bytes, a multiple of 4096; `user_base`'s low half plus `size` must
    /// not cross 2^32.
    pub size: u64,
    /// User address of the arena (`user_vm_start`). A kernel-form pointer
    /// (`addr_space_cast(p, 0, 1)`) is its low 32 bits, and memory at those
    /// 32-bit addresses is the arena.
    pub user_base: u64,
    /// Initial bytes from offset 0 (the globals); the rest is zero.
    pub init: Vec<u8>,
    /// First offset the page allocator hands out (after the globals' pages).
    pub first_page: u64,
}

impl Default for ArenaDef {
    fn default() -> Self {
        ArenaDef { fd: 0, size: 1 << 20, user_base: ARENA_USER_BASE, init: Vec::new(), first_page: 4096 }
    }
}

/// Default user address of an arena: its kernel-form addresses
/// `0x8000_0000..` lie above every other region of the machine.
pub const ARENA_USER_BASE: u64 = 0x7f00_8000_0000;

/// Inputs to one run.
#[derive(Clone, Debug)]
pub struct Input {
    pub ctx: Vec<u8>,
    /// Packet bytes for LD_ABS/IND.
    pub packet: Vec<u8>,
    /// Map definitions by fd or index (as used in `ld_imm64` imm).
    pub maps: BTreeMap<u32, MapDef>,
    /// Map lookups of absent keys create a zero-filled entry (true) or
    /// return NULL (false).
    pub lookup_creates: bool,
    pub max_steps: u64,
    /// `may_goto` takes its jump on the execution that follows this many
    /// fall-throughs in the same function activation (the kernel keeps a
    /// per-frame counter that starts at a very large number).
    pub may_goto_limit: u64,
    /// Kfunc models by BTF id (the `imm` of a kfunc call). A call to a kfunc
    /// that is not listed faults with `Unimplemented`.
    pub kfuncs: BTreeMap<i32, Kfunc>,
    /// Slot of the exception callback (the kernel finds it through a BTF
    /// declaration tag; no instruction refers to it). `None`: `bpf_throw`
    /// returns its cookie, as the kernel's default callback does.
    pub exception_cb: Option<usize>,
    /// Samples that `bpf_user_ringbuf_drain` hands to its callback.
    pub user_ringbuf: Vec<Vec<u8>>,
    /// The program's arena, if it has one.
    pub arena: Option<ArenaDef>,
    /// Initial bytes of a map's direct value (`ld_imm64 map_value`), by fd
    /// or index; the rest is zero.
    pub map_init: BTreeMap<u32, Vec<u8>>,
    /// Data size of every ring buffer map. As the kernel, `bpf_ringbuf_reserve`
    /// returns NULL when the record (8-byte header plus the size, rounded up
    /// to 8) would put the map's producer more than `size - 1` bytes ahead
    /// of its consumer, which does not run during a program (a discarded
    /// record keeps its space). `None`: a reservation never fails.
    pub ringbuf_size: Option<u64>,
}

/// What a kfunc does, for the kfuncs the interpreter models.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kfunc {
    /// `bpf_throw(cookie)`: unwind every frame, run the exception callback.
    Throw,
    /// `bpf_obj_new_impl(type_id, meta)`: a zeroed object of `size` bytes.
    ObjNew { size: u32 },
    /// `bpf_obj_drop_impl(obj, meta)`.
    ObjDrop,
    /// `bpf_rbtree_add_impl(root, node, less, meta, off)`: insert into an
    /// (unbalanced) search tree, calling `less(node, parent)` at every level.
    RbtreeAdd,
    /// `bpf_rbtree_first(root)`: the leftmost node, or NULL.
    RbtreeFirst,
    /// `bpf_wq_init(wq, map, flags)`.
    WqInit,
    /// `bpf_wq_set_callback_impl(wq, cb, flags, aux)`.
    WqSetCallback,
    /// `bpf_wq_start(wq, flags)`: the callback runs after the program.
    WqStart,
    /// A plain kfunc of `n` arguments: records them as an event and returns
    /// a deterministic function of them.
    Args { n: u8 },
    /// `bpf_arena_alloc_pages(map, addr, cnt, node, flags)` on
    /// [`Input::arena`]: NULL for a fixed address (not modelled), flags,
    /// `cnt == 0` or too many pages; one page comes from the run freed last
    /// first (its lowest page first), else pages are handed out in order.
    ArenaAlloc,
    /// `bpf_arena_free_pages(map, ptr, cnt)`: the pages (up to the arena's
    /// end) are zeroed and become free.
    ArenaFree,
    /// `bpf_iter_num_new(it, start, end)`: as the kernel, `{cur, end}` in the
    /// 8-byte slot `it` (cur = start - 1), 0, or `-EINVAL` / `-E2BIG` with an
    /// empty iterator; the iterator is open from here until destroyed,
    /// whatever the result.
    IterNumNew,
    /// `bpf_iter_num_next(it)`: a pointer to the next value, or NULL.
    IterNumNext,
    /// `bpf_iter_num_destroy(it)`.
    IterNumDestroy,
}

impl Default for Input {
    fn default() -> Self {
        Input {
            ctx: vec![0; 256],
            packet: Vec::new(),
            maps: BTreeMap::new(),
            lookup_creates: true,
            max_steps: 1_000_000,
            may_goto_limit: 5,
            kfuncs: BTreeMap::new(),
            exception_cb: None,
            user_ringbuf: vec![
                (0..16u8).collect(),
                (0..16u8).map(|b| b.wrapping_mul(7).wrapping_add(3)).collect(),
                vec![0x5a; 16],
            ],
            arena: None,
            map_init: BTreeMap::new(),
            ringbuf_size: None,
        }
    }
}

/// Why a run stopped without reaching `exit` of the main frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    OutOfBounds { pc: usize, addr: u64, size: u64 },
    BadInsn { pc: usize, code: u8 },
    PcOutOfRange { pc: i64 },
    StackOverflow { pc: usize },
    Unimplemented { pc: usize, what: &'static str },
    StepLimit,
}

/// Final state of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Exit(u64),
    Fault(Fault),
}

/// One observable helper effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A known helper was called with these arguments.
    Call { id: i32, args: Vec<u64> },
    /// Bytes emitted by perf_event_output / ringbuf_output / ringbuf_submit.
    Output { id: i32, data: Vec<u8> },
    /// A map entry was written.
    MapUpdate { map: u64, key: Vec<u8>, value: Vec<u8> },
    MapDelete { map: u64, key: Vec<u8> },
}

#[derive(Clone, Debug)]
pub struct RunResult {
    pub outcome: Outcome,
    pub ctx: Vec<u8>,
    /// Main-frame stack, index 0 = address STACK_TOP-512.
    pub stack: Vec<u8>,
    pub stack_written: Vec<bool>,
    pub events: Vec<Event>,
    pub steps: u64,
    /// Callback invocations (synchronous, asynchronous and exception).
    pub callbacks: u64,
    /// Final bytes of the arena (empty without one).
    pub arena: Vec<u8>,
    /// Final direct-value bytes of every map the program addressed with
    /// `ld_imm64 map_value`, by fd or index.
    pub direct: BTreeMap<u32, Vec<u8>>,
    /// Addresses of the iterators still open when the run ended (the
    /// verifier rejects a program that can exit with one: "Unreleased
    /// reference").
    pub open_iters: Vec<u64>,
    /// Ring buffer records reserved and neither submitted nor discarded when
    /// the run ended (likewise "Unreleased reference").
    pub open_records: Vec<u64>,
}

impl RunResult {
    pub fn r0(&self) -> Option<u64> {
        match self.outcome {
            Outcome::Exit(v) => Some(v),
            Outcome::Fault(_) => None,
        }
    }
}

#[derive(Clone, Debug)]
struct MapEntry {
    addr: u64,
    value: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
struct MapState {
    entries: BTreeMap<Vec<u8>, MapEntry>,
    /// Backing store for direct-value access (`ld_imm64 map_value`).
    direct: Option<(u64, Vec<u8>)>,
}

struct Frame {
    ret_pc: usize,
    saved: [u64; 4],
    /// The caller's `may_goto` counter.
    saved_mg: u64,
    /// Set while this frame runs a callback: what to do when it returns.
    drv: Option<Driver>,
}

/// The helper or kfunc that runs a callback frame, and its progress.
#[derive(Clone, Debug)]
enum Driver {
    /// `bpf_loop`: `cb(idx, ctx)` until it returns non-zero or `n` calls;
    /// r0 = the number of calls.
    Loop { n: u64, idx: u64, cb: usize, ctx: u64 },
    /// `bpf_for_each_map_elem`: `cb(map, key, value, ctx)` per element
    /// until it returns 1; r0 = the number of elements visited.
    Each { map: u64, items: Vec<(u64, u64)>, idx: usize, cb: usize, ctx: u64 },
    /// `bpf_user_ringbuf_drain`: `cb(dynptr, ctx)` per sample until it
    /// returns 1; r0 = the number of samples drained.
    Drain { items: Vec<u64>, idx: usize, cb: usize, ctx: u64 },
    /// A single call whose result is ignored (`bpf_find_vma`); r0 = `ret`.
    Once { ret: u64 },
    /// `bpf_rbtree_add_impl` at `parent`: `less(node, parent)` picks the side.
    RbAdd { root: u64, node: u64, parent: u64, cb: usize },
    /// A timer or work-queue callback, run after the program returned.
    Async,
    /// The exception callback: its r0 is the program's result.
    Exception,
}

/// An armed timer or work queue whose callback runs after the program.
#[derive(Clone, Copy, Debug)]
struct Pending {
    cb: usize,
    /// Address of the `bpf_timer` / `bpf_wq` (inside a map value).
    obj: u64,
}

/// Timer or work-queue state, by the address of its `bpf_timer`/`bpf_wq`.
#[derive(Clone, Copy, Debug, Default)]
struct AsyncObj {
    map: u64,
    cb: Option<usize>,
}

/// Function values: `ld_imm64` with `BPF_PSEUDO_FUNC` yields
/// `FUNC_TAG | target slot`.
const FUNC_TAG: u64 = SYM_BASE | (1 << 40);

struct Machine<'a> {
    prog: &'a [Insn],
    input: &'a Input,
    regs: [u64; 11],
    ctx: Vec<u8>,
    stack: Vec<u8>,
    stack_written: Vec<bool>,
    maps: BTreeMap<u64, MapState>,
    /// Map-value regions: base address -> (map handle, key).
    regions: BTreeMap<u64, (u64, Option<Vec<u8>>)>,
    next_region: u64,
    ringbufs: BTreeMap<u64, Vec<u8>>,
    /// Ring buffer records not yet submitted or discarded, and the bytes
    /// reserved from each ring buffer map.
    records: std::collections::BTreeSet<u64>,
    ring_used: BTreeMap<u64, u64>,
    frames: Vec<Frame>,
    /// `may_goto` counter of the running frame.
    mg: u64,
    events: Vec<Event>,
    calls: u64,
    ktime: u64,
    prandom: u64,
    steps: u64,
    callbacks: u64,
    /// Open iterators (`bpf_iter_num_*` models), by address.
    iters: std::collections::BTreeSet<u64>,
    /// Timers and work queues, by object address.
    asyncs: BTreeMap<u64, AsyncObj>,
    pending: Vec<Pending>,
    /// Dynptrs handed to callbacks: dynptr address -> (data address, length).
    dynptrs: BTreeMap<u64, (u64, u64)>,
    /// Search trees of `bpf_rbtree_add_impl`: root -> top node.
    rb_roots: BTreeMap<u64, u64>,
    /// Node -> (left, right) children (0 = none).
    rb_nodes: BTreeMap<u64, (u64, u64)>,
    /// Arena bytes, the allocator's next page and its free pages.
    arena: Vec<u8>,
    arena_bump: u64,
    arena_free: Vec<u64>,
}

fn sx(v: u64, bits: u32) -> u64 {
    let shift = 64 - bits;
    (((v << shift) as i64) >> shift) as u64
}

fn zx(v: u64, bits: u32) -> u64 {
    if bits >= 64 {
        v
    } else {
        v & ((1u64 << bits) - 1)
    }
}

fn size_bytes(code: u8) -> u64 {
    match code & 0x18 {
        0x00 => 4,
        0x08 => 2,
        0x10 => 1,
        _ => 8,
    }
}

/// Number of arguments recorded for known helpers.
fn helper_argc(id: i32) -> Option<usize> {
    Some(match id {
        1 => 2,           // map_lookup_elem
        2 => 4,           // map_update_elem
        3 => 2,           // map_delete_elem
        4 | 112 | 113 => 3, // probe_read{,_user,_kernel}
        45 | 114 | 115 => 3, // probe_read_str variants
        5 => 0,           // ktime_get_ns
        6 => 2,           // trace_printk (fmt, size)
        7 => 0,           // get_prandom_u32
        8 => 0,           // get_smp_processor_id
        12 => 3,          // tail_call
        14 => 0,          // get_current_pid_tgid
        15 => 0,          // get_current_uid_gid
        16 => 2,          // get_current_comm
        25 => 5,          // perf_event_output
        130 => 4,         // ringbuf_output
        131 => 3,         // ringbuf_reserve
        132 | 133 => 2,   // ringbuf_submit / discard
        _ => return None,
    })
}

impl<'a> Machine<'a> {
    fn new(prog: &'a [Insn], input: &'a Input) -> Self {
        let stack_len = (STACK_SIZE * MAX_FRAMES) as usize;
        let mut regs = [0u64; 11];
        regs[1] = CTX_BASE;
        regs[10] = STACK_TOP;
        Machine {
            prog,
            input,
            regs,
            ctx: input.ctx.clone(),
            stack: vec![STACK_FILL; stack_len],
            stack_written: vec![false; stack_len],
            maps: BTreeMap::new(),
            regions: BTreeMap::new(),
            next_region: MAPVAL_BASE,
            ringbufs: BTreeMap::new(),
            records: std::collections::BTreeSet::new(),
            ring_used: BTreeMap::new(),
            frames: Vec::new(),
            mg: input.may_goto_limit,
            events: Vec::new(),
            calls: 0,
            ktime: 1_000_000,
            prandom: 0x1234_5678,
            steps: 0,
            callbacks: 0,
            iters: std::collections::BTreeSet::new(),
            asyncs: BTreeMap::new(),
            pending: Vec::new(),
            dynptrs: BTreeMap::new(),
            rb_roots: BTreeMap::new(),
            rb_nodes: BTreeMap::new(),
            arena: input.arena.as_ref().map_or(Vec::new(), |a| {
                let mut v = vec![0u8; a.size as usize];
                let n = a.init.len().min(v.len());
                v[..n].copy_from_slice(&a.init[..n]);
                v
            }),
            arena_bump: input.arena.as_ref().map_or(0, |a| a.first_page),
            arena_free: Vec::new(),
        }
    }

    /// Kernel-form address of arena offset 0.
    fn arena_kbase(&self) -> Option<u64> {
        self.input.arena.as_ref().map(|a| a.user_base & 0xffff_ffff)
    }

    fn map_def(&self, handle: u64) -> MapDef {
        let key = (handle.wrapping_sub(MAP_HANDLE_BASE)) as u32;
        self.input.maps.get(&key).copied().unwrap_or_default()
    }

    fn stack_base(&self) -> u64 {
        STACK_TOP - STACK_SIZE * MAX_FRAMES
    }

    /// Resolve an address range to (region kind, offset).
    fn locate(&self, addr: u64, size: u64) -> Option<Loc> {
        let end = addr.checked_add(size)?;
        if addr >= CTX_BASE && end <= CTX_BASE + self.ctx.len() as u64 {
            return Some(Loc::Ctx((addr - CTX_BASE) as usize));
        }
        if addr >= self.stack_base() && end <= STACK_TOP {
            return Some(Loc::Stack((addr - self.stack_base()) as usize));
        }
        if let Some(kb) = self.arena_kbase() {
            if addr >= kb && end <= kb + self.arena.len() as u64 {
                return Some(Loc::Arena((addr - kb) as usize));
            }
        }
        for base in [
            self.regions.range(..=addr).next_back().map(|(&b, _)| b),
            self.ringbufs.range(..=addr).next_back().map(|(&b, _)| b),
        ]
        .into_iter()
        .flatten()
        {
            let len = self.region_len(base)?;
            if end <= base + len {
                return Some(Loc::Region(base, (addr - base) as usize));
            }
        }
        None
    }

    fn region_len(&self, base: u64) -> Option<u64> {
        if let Some(rb) = self.ringbufs.get(&base) {
            return Some(rb.len() as u64);
        }
        let (map, key) = self.regions.get(&base)?;
        let st = self.maps.get(map)?;
        match key {
            Some(k) => st.entries.get(k).map(|e| e.value.len() as u64),
            None => st.direct.as_ref().map(|(_, v)| v.len() as u64),
        }
    }

    fn region_bytes_mut(&mut self, base: u64) -> Option<&mut Vec<u8>> {
        if self.ringbufs.contains_key(&base) {
            return self.ringbufs.get_mut(&base);
        }
        let (map, key) = self.regions.get(&base)?.clone();
        let st = self.maps.get_mut(&map)?;
        match key {
            Some(k) => st.entries.get_mut(&k).map(|e| &mut e.value),
            None => st.direct.as_mut().map(|(_, v)| v),
        }
    }

    fn read(&mut self, pc: usize, addr: u64, size: u64) -> Result<u64, Fault> {
        let mut buf = [0u8; 8];
        self.read_bytes(pc, addr, &mut buf[..size as usize])?;
        Ok(u64::from_le_bytes(buf))
    }

    fn read_bytes(&mut self, pc: usize, addr: u64, out: &mut [u8]) -> Result<(), Fault> {
        let size = out.len() as u64;
        let fault = Fault::OutOfBounds { pc, addr, size };
        if size == 0 {
            return Ok(());
        }
        match self.locate(addr, size).ok_or(fault.clone())? {
            Loc::Ctx(o) => out.copy_from_slice(&self.ctx[o..o + out.len()]),
            Loc::Stack(o) => out.copy_from_slice(&self.stack[o..o + out.len()]),
            Loc::Arena(o) => out.copy_from_slice(&self.arena[o..o + out.len()]),
            Loc::Region(base, o) => {
                let bytes = self.region_bytes_mut(base).ok_or(fault)?;
                out.copy_from_slice(&bytes[o..o + out.len()]);
            }
        }
        Ok(())
    }

    fn write_bytes(&mut self, pc: usize, addr: u64, data: &[u8]) -> Result<(), Fault> {
        let size = data.len() as u64;
        let fault = Fault::OutOfBounds { pc, addr, size };
        if size == 0 {
            return Ok(());
        }
        match self.locate(addr, size).ok_or(fault.clone())? {
            Loc::Ctx(o) => self.ctx[o..o + data.len()].copy_from_slice(data),
            Loc::Arena(o) => self.arena[o..o + data.len()].copy_from_slice(data),
            Loc::Stack(o) => {
                self.stack[o..o + data.len()].copy_from_slice(data);
                for w in &mut self.stack_written[o..o + data.len()] {
                    *w = true;
                }
            }
            Loc::Region(base, o) => {
                let bytes = self.region_bytes_mut(base).ok_or(fault)?;
                bytes[o..o + data.len()].copy_from_slice(data);
            }
        }
        Ok(())
    }

    fn write(&mut self, pc: usize, addr: u64, size: u64, v: u64) -> Result<(), Fault> {
        let bytes = v.to_le_bytes();
        self.write_bytes(pc, addr, &bytes[..size as usize])
    }

    fn new_region(&mut self, len: u64) -> u64 {
        let base = self.next_region;
        // Keep regions 64 KiB apart so overruns fault instead of aliasing.
        self.next_region += len.max(1).div_ceil(0x1_0000) * 0x1_0000 + 0x1_0000;
        base
    }

    fn map_lookup(&mut self, pc: usize, map: u64, key_ptr: u64, create: bool) -> Result<u64, Fault> {
        let def = self.map_def(map);
        let mut key = vec![0u8; def.key_size as usize];
        self.read_bytes(pc, key_ptr, &mut key)?;
        if let Some(e) = self.maps.get(&map).and_then(|s| s.entries.get(&key)) {
            return Ok(e.addr);
        }
        if !create {
            return Ok(0);
        }
        let addr = self.new_region(def.value_size as u64);
        self.regions.insert(addr, (map, Some(key.clone())));
        self.maps.entry(map).or_default().entries.insert(
            key,
            MapEntry {
                addr,
                value: vec![0; def.value_size as usize],
            },
        );
        Ok(addr)
    }

    fn map_direct(&mut self, map: u64, off: u32) -> u64 {
        let def = self.map_def(map);
        if let Some((base, _)) = self.maps.get(&map).and_then(|s| s.direct.as_ref()) {
            return base + off as u64;
        }
        let base = self.new_region(def.value_size as u64);
        self.regions.insert(base, (map, None));
        let mut v = vec![0; def.value_size as usize];
        let key = map.wrapping_sub(MAP_HANDLE_BASE) as u32;
        if let Some(init) = self.input.map_init.get(&key) {
            let n = init.len().min(v.len());
            v[..n].copy_from_slice(&init[..n]);
        }
        self.maps.entry(map).or_default().direct = Some((base, v));
        base + off as u64
    }

    /// Deterministic bytes standing in for kernel/user memory reads.
    fn foreign_bytes(src: u64, len: usize) -> Vec<u8> {
        (0..len as u64)
            .map(|i| {
                let x = src.wrapping_add(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                (x >> 56) as u8
            })
            .collect()
    }

    fn call_helper(&mut self, pc: usize, id: i32) -> Result<(), Fault> {
        let a = [self.regs[1], self.regs[2], self.regs[3], self.regs[4], self.regs[5]];
        if let Some(n) = helper_argc(id) {
            self.events.push(Event::Call {
                id,
                args: a[..n].to_vec(),
            });
        }
        let r0 = match id {
            1 => self.map_lookup(pc, a[0], a[1], self.input.lookup_creates)?,
            2 => {
                let def = self.map_def(a[0]);
                let mut key = vec![0u8; def.key_size as usize];
                let mut val = vec![0u8; def.value_size as usize];
                self.read_bytes(pc, a[1], &mut key)?;
                self.read_bytes(pc, a[2], &mut val)?;
                let addr = self.map_lookup(pc, a[0], a[1], true)?;
                let entry = self.region_bytes_mut(addr).ok_or(Fault::OutOfBounds {
                    pc,
                    addr,
                    size: 0,
                })?;
                entry.copy_from_slice(&val);
                self.events.push(Event::MapUpdate {
                    map: a[0],
                    key,
                    value: val,
                });
                0
            }
            3 => {
                let def = self.map_def(a[0]);
                let mut key = vec![0u8; def.key_size as usize];
                self.read_bytes(pc, a[1], &mut key)?;
                let existed = self
                    .maps
                    .get_mut(&a[0])
                    .and_then(|s| s.entries.remove(&key))
                    .is_some();
                self.events.push(Event::MapDelete { map: a[0], key });
                if existed { 0 } else { (-2i64) as u64 }
            }
            // A read of the first page (NULL) fails and clears the
            // destination, as the kernel's probe_read helpers do.
            4 | 112 | 113 | 45 | 114 | 115 if a[2] < 4096 => {
                let len = ((a[1] as u32) as usize).min(1 << 16);
                self.write_bytes(pc, a[0], &vec![0u8; len])?;
                (-14i64) as u64
            }
            4 | 112 | 113 | 45 | 114 | 115 => {
                let len = (a[1] as u32) as usize;
                let len = len.min(1 << 16);
                let mut data = Self::foreign_bytes(a[2], len);
                let is_str = matches!(id, 45 | 114 | 115);
                if is_str && len > 0 {
                    // Terminate at a deterministic position.
                    let n = (a[2] % (len as u64)) as usize;
                    data[n] = 0;
                    data.truncate(n + 1);
                }
                self.write_bytes(pc, a[0], &data)?;
                if is_str { data.len() as u64 } else { 0 }
            }
            5 => {
                self.ktime += 1000;
                self.ktime
            }
            6 => 0,
            7 => {
                self.prandom = self.prandom.wrapping_mul(6364136223846793005).wrapping_add(1);
                self.prandom >> 32
            }
            8 => 0,
            12 => (-2i64) as u64, // tail_call: modeled as always failing
            14 => 0x0000_1234_0000_5678,
            15 => 0x0000_03e8_0000_03e8,
            16 => {
                let len = (a[1] as u32 as usize).min(64);
                let mut name = b"epass-test".to_vec();
                name.resize(len, 0);
                if let Some(last) = name.last_mut() {
                    *last = 0;
                }
                self.write_bytes(pc, a[0], &name)?;
                0
            }
            25 => {
                let len = (a[4] as u32 as usize).min(1 << 16);
                let mut data = vec![0u8; len];
                self.read_bytes(pc, a[3], &mut data)?;
                self.events.push(Event::Output { id, data });
                0
            }
            130 => {
                let len = (a[2] as u32 as usize).min(1 << 16);
                let mut data = vec![0u8; len];
                self.read_bytes(pc, a[1], &mut data)?;
                self.events.push(Event::Output { id, data });
                0
            }
            131 => {
                let len = (a[1] as u32 as u64).min(1 << 16);
                let used = self.ring_used.get(&a[0]).copied().unwrap_or(0);
                let need = (len + 8).div_ceil(8) * 8;
                if self.input.ringbuf_size.is_some_and(|size| used + need > size.saturating_sub(1)) {
                    0
                } else {
                    self.ring_used.insert(a[0], used + need);
                    let base = self.new_region(len);
                    self.ringbufs.insert(base, vec![0; len as usize]);
                    self.records.insert(base);
                    base
                }
            }
            132 | 133 => {
                self.records.remove(&a[0]);
                if let Some(data) = self.ringbufs.remove(&a[0]) {
                    if id == 132 {
                        self.events.push(Event::Output { id, data });
                    }
                }
                0
            }
            // bpf_timer_init(timer, map, flags)
            169 => {
                self.asyncs.insert(a[0], AsyncObj { map: a[1], cb: None });
                0
            }
            // bpf_timer_set_callback(timer, cb)
            170 => match self.asyncs.get_mut(&a[0]) {
                Some(t) if a[1] & !0xffff_ffff == FUNC_TAG => {
                    t.cb = Some((a[1] & 0xffff_ffff) as usize);
                    0
                }
                _ => (-22i64) as u64,
            },
            // bpf_timer_start(timer, nsecs, flags)
            171 => match self.asyncs.get(&a[0]).and_then(|t| t.cb) {
                Some(cb) => {
                    self.pending.push(Pending { cb, obj: a[0] });
                    0
                }
                None => (-22i64) as u64,
            },
            // bpf_timer_cancel(timer)
            172 => {
                self.pending.retain(|p| p.obj != a[0]);
                0
            }
            // bpf_dynptr_read(dst, len, src, offset, flags)
            201 => {
                let (len, off) = (a[1] as u32 as u64, a[3] as u32 as u64);
                match self.dynptrs.get(&a[2]).copied() {
                    Some((data, size)) if a[4] == 0 && off.checked_add(len).is_some_and(|e| e <= size) => {
                        let mut buf = vec![0u8; len as usize];
                        self.read_bytes(pc, data + off, &mut buf)?;
                        self.write_bytes(pc, a[0], &buf)?;
                        0
                    }
                    Some(_) => (-7i64) as u64,
                    None => (-22i64) as u64,
                }
            }
            // bpf_dynptr_data(ptr, offset, len): NULL for the read-only
            // dynptrs of bpf_user_ringbuf_drain, the only ones modeled.
            203 => 0,
            _ => {
                // Unknown helper: a deterministic function of its id.
                (id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 16
            }
        };
        self.calls += 1;
        self.regs[0] = r0;
        for r in 1..=5 {
            self.regs[r] = CLOBBER_BASE | (self.calls << 8) | r as u64;
        }
        Ok(())
    }

    /// Enter a new frame (a bpf-to-bpf call or a callback).
    fn push_frame(&mut self, pc: usize, ret_pc: usize, drv: Option<Driver>) -> Result<(), Fault> {
        if self.frames.len() as u64 + 1 >= MAX_FRAMES {
            return Err(Fault::StackOverflow { pc });
        }
        self.frames.push(Frame {
            ret_pc,
            saved: [self.regs[6], self.regs[7], self.regs[8], self.regs[9]],
            saved_mg: self.mg,
            drv,
        });
        self.regs[10] = STACK_TOP - STACK_SIZE * self.frames.len() as u64;
        self.mg = self.input.may_goto_limit;
        Ok(())
    }

    /// Clobber r1..r5 and set r0, as after a helper call.
    fn helper_return(&mut self, r0: u64) {
        self.calls += 1;
        self.regs[0] = r0;
        for r in 1..=5 {
            self.regs[r] = CLOBBER_BASE | (self.calls << 8) | r as u64;
        }
    }

    /// The slot a function value points to.
    fn func_target(&self, pc: usize, v: u64) -> Result<usize, Fault> {
        if v & !0xffff_ffff != FUNC_TAG {
            return Err(Fault::Unimplemented { pc, what: "callback is not a function" });
        }
        Ok((v & 0xffff_ffff) as usize)
    }

    /// Run `cb(args...)` in a new frame driven by `drv`; the helper that
    /// called it continues at `ret_pc` when the driver is done.
    fn invoke(&mut self, pc: usize, ret_pc: usize, cb: usize, args: &[u64], drv: Driver) -> Result<Step, Fault> {
        self.push_frame(pc, ret_pc, Some(drv))?;
        self.callbacks += 1;
        self.calls += 1;
        for r in 1..=5 {
            self.regs[r] = args.get(r - 1).copied().unwrap_or(CLOBBER_BASE | (self.calls << 8) | r as u64);
        }
        Ok(Step::Jump(cb as i64))
    }

    /// Re-enter the callback of a running driver (the previous call returned).
    fn reinvoke(&mut self, f: Frame, cb: usize, args: &[u64], drv: Driver) -> Result<Step, Fault> {
        self.frames.push(Frame { drv: Some(drv), ..f });
        self.regs[10] = STACK_TOP - STACK_SIZE * self.frames.len() as u64;
        self.mg = self.input.may_goto_limit;
        self.callbacks += 1;
        self.calls += 1;
        for r in 1..=5 {
            self.regs[r] = args.get(r - 1).copied().unwrap_or(CLOBBER_BASE | (self.calls << 8) | r as u64);
        }
        Ok(Step::Jump(cb as i64))
    }

    /// Back in the caller of the helper: restore r6..r9 and r10, r0 = `ret`.
    fn finish(&mut self, f: Frame, ret: u64) -> Result<Step, Fault> {
        self.regs[6..10].copy_from_slice(&f.saved);
        self.regs[10] = STACK_TOP - STACK_SIZE * self.frames.len() as u64;
        self.mg = f.saved_mg;
        self.helper_return(ret);
        Ok(Step::Jump(f.ret_pc as i64))
    }

    /// A callback frame returned with r0: continue its driver.
    fn callback_returned(&mut self, f: Frame, drv: Driver) -> Result<Step, Fault> {
        let r = self.regs[0];
        match drv {
            Driver::Loop { n, idx, cb, ctx } => {
                let idx = idx + 1;
                if r == 0 && idx < n {
                    return self.reinvoke(f, cb, &[idx, ctx], Driver::Loop { n, idx, cb, ctx });
                }
                self.finish(f, idx)
            }
            Driver::Each { map, items, idx, cb, ctx } => {
                let idx = idx + 1;
                if r == 0 && idx < items.len() {
                    let (k, v) = items[idx];
                    return self.reinvoke(f, cb, &[map, k, v, ctx], Driver::Each { map, items, idx, cb, ctx });
                }
                self.finish(f, idx as u64)
            }
            Driver::Drain { items, idx, cb, ctx } => {
                let idx = idx + 1;
                if r == 0 && idx < items.len() {
                    let d = items[idx];
                    return self.reinvoke(f, cb, &[d, ctx], Driver::Drain { items, idx, cb, ctx });
                }
                self.finish(f, idx as u64)
            }
            Driver::Once { ret } => self.finish(f, ret),
            Driver::RbAdd { root, node, parent, cb } => {
                let (l, rr) = self.rb_nodes.get(&parent).copied().unwrap_or((0, 0));
                let left = r & 0xff != 0;
                let child = if left { l } else { rr };
                if child == 0 {
                    if let Some(e) = self.rb_nodes.get_mut(&parent) {
                        if left {
                            e.0 = node;
                        } else {
                            e.1 = node;
                        }
                    }
                    self.rb_nodes.insert(node, (0, 0));
                    return self.finish(f, 0);
                }
                self.reinvoke(f, cb, &[node, child], Driver::RbAdd { root, node, parent: child, cb })
            }
            Driver::Async => Ok(Step::AsyncDone(r)),
            Driver::Exception => Ok(Step::Exit(r)),
        }
    }

    /// Bytes in a fresh region of their own (read-write).
    fn alloc(&mut self, bytes: Vec<u8>) -> u64 {
        let base = self.new_region(bytes.len() as u64);
        self.ringbufs.insert(base, bytes);
        base
    }

    /// `bpf_loop(nr_loops, callback_fn, callback_ctx, flags)`: the callback
    /// runs as `cb(index, ctx)` until it returns non-zero; r0 is the number
    /// of iterations performed.
    fn bpf_loop(&mut self, pc: usize) -> Result<Step, Fault> {
        let (n, cb, ctx, flags) = (self.regs[1] as u32 as u64, self.regs[2], self.regs[3], self.regs[4]);
        let early = if flags != 0 {
            Some((-22i64) as u64)
        } else if n > 0x80_0000 {
            Some((-7i64) as u64)
        } else if n == 0 {
            Some(0)
        } else {
            None
        };
        if let Some(r0) = early {
            self.helper_return(r0);
            return Ok(Step::Next);
        }
        let cb = self.func_target(pc, cb)?;
        self.invoke(pc, pc + 1, cb, &[0, ctx], Driver::Loop { n, idx: 0, cb, ctx })
    }

    /// `bpf_for_each_map_elem(map, callback_fn, callback_ctx, flags)`:
    /// `cb(map, &key, &value, ctx)` for every element in key order.
    fn for_each_map_elem(&mut self, pc: usize) -> Result<Step, Fault> {
        let (map, cb, ctx, flags) = (self.regs[1], self.regs[2], self.regs[3], self.regs[4]);
        if flags != 0 {
            self.helper_return((-22i64) as u64);
            return Ok(Step::Next);
        }
        let cb = self.func_target(pc, cb)?;
        let entries: Vec<(Vec<u8>, u64)> = self
            .maps
            .get(&map)
            .map(|st| st.entries.iter().map(|(k, e)| (k.clone(), e.addr)).collect())
            .unwrap_or_default();
        if entries.is_empty() {
            self.helper_return(0);
            return Ok(Step::Next);
        }
        let mut items = Vec::new();
        for (k, v) in entries {
            let ka = self.alloc(k);
            items.push((ka, v));
        }
        let (k, v) = items[0];
        self.invoke(pc, pc + 1, cb, &[map, k, v, ctx], Driver::Each { map, items, idx: 0, cb, ctx })
    }

    /// `bpf_find_vma(task, addr, callback_fn, callback_ctx, flags)`: a VMA
    /// is "found" for every non-zero address; `cb(task, vma, ctx)` runs once.
    fn find_vma(&mut self, pc: usize) -> Result<Step, Fault> {
        let (task, addr, cb, ctx, flags) = (self.regs[1], self.regs[2], self.regs[3], self.regs[4], self.regs[5]);
        if flags != 0 {
            self.helper_return((-22i64) as u64);
            return Ok(Step::Next);
        }
        let cb = self.func_target(pc, cb)?;
        if addr == 0 {
            self.helper_return((-2i64) as u64);
            return Ok(Step::Next);
        }
        let vma = self.alloc(Self::foreign_bytes(addr, 256));
        self.invoke(pc, pc + 1, cb, &[task, vma, ctx], Driver::Once { ret: 0 })
    }

    /// `bpf_user_ringbuf_drain(map, callback_fn, ctx, flags)`: `cb(dynptr,
    /// ctx)` per sample of [`Input::user_ringbuf`].
    fn user_ringbuf_drain(&mut self, pc: usize) -> Result<Step, Fault> {
        let (cb, ctx, flags) = (self.regs[2], self.regs[3], self.regs[4]);
        if flags != 0 {
            self.helper_return((-22i64) as u64);
            return Ok(Step::Next);
        }
        let cb = self.func_target(pc, cb)?;
        let mut items = Vec::new();
        for sample in self.input.user_ringbuf.clone() {
            let len = sample.len() as u64;
            let data = self.alloc(sample);
            let d = self.alloc(vec![0; 16]);
            self.dynptrs.insert(d, (data, len));
            items.push(d);
        }
        if items.is_empty() {
            self.helper_return(0);
            return Ok(Step::Next);
        }
        let d = items[0];
        self.invoke(pc, pc + 1, cb, &[d, ctx], Driver::Drain { items, idx: 0, cb, ctx })
    }

    fn arena_alloc(&mut self, addr: u64, cnt: u64, flags: u64) -> u64 {
        let Some(a) = self.input.arena.as_ref() else { return 0 };
        let (size, user) = (a.size, a.user_base);
        if addr != 0 || flags != 0 || cnt == 0 || cnt > size / 4096 {
            return 0;
        }
        if cnt == 1 {
            if let Some(off) = self.arena_free.pop() {
                return user + off;
            }
        }
        let n = cnt * 4096;
        if self.arena_bump + n > size {
            return 0;
        }
        let off = self.arena_bump;
        self.arena_bump += n;
        user + off
    }

    fn arena_free_pages(&mut self, ptr: u64, cnt: u64) {
        let Some(kb) = self.arena_kbase() else { return };
        if ptr == 0 {
            return;
        }
        let mut off = (ptr as u32).wrapping_sub(kb as u32) as u64 & !4095;
        let mut pages = Vec::new();
        for _ in 0..cnt {
            if off + 4096 > self.arena.len() as u64 {
                break;
            }
            self.arena[off as usize..off as usize + 4096].fill(0);
            pages.push(off);
            off += 4096;
        }
        // The first page of the run is the next one handed out.
        self.arena_free.extend(pages.iter().rev());
    }

    /// A kfunc call (`call` with `BPF_PSEUDO_KFUNC_CALL`), by its model.
    fn kfunc(&mut self, pc: usize, btf_id: i32) -> Result<Step, Fault> {
        let a = [self.regs[1], self.regs[2], self.regs[3], self.regs[4], self.regs[5]];
        let Some(&k) = self.input.kfuncs.get(&btf_id) else {
            return Err(Fault::Unimplemented { pc, what: "kfunc call" });
        };
        let r0 = match k {
            Kfunc::Throw => {
                // Unwind every frame; the exception callback runs in a
                // frame of its own and its result is the program's.
                self.frames.clear();
                self.regs[10] = STACK_TOP;
                return match self.input.exception_cb {
                    Some(cb) => self.invoke(pc, 0, cb, &[a[0]], Driver::Exception),
                    None => Ok(Step::Exit(a[0])),
                };
            }
            Kfunc::ObjNew { size } => self.alloc(vec![0; size as usize]),
            Kfunc::ObjDrop => 0,
            Kfunc::RbtreeAdd => {
                let (root, node, less) = (a[0], a[1], a[2]);
                let cb = self.func_target(pc, less)?;
                match self.rb_roots.get(&root).copied() {
                    None => {
                        self.rb_roots.insert(root, node);
                        self.rb_nodes.insert(node, (0, 0));
                        0
                    }
                    Some(top) => {
                        return self.invoke(pc, pc + 1, cb, &[node, top], Driver::RbAdd { root, node, parent: top, cb });
                    }
                }
            }
            Kfunc::RbtreeFirst => {
                let mut n = self.rb_roots.get(&a[0]).copied().unwrap_or(0);
                while let Some(&(l, _)) = self.rb_nodes.get(&n) {
                    if l == 0 {
                        break;
                    }
                    n = l;
                }
                n
            }
            Kfunc::WqInit => {
                self.asyncs.insert(a[0], AsyncObj { map: a[1], cb: None });
                0
            }
            Kfunc::WqSetCallback => {
                let cb = self.func_target(pc, a[1])?;
                match self.asyncs.get_mut(&a[0]) {
                    Some(w) => {
                        w.cb = Some(cb);
                        0
                    }
                    None => (-22i64) as u64,
                }
            }
            Kfunc::Args { n } => {
                let args = a[..(n as usize).min(5)].to_vec();
                let r = args.iter().fold(0x9e37_79b9u64, |h, &x| h.rotate_left(13) ^ x);
                self.events.push(Event::Call { id: btf_id, args });
                r
            }
            Kfunc::ArenaAlloc => self.arena_alloc(a[1], a[2] as u32 as u64, a[4]),
            Kfunc::ArenaFree => {
                self.arena_free_pages(a[1], a[2] as u32 as u64);
                0
            }
            Kfunc::IterNumNew => {
                if !self.iters.insert(a[0]) {
                    return Err(Fault::Unimplemented { pc, what: "bpf_iter_num_new on an open iterator" });
                }
                let (start, end) = (a[1] as i32, a[2] as i32);
                let (cur, end, r) = if start > end {
                    (0, 0, -22i64)
                } else if i64::from(end) - i64::from(start) > (1 << 23) {
                    (0, 0, -7)
                } else {
                    (start.wrapping_sub(1), end, 0)
                };
                self.write(pc, a[0], 4, cur as u32 as u64)?;
                self.write(pc, a[0] + 4, 4, end as u32 as u64)?;
                r as u64
            }
            Kfunc::IterNumNext => {
                if !self.iters.contains(&a[0]) {
                    return Err(Fault::Unimplemented { pc, what: "bpf_iter_num_next on an iterator that is not open" });
                }
                let cur = self.read(pc, a[0], 4)? as u32 as i32;
                let end = self.read(pc, a[0] + 4, 4)? as u32 as i32;
                if i64::from(cur) + 1 >= i64::from(end) {
                    self.write(pc, a[0], 8, 0)?;
                    0
                } else {
                    self.write(pc, a[0], 4, cur.wrapping_add(1) as u32 as u64)?;
                    a[0]
                }
            }
            Kfunc::IterNumDestroy => {
                if !self.iters.remove(&a[0]) {
                    return Err(Fault::Unimplemented { pc, what: "bpf_iter_num_destroy on an iterator that is not open" });
                }
                self.write(pc, a[0], 8, 0)?;
                0
            }
            Kfunc::WqStart => match self.asyncs.get(&a[0]).and_then(|w| w.cb) {
                Some(cb) => {
                    self.pending.push(Pending { cb, obj: a[0] });
                    0
                }
                None => (-22i64) as u64,
            },
        };
        self.helper_return(r0);
        Ok(Step::Next)
    }

    /// Start the next armed timer / work-queue callback after the program
    /// returned: `cb(map, &key, &value)` of the map element that holds the
    /// timer, in frame 1 (the main frame's bytes stay as the program left
    /// them).
    fn start_async(&mut self) -> Option<Result<Step, Fault>> {
        if self.pending.is_empty() {
            return None;
        }
        let p = self.pending.remove(0);
        let map = self.asyncs.get(&p.obj).map_or(0, |o| o.map);
        let base = self.regions.range(..=p.obj).next_back().map(|(&b, (_, k))| (b, k.clone()));
        let (key, value) = match base {
            Some((b, Some(k))) => (self.alloc(k), b),
            Some((b, None)) => (self.alloc(vec![0; 4]), b),
            None => (0, 0),
        };
        self.frames.clear();
        self.regs[10] = STACK_TOP;
        Some(self.invoke(0, 0, p.cb, &[map, key, value], Driver::Async))
    }

    fn run(&mut self) -> Outcome {
        let mut pc: i64 = 0;
        // r0 of the program once it returned; then the armed asynchronous
        // callbacks run, one after the other (at most 16).
        let mut result: Option<u64> = None;
        let mut async_runs = 0;
        loop {
            if self.steps >= self.input.max_steps {
                return Outcome::Fault(Fault::StepLimit);
            }
            self.steps += 1;
            if pc < 0 || pc as usize >= self.prog.len() {
                return Outcome::Fault(Fault::PcOutOfRange { pc });
            }
            let upc = pc as usize;
            let i = self.prog[upc];
            match self.step(upc, i) {
                Ok(Step::Next) => pc += 1,
                Ok(Step::Skip2) => pc += 2,
                Ok(Step::Jump(t)) => pc = t,
                Ok(Step::Exit(v)) | Ok(Step::AsyncDone(v)) => {
                    let r = *result.get_or_insert(v);
                    if async_runs >= 16 {
                        return Outcome::Exit(r);
                    }
                    match self.start_async() {
                        None => return Outcome::Exit(r),
                        Some(Ok(Step::Jump(t))) => {
                            async_runs += 1;
                            pc = t;
                        }
                        Some(Ok(_)) => return Outcome::Fault(Fault::Unimplemented { pc: upc, what: "async start" }),
                        Some(Err(f)) => return Outcome::Fault(f),
                    }
                }
                Err(f) => return Outcome::Fault(f),
            }
        }
    }

    fn step(&mut self, pc: usize, i: Insn) -> Result<Step, Fault> {
        let class = i.code & 7;
        let dst = i.dst as usize;
        let src = i.src as usize;
        if dst > 10 || src > 10 {
            return Err(Fault::BadInsn { pc, code: i.code });
        }
        match class {
            0x04 | 0x07 => self.alu(pc, i, class == 0x07).map(|_| Step::Next),
            0x05 | 0x06 => self.jmp(pc, i, class == 0x05),
            0x00 => {
                // LD: IMM64, ABS, IND
                match i.code {
                    0x18 => {
                        let hi = self
                            .prog
                            .get(pc + 1)
                            .ok_or(Fault::BadInsn { pc, code: i.code })?;
                        let lo = i.imm as u32 as u64;
                        let hi32 = hi.imm as u32 as u64;
                        self.regs[dst] = match i.src {
                            0 => lo | (hi32 << 32),
                            1 | 5 => MAP_HANDLE_BASE + lo,
                            2 | 6 => match self.input.arena.as_ref() {
                                Some(a) if a.fd as u64 == lo => a.user_base.wrapping_add(hi32),
                                _ => self.map_direct(MAP_HANDLE_BASE + lo, hi32 as u32),
                            },
                            3 => SYM_BASE | lo,
                            4 => FUNC_TAG | ((pc as i64 + i.imm as i64 + 1) as u64 & 0xffff_ffff),
                            _ => return Err(Fault::BadInsn { pc, code: i.code }),
                        };
                        Ok(Step::Skip2)
                    }
                    0x20 | 0x28 | 0x30 | 0x40 | 0x48 | 0x50 => {
                        let size = size_bytes(i.code) as usize;
                        let off = if i.code & 0xe0 == 0x40 {
                            (self.regs[src] as u32 as i64).wrapping_add(i.imm as i64)
                        } else {
                            i.imm as i64
                        };
                        let v = if off < 0 || off as usize + size > self.input.packet.len() {
                            None
                        } else {
                            let b = &self.input.packet[off as usize..off as usize + size];
                            let mut x = 0u64;
                            for &byte in b {
                                x = (x << 8) | byte as u64;
                            }
                            Some(x)
                        };
                        match v {
                            // Out-of-range packet access terminates with 0.
                            None => Ok(Step::Exit(0)),
                            Some(x) => {
                                self.regs[0] = x;
                                self.calls += 1;
                                for r in 1..=5 {
                                    self.regs[r] = CLOBBER_BASE | (self.calls << 8) | r as u64;
                                }
                                Ok(Step::Next)
                            }
                        }
                    }
                    _ => Err(Fault::BadInsn { pc, code: i.code }),
                }
            }
            0x01 => {
                let size = size_bytes(i.code);
                let addr = self.regs[src].wrapping_add(i.off as i64 as u64);
                let v = self.read(pc, addr, size)?;
                self.regs[dst] = match i.code & 0xe0 {
                    0x60 => v,
                    0x80 if size < 8 => sx(v, (size * 8) as u32),
                    _ => return Err(Fault::BadInsn { pc, code: i.code }),
                };
                Ok(Step::Next)
            }
            0x02 => {
                if i.code & 0xe0 != 0x60 {
                    return Err(Fault::BadInsn { pc, code: i.code });
                }
                let size = size_bytes(i.code);
                let addr = self.regs[dst].wrapping_add(i.off as i64 as u64);
                self.write(pc, addr, size, i.imm as i64 as u64)?;
                Ok(Step::Next)
            }
            0x03 => {
                let size = size_bytes(i.code);
                let addr = self.regs[dst].wrapping_add(i.off as i64 as u64);
                match i.code & 0xe0 {
                    0x60 => {
                        self.write(pc, addr, size, self.regs[src])?;
                        Ok(Step::Next)
                    }
                    0xc0 if size == 4 || size == 8 => {
                        self.atomic(pc, i, addr, size)?;
                        Ok(Step::Next)
                    }
                    _ => Err(Fault::BadInsn { pc, code: i.code }),
                }
            }
            _ => Err(Fault::BadInsn { pc, code: i.code }),
        }
    }

    fn atomic(&mut self, pc: usize, i: Insn, addr: u64, size: u64) -> Result<(), Fault> {
        let bits = (size * 8) as u32;
        let old = self.read(pc, addr, size)?;
        let s = zx(self.regs[i.src as usize], bits);
        let op = i.imm;
        let fetch = op & 0x01 != 0;
        let new = match op & !0x01 {
            0x00 => Some(old.wrapping_add(s)),
            0x40 => Some(old | s),
            0x50 => Some(old & s),
            0xa0 => Some(old ^ s),
            0xe0 if fetch => Some(s),
            0xf0 if fetch => {
                let expected = zx(self.regs[0], bits);
                self.regs[0] = old;
                if old == expected { Some(s) } else { None }
            }
            _ => return Err(Fault::BadInsn { pc, code: i.code }),
        };
        if let Some(n) = new {
            self.write(pc, addr, size, zx(n, bits))?;
        }
        if fetch && op & !0x01 != 0xf0 {
            self.regs[i.src as usize] = old;
        }
        Ok(())
    }

    fn alu(&mut self, pc: usize, i: Insn, is64: bool) -> Result<(), Fault> {
        let dst = i.dst as usize;
        let op = i.code & 0xf0;
        let use_reg = i.code & 0x08 != 0;
        let bits: u32 = if is64 { 64 } else { 32 };
        let a = zx(self.regs[dst], bits);
        let b_raw = if use_reg {
            self.regs[i.src as usize]
        } else {
            i.imm as i64 as u64
        };
        let b = zx(b_raw, bits);
        let signed = i.off == 1;
        let sa = sx(a, bits) as i64;
        let sb = sx(b, bits) as i64;
        let res: u64 = match op {
            0x00 => a.wrapping_add(b),
            0x10 => a.wrapping_sub(b),
            0x20 => a.wrapping_mul(b),
            0x30 => {
                if b == 0 {
                    0
                } else if signed {
                    if bits == 32 {
                        (sa as i32).wrapping_div(sb as i32) as i64 as u64
                    } else {
                        sa.wrapping_div(sb) as u64
                    }
                } else {
                    a / b
                }
            }
            0x90 => {
                if b == 0 {
                    a
                } else if signed {
                    if bits == 32 {
                        (sa as i32).wrapping_rem(sb as i32) as i64 as u64
                    } else {
                        sa.wrapping_rem(sb) as u64
                    }
                } else {
                    a % b
                }
            }
            0x40 => a | b,
            0x50 => a & b,
            0xa0 => a ^ b,
            0x60 => a.wrapping_shl((b & (bits as u64 - 1)) as u32),
            0x70 => a.wrapping_shr((b & (bits as u64 - 1)) as u32),
            0xc0 => (sa.wrapping_shr((b & (bits as u64 - 1)) as u32)) as u64,
            0x80 => (sa.wrapping_neg()) as u64,
            0xb0 if is64 && use_reg && i.off == 1 && (i.imm == 1 || i.imm == 1 << 16) => {
                // addr_space_cast: to the kernel form (as 1 -> 0) keeps the
                // low 32 bits; to the user form (as 0 -> 1) puts the arena's
                // upper half back on a non-NULL pointer.
                let lo = zx(self.regs[i.src as usize], 32);
                let hi = self.input.arena.as_ref().map_or(0, |a| a.user_base & !0xffff_ffff);
                self.regs[dst] = if i.imm == 1 || lo == 0 { lo } else { hi | lo };
                return Ok(());
            }
            0xb0 => {
                if use_reg && i.off != 0 {
                    let from = i.off as u32;
                    if !matches!(from, 8 | 16 | 32) || (from == 32 && !is64) {
                        return Err(Fault::BadInsn { pc, code: i.code });
                    }
                    sx(self.regs[i.src as usize], from)
                } else {
                    b
                }
            }
            0xd0 => {
                let width = i.imm as u32;
                if !matches!(width, 16 | 32 | 64) {
                    return Err(Fault::BadInsn { pc, code: i.code });
                }
                let v = zx(self.regs[dst], width);
                let swap = if is64 { true } else { i.code & 0x08 != 0 };
                let out = if swap {
                    match width {
                        16 => (v as u16).swap_bytes() as u64,
                        32 => (v as u32).swap_bytes() as u64,
                        _ => v.swap_bytes(),
                    }
                } else {
                    v
                };
                self.regs[dst] = out;
                return Ok(());
            }
            _ => return Err(Fault::BadInsn { pc, code: i.code }),
        };
        if (op == 0x30 || op == 0x90) && i.off != 0 && i.off != 1 {
            return Err(Fault::BadInsn { pc, code: i.code });
        }
        self.regs[dst] = zx(res, bits);
        Ok(())
    }

    fn jmp(&mut self, pc: usize, i: Insn, is64: bool) -> Result<Step, Fault> {
        let op = i.code & 0xf0;
        let target = |off: i64| Step::Jump(pc as i64 + off + 1);
        match op {
            0x00 => {
                return Ok(if is64 {
                    target(i.off as i64)
                } else {
                    target(i.imm as i64)
                });
            }
            0x80 => {
                return match i.src {
                    0 if i.imm == 181 => self.bpf_loop(pc),
                    0 if i.imm == 164 => self.for_each_map_elem(pc),
                    0 if i.imm == 180 => self.find_vma(pc),
                    0 if i.imm == 209 => self.user_ringbuf_drain(pc),
                    0 => {
                        self.call_helper(pc, i.imm)?;
                        Ok(Step::Next)
                    }
                    1 => {
                        self.push_frame(pc, pc + 1, None)?;
                        Ok(target(i.imm as i64))
                    }
                    2 => self.kfunc(pc, i.imm),
                    _ => Err(Fault::BadInsn { pc, code: i.code }),
                };
            }
            0x90 => {
                return match self.frames.pop() {
                    None => Ok(Step::Exit(self.regs[0])),
                    Some(mut f) => {
                        if let Some(drv) = f.drv.take() {
                            return self.callback_returned(f, drv);
                        }
                        self.regs[6..10].copy_from_slice(&f.saved);
                        self.regs[10] = STACK_TOP - STACK_SIZE * self.frames.len() as u64;
                        self.mg = f.saved_mg;
                        for (r, reg) in (1u64..).zip(&mut self.regs[1..=5]) {
                            *reg = CLOBBER_BASE | (0xff << 8) | r;
                        }
                        Ok(Step::Jump(f.ret_pc as i64))
                    }
                };
            }
            0xe0 => {
                // may_goto: jump once the frame's budget is spent.
                if !is64 || i.src != 0 || i.dst != 0 || i.imm != 0 {
                    return Err(Fault::BadInsn { pc, code: i.code });
                }
                if self.mg == 0 {
                    return Ok(target(i.off as i64));
                }
                self.mg -= 1;
                return Ok(Step::Next);
            }
            _ => {}
        }
        let bits = if is64 { 64 } else { 32 };
        let a = zx(self.regs[i.dst as usize], bits);
        let b = zx(
            if i.code & 0x08 != 0 {
                self.regs[i.src as usize]
            } else {
                i.imm as i64 as u64
            },
            bits,
        );
        let (sa, sb) = (sx(a, bits) as i64, sx(b, bits) as i64);
        let taken = match op {
            0x10 => a == b,
            0x20 => a > b,
            0x30 => a >= b,
            0x40 => a & b != 0,
            0x50 => a != b,
            0x60 => sa > sb,
            0x70 => sa >= sb,
            0xa0 => a < b,
            0xb0 => a <= b,
            0xc0 => sa < sb,
            0xd0 => sa <= sb,
            _ => return Err(Fault::BadInsn { pc, code: i.code }),
        };
        Ok(if taken { target(i.off as i64) } else { Step::Next })
    }
}

enum Loc {
    Ctx(usize),
    Stack(usize),
    Arena(usize),
    Region(u64, usize),
}

enum Step {
    Next,
    Skip2,
    Jump(i64),
    /// The program returned (or the exception callback did).
    Exit(u64),
    /// An asynchronous callback returned.
    AsyncDone(u64),
}

/// Run a program (one `u64` per instruction slot) on `input`.
pub fn run(prog: &[u64], input: &Input) -> RunResult {
    let insns: Vec<Insn> = prog.iter().map(|&r| Insn::decode(r)).collect();
    let mut m = Machine::new(&insns, input);
    let outcome = m.run();
    let main_lo = (STACK_SIZE * (MAX_FRAMES - 1)) as usize;
    let direct = m
        .maps
        .iter()
        .filter_map(|(&h, st)| st.direct.as_ref().map(|(_, v)| (h.wrapping_sub(MAP_HANDLE_BASE) as u32, v.clone())))
        .collect();
    RunResult {
        outcome,
        ctx: m.ctx,
        stack: m.stack[main_lo..].to_vec(),
        stack_written: m.stack_written[main_lo..].to_vec(),
        events: m.events,
        steps: m.steps,
        callbacks: m.callbacks,
        arena: m.arena,
        direct,
        open_iters: m.iters.iter().copied().collect(),
        open_records: m.records.iter().copied().collect(),
    }
}

/// A difference between two runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mismatch(pub String);

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Compare an original run with a rewritten run.
///
/// Equal outcomes (r0, or "both faulted"), equal ctx bytes, equal helper
/// events, and equal bytes at every main-frame stack address the original
/// wrote. Addresses only the rewritten program wrote (its spill slots) are
/// allowed to differ.
pub fn compare(orig: &RunResult, new: &RunResult) -> Result<(), Mismatch> {
    compare_observable(orig, new)?;
    for (i, (&w, (&a, &b))) in orig
        .stack_written
        .iter()
        .zip(orig.stack.iter().zip(&new.stack))
        .enumerate()
    {
        if w && a != b {
            let off = i as i64 - STACK_SIZE as i64;
            return Err(Mismatch(format!("stack byte r10{off:+} differs: {a:#x} vs {b:#x}")));
        }
    }
    Ok(())
}

/// Like [`compare`] without the stack-byte check: r0 (or both faulted), ctx
/// bytes and helper events. For passes that delete dead stack traffic
/// (`stack_promote`), after which codegen reuses the freed frame bytes.
pub fn compare_observable(orig: &RunResult, new: &RunResult) -> Result<(), Mismatch> {
    match (&orig.outcome, &new.outcome) {
        (Outcome::Exit(a), Outcome::Exit(b)) if a != b => {
            return Err(Mismatch(format!("r0 differs: original {a:#x}, rewritten {b:#x}")));
        }
        (Outcome::Exit(_), Outcome::Fault(f)) => {
            return Err(Mismatch(format!("rewritten program faulted: {f:?}")));
        }
        (Outcome::Fault(f), Outcome::Exit(_)) => {
            return Err(Mismatch(format!("original faulted ({f:?}) but rewritten exited")));
        }
        _ => {}
    }
    if orig.ctx != new.ctx {
        return Err(Mismatch("ctx bytes differ".into()));
    }
    if orig.events != new.events {
        let n = orig
            .events
            .iter()
            .zip(&new.events)
            .position(|(a, b)| a != b)
            .unwrap_or(orig.events.len().min(new.events.len()));
        return Err(Mismatch(format!(
            "helper events differ at #{n}: original {:?}, rewritten {:?}",
            orig.events.get(n),
            new.events.get(n)
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

/// Register reads the verifier would reject as uninitialized ("R%d
/// !read_ok"): a must-initialized dataflow over the bytecode, starting
/// from {r1, r10}. Calls define r0 and leave r1-r5 uninitialized; helper
/// arguments are not checked (their arity is per-helper). Returns
/// `(pc, register)` pairs, sorted.
pub fn uninit_reads(prog: &[u64]) -> Vec<(usize, u8)> {
    let n = prog.len();
    let insns: Vec<Insn> = prog.iter().map(|&r| Insn::decode(r)).collect();
    // (uses, defs, kills) as register masks, and successors.
    let effect = |pc: usize| -> (u16, u16, u16, Vec<usize>) {
        let i = insns[pc];
        let bit = |r: u8| 1u16 << r;
        let class = i.code & 7;
        let op = i.code & 0xf0;
        let x = i.code & 0x08 != 0;
        let next = vec![pc + 1];
        match class {
            0x04 | 0x07 => {
                let mut u = 0;
                if op != 0xb0 {
                    u |= bit(i.dst);
                }
                if x && op != 0x80 && op != 0xd0 {
                    u |= bit(i.src);
                }
                (u, bit(i.dst), 0, next)
            }
            0x01 => (bit(i.src), bit(i.dst), 0, next),
            0x02 => (bit(i.dst), 0, 0, next),
            0x03 => {
                let mut u = bit(i.dst) | bit(i.src);
                let mut d = 0;
                if i.code & 0xe0 == 0xc0 {
                    if i.imm == 0xf1 || i.imm == 0xf0 {
                        u |= 1;
                        d |= 1;
                    } else if i.imm & 1 != 0 {
                        d |= bit(i.src);
                    }
                }
                (u, d, 0, next)
            }
            0x00 if i.code == 0x18 => (0, bit(i.dst), 0, vec![pc + 2]),
            0x00 => {
                let u = bit(6) | if i.code & 0xe0 == 0x40 { bit(i.src) } else { 0 };
                (u, 1, 0x3e, next)
            }
            _ => match op {
                0x00 if class == 0x06 => (0, 0, 0, vec![(pc as i64 + 1 + i.imm as i64) as usize]),
                0x00 => (0, 0, 0, vec![(pc as i64 + 1 + i.off as i64) as usize]),
                0x80 => (0, 1, 0x3e, next),
                0x90 => (1, 0, 0, vec![]),
                0xe0 => (0, 0, 0, vec![pc + 1, (pc as i64 + 1 + i.off as i64) as usize]),
                _ => {
                    let u = bit(i.dst) | if x { bit(i.src) } else { 0 };
                    (u, 0, 0, vec![pc + 1, (pc as i64 + 1 + i.off as i64) as usize])
                }
            },
        }
    };
    let all = 0x7ffu16;
    let mut init_in = vec![all; n];
    let mut seen = vec![false; n];
    if n == 0 {
        return Vec::new();
    }
    init_in[0] = (1 << 1) | (1 << 10);
    seen[0] = true;
    let mut work = vec![0usize];
    // Subprograms (bpf-to-bpf call targets, function references) are entered
    // with r1..r5 as some caller set them: assume all five are set, so that
    // only reads of registers no caller can have provided (r6..r9) count.
    let mut pc = 0usize;
    while pc < n {
        let i = insns[pc];
        let target = if (i.code == 0x18 && i.src == 4) || (i.code == 0x85 && i.src == 1) {
            Some(pc as i64 + i.imm as i64 + 1)
        } else {
            None
        };
        if let Some(t) = target {
            if t > 0 && (t as usize) < n && !seen[t as usize] {
                init_in[t as usize] = 0b11_1110 | (1 << 10);
                seen[t as usize] = true;
                work.push(t as usize);
            }
        }
        pc += if i.code == 0x18 { 2 } else { 1 };
    }
    while let Some(pc) = work.pop() {
        let (_, d, k, succ) = effect(pc);
        let out = (init_in[pc] & !k) | d;
        for s in succ {
            if s < n {
                let new = if seen[s] { init_in[s] & out } else { out };
                if !seen[s] || new != init_in[s] {
                    seen[s] = true;
                    init_in[s] = new;
                    work.push(s);
                }
            }
        }
    }
    let mut bad = Vec::new();
    for pc in 0..n {
        if !seen[pc] {
            continue;
        }
        let (u, ..) = effect(pc);
        for r in 0..11u8 {
            if u & (1 << r) != 0 && init_in[pc] & (1 << r) == 0 {
                bad.push((pc, r));
            }
        }
    }
    bad
}
