//! From a parsed verifier failure to repair directives.
//!
//! The planner keeps, per *site* (original bytecode index and failure family),
//! a ladder of repairs from the cheapest and most faithful to the most
//! invasive. Each time the verifier still rejects the same site after a
//! directive was applied, the ladder advances:
//!
//! | failure family | ladder |
//! |---|---|
//! | pointer plus variable offset out of the object (`unbounded memory access`, `max value is outside`, `min value is negative`) | `remat` (zero cost, exact) then `clamp` compare+branch (exact guard) |
//! | helper memory argument: pointer with variable offset plus variable size | `remat`, then `clamp ... narrow` (**narrowing**) |
//! | helper size argument without a bound | `clamp size` |
//! | missing NULL check (`invalid mem access 'map_value_or_null'`) | `clamp nonnull` (guarded) |
//! | `BPF program is too large`, `infinite loop`, `back-edge` | `loop_counter(limit)`, limit halved on each retry (**narrowing**) |
//!
//! The planner never decides that a program is safe; it only proposes. Every
//! candidate is verified by the kernel.

use std::collections::HashMap;

use crate::vlog::{ErrClass, Parsed, RegState, RegType};

/// Accumulated directives, rendered as a popt string.
#[derive(Clone, Debug, Default)]
pub struct Directives {
    pub remat: Vec<String>,
    pub clamp: Vec<String>,
    pub loop_limit: Option<u64>,
}

impl Directives {
    /// `remat(..),clamp(..),loop_counter(N)`.
    pub fn popt(&self) -> String {
        let mut v = Vec::new();
        if !self.remat.is_empty() {
            v.push(format!("remat({})", self.remat.join(";")));
        }
        if !self.clamp.is_empty() {
            v.push(format!("clamp({})", self.clamp.join(";")));
        }
        if let Some(n) = self.loop_limit {
            v.push(format!("loop_counter({n})"));
        }
        v.join(",")
    }

    pub fn is_empty(&self) -> bool {
        self.remat.is_empty() && self.clamp.is_empty() && self.loop_limit.is_none()
    }
}

/// Failure family used as the ladder key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Family {
    Oracle,
    PtrOffset,
    HelperMem,
    HelperSize,
    Null,
}

/// Ranges the newer kernel (the oracle) holds for a scalar register before an instruction of the *original*
/// program, as read from its level-2 verifier log (union over every state printed at that instruction).
/// Text format, one entry per line: `AT REG UMIN UMAX SMIN SMAX`.
#[derive(Clone, Debug, Default)]
pub struct Ranges {
    m: HashMap<(u32, u8), (u64, u64, i64, i64)>,
}

impl Ranges {
    pub fn parse(text: &str) -> Ranges {
        let mut m = HashMap::new();
        for l in text.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() != 6 {
                continue;
            }
            if let (Ok(at), Ok(reg), Ok(a), Ok(b), Ok(c), Ok(d)) = (f[0].parse(), f[1].parse(), f[2].parse(), f[3].parse(), f[4].parse(), f[5].parse()) {
                m.insert((at, reg), (a, b, c, d));
            }
        }
        Ranges { m }
    }
    pub fn load(path: &str) -> Result<Ranges, String> {
        std::fs::read_to_string(path).map(|t| Ranges::parse(&t)).map_err(|e| format!("{path}: {e}"))
    }
    pub fn get(&self, at: u32, reg: u8) -> Option<(u64, u64, i64, i64)> {
        self.m.get(&(at, reg)).copied()
    }
    pub fn len(&self) -> usize {
        self.m.len()
    }
    pub fn is_empty(&self) -> bool {
        self.m.is_empty()
    }
}

/// What the planner may consult besides the failure: the original program and, optionally, the oracle's ranges.
#[derive(Clone, Copy, Debug)]
pub struct PlanCtx<'a> {
    pub orig: &'a [epass_core::bpf::BpfInsn],
    pub ranges: Option<&'a Ranges>,
    /// The functions of `orig` and how they are entered ([`CallGraph::of`]).
    pub calls: &'a CallGraph,
}

/// The functions of a program and, for each, through how many call paths it
/// is entered from the main function: every bpf-to-bpf call and every
/// function reference (a callback a helper runs) is one edge, and paths
/// multiply along chains. A guard in a function entered through more than one
/// path runs for every caller, while its bound comes from the verifier state
/// of the one that failed: another caller may pass an object of a different
/// size, or a register the bound does not hold for.
#[derive(Clone, Debug, Default)]
pub struct CallGraph {
    /// First slot of every function, ascending (`starts[0] == 0`).
    pub starts: Vec<u32>,
    /// Call paths from the main function into each function (1 for main,
    /// saturating).
    pub paths: Vec<u64>,
}

impl CallGraph {
    /// Functions are the entry and the targets of `call` (`src_reg` 1) and of
    /// `ld_imm64` with `BPF_PSEUDO_FUNC` (`src_reg` 4). A function only BTF
    /// knows (an exception callback) is not found and stays part of the
    /// function before it, as the repair loop compiles it.
    pub fn of(orig: &[epass_core::bpf::BpfInsn]) -> CallGraph {
        let mut edges: Vec<(u32, u32)> = Vec::new();
        let mut pc = 0usize;
        while let Some(i) = orig.get(pc) {
            let is_ld = i.code == 0x18;
            if (i.code == 0x85 && i.src == 1) || (is_ld && i.src == 4) {
                let t = pc as i64 + i64::from(i.imm) + 1;
                if let Ok(t) = u32::try_from(t) {
                    if (t as usize) < orig.len() {
                        edges.push((pc as u32, t));
                    }
                }
            }
            pc += if is_ld { 2 } else { 1 };
        }
        let mut starts: Vec<u32> = std::iter::once(0).chain(edges.iter().map(|e| e.1)).collect();
        starts.sort_unstable();
        starts.dedup();
        let g = CallGraph { starts, paths: Vec::new() };
        let n = g.starts.len();
        let fe: Vec<(usize, usize)> = edges.iter().map(|&(at, t)| (g.function_of(at), g.function_of(t))).collect();
        let mut paths = vec![0u64; n];
        if let Some(p) = paths.first_mut() {
            *p = 1;
        }
        // The verifier refuses recursion, so the graph is acyclic and n rounds settle it.
        for _ in 0..n {
            let mut next = vec![0u64; n];
            if let Some(p) = next.first_mut() {
                *p = 1;
            }
            for &(from, to) in &fe {
                if to != 0 {
                    next[to] = next[to].saturating_add(paths[from]);
                }
            }
            if next == paths {
                break;
            }
            paths = next;
        }
        CallGraph { paths, ..g }
    }

    /// Index of the function that contains slot `at`.
    pub fn function_of(&self, at: u32) -> usize {
        self.starts.partition_point(|&s| s <= at).saturating_sub(1)
    }

    /// Call paths into the function that contains slot `at` (1 for a program
    /// without subprograms).
    pub fn paths_to(&self, at: u32) -> u64 {
        self.paths.get(self.function_of(at)).copied().unwrap_or(1)
    }
}

#[derive(Debug, Default)]
pub struct PlanState {
    step: HashMap<(u32, Family), u32>,
    /// Loop limit last tried.
    last_limit: Option<u64>,
}

#[derive(Clone, Debug)]
pub enum Plan {
    /// Directives were added; recompile and reload. `narrowing`: the repair
    /// can change a valid execution (see the table above). `bound_at`: the
    /// original index whose verifier state gave a guard its bound (`None` for
    /// repairs that do not take a bound from one state).
    Apply { what: String, narrowing: bool, bound_at: Option<u32> },
    /// No repair is available.
    GiveUp(String),
}

/// Registers whose number is an argument of a helper call: operand index.
fn call_operand(reg: u8) -> usize {
    reg.saturating_sub(1) as usize
}

/// Memory-access bytes left for the variable part of a map-value pointer
/// register: `value_size - fixed offset - insn offset - access size`.
fn ptr_room(st: &RegState, insn_off: i64, size: i64) -> Option<u64> {
    // The pass subtracts the constants it finds in the IR (`ptr += const` of the pointer chain) from the bound it is
    // given. 7.2.8 folds those constants into the variable range (`off` stays 0), kernels up to 6.12 print them as `off=`.
    // `off` is therefore NOT subtracted here. Subtracting it as well counted the constant twice on 6.x and made
    // the guard too tight by that constant (the 7.2.8 certificate caught it: valid indices 96..99 of `map_val_accepted`
    // trapped). A base pointer whose own offset is not in the chain now gives a bound that is too loose, which the old
    // kernel's verifier rejects (fail safe) instead of a guard that fires on valid executions.
    let vs = i64::from(st.value_size?);
    let room = vs - insn_off - size;
    u64::try_from(room).ok()
}

/// Plan one repair for `parsed`. `origin` is the failing instruction's index
/// in the original program (the driver maps it back through the compile's
/// origin table), `n_insns` the original program length.
pub fn plan(parsed: &Parsed, origin: Option<u32>, n_insns: usize, ps: &mut PlanState, d: &mut Directives) -> Plan {
    use ErrClass as E;
    let at = origin.unwrap_or(0);
    let is_call = parsed.fail_text.as_deref().is_some_and(|t| t.starts_with("call "));
    let mem = parsed.mem_op();
    // Which register the message is about.
    let class_reg = match &parsed.class {
        E::UnboundedPtrOffset { reg } | E::MaxOutside { reg } | E::MinOutside { reg } | E::MinNegative { reg } | E::UnboundedSize { reg } | E::ZeroSizedRead { reg } => Some(*reg),
        E::MapValueAccess { .. } => mem.map(|m| m.base),
        _ => None,
    };
    let range_class = matches!(
        parsed.class,
        E::UnboundedPtrOffset { .. } | E::MaxOutside { .. } | E::MinOutside { .. } | E::MinNegative { .. } | E::UnboundedSize { .. } | E::ZeroSizedRead { .. } | E::MapValueAccess { .. }
    );
    if range_class {
        let Some(reg) = class_reg else {
            return Plan::GiveUp("range failure without a register".into());
        };
        let Some(st) = parsed.regs.get(&reg) else {
            return Plan::GiveUp(format!("no register state for R{reg} (need log level 2)"));
        };
        if is_call {
            // The register is either the buffer pointer (variable offset) or
            // the size argument.
            return if st.ty == RegType::Scalar {
                plan_helper_size(parsed, at, reg, ps, d)
            } else {
                plan_helper_mem(parsed, at, reg, ps, d)
            };
        }
        return plan_ptr_access(parsed, at, reg, ps, d);
    }
    match &parsed.class {
        E::NullDeref { .. } => {
            if mem.is_none() {
                return Plan::GiveUp("null dereference outside a load/store".into());
            }
            let step = ps.step.entry((at, Family::Null)).or_insert(0);
            let s = *step;
            *step += 1;
            if s > 0 {
                return Plan::GiveUp("null guard did not satisfy the verifier".into());
            }
            d.clamp.push(format!("nonnull:{at}:0"));
            Plan::Apply { what: format!("clamp nonnull at {at}"), narrowing: false, bound_at: None }
        }
        E::TooLarge { .. } | E::InfiniteLoop { .. } | E::BackEdge { .. } | E::TooComplex => {
            let n = n_insns.max(1) as u64;
            let next = match ps.last_limit {
                None => (1_000_000 / (4 * n)).clamp(2, 100_000),
                Some(l) if l > 2 => l / 2,
                Some(_) => return Plan::GiveUp("loop counter limit exhausted".into()),
            };
            ps.last_limit = Some(next);
            d.loop_limit = Some(next);
            Plan::Apply { what: format!("loop_counter({next}) (total back-edge budget)"), narrowing: true, bound_at: None }
        }
        E::StackUninitRead { .. } | E::StackVarOffset { .. } => Plan::GiveUp("stack read outside the frame, outside the object, or with an unbounded offset: no repair (zeroing uninitialised bytes is not implemented and not needed for privileged loaders on 7.2.8)".into()),
        E::UninitReg { .. } => Plan::GiveUp("register read before write: the program is invalid".into()),
        E::PtrArith { text, .. } if text.contains("unbounded") || text.contains("negative") => plan_ptr_math(parsed, at, ps, d),
        E::ScalarDeref { .. } | E::PtrArith { .. } => Plan::GiveUp("pointer type confusion: not a range problem".into()),
        E::PktAccess { .. } => Plan::GiveUp("packet access needs a data_end compare (not implemented)".into()),
        E::CtxAccess => Plan::GiveUp("invalid context access".into()),
        E::BadHelperArg { .. } => Plan::GiveUp("helper argument type error".into()),
        E::StackBounds | E::CombinedStack => Plan::GiveUp("stack frame limits".into()),
        _ => Plan::GiveUp(format!("unhandled verifier message: {:?}", parsed.msgs.last())),
    }
}

fn plan_ptr_access(parsed: &Parsed, at: u32, reg: u8, ps: &mut PlanState, d: &mut Directives) -> Plan {
    let Some(st) = parsed.regs.get(&reg) else {
        return Plan::GiveUp("no register state".into());
    };
    if !st.ty.is_map_value() && st.ty != RegType::Mem {
        return Plan::GiveUp(format!("R{reg} is {:?}; only map-value/mem pointers are handled", st.ty));
    }
    let Some(m) = parsed.mem_op().filter(|m| m.base == reg) else {
        return Plan::GiveUp("failing instruction is not a load/store through the register".into());
    };
    // `loose` is the room of the whole object (`ptr_room` never subtracts `off=`; the pass subtracts the constants
    // of the pointer chain it sees), `tight` the room after the fixed offset (the second rung).
    let Some(tight) = st.value_size.and_then(|vs| u64::try_from(i64::from(vs) - st.off - m.off - i64::from(m.size)).ok()) else {
        return Plan::GiveUp("access is outside the object even with a zero offset".into());
    };
    let loose = ptr_room(st, m.off, i64::from(m.size)).unwrap_or(tight);
    // The guard bounds the sum of the scalar terms of the pointer expression (the pass subtracts the
    // constants it sees in the IR). The verifier's fixed offset `off=` may be such a term (a loop
    // variable that happens to be a known constant on the failing path: 6.12 logs show it, 7.2.8 logs
    // of the same failure often do not) or the offset of the base pointer itself. Subtracting it
    // in the first case narrows the program (`maskings1_full`: 1022 instead of 1023, which fires on a
    // legal input). So the first guard uses the room of the whole object, and only if the verifier
    // still rejects the site, the room left after the base offset.
    let step = ps.step.entry((at, Family::PtrOffset)).or_insert(0);
    let s = *step;
    *step += 1;
    let mut push_clamp = |room: u64| {
        d.clamp.retain(|c| !c.starts_with(&format!("ptr:{at}:0:")));
        d.clamp.push(format!("ptr:{at}:0:{room}"));
    };
    match s {
        0 => {
            d.remat.push(format!("{at}:0"));
            Plan::Apply { what: format!("remat at {at} operand 0 (pointer R{reg})"), narrowing: false, bound_at: None }
        }
        1 => {
            push_clamp(loose);
            Plan::Apply { what: format!("clamp ptr at {at}: variable offset <= {loose}"), narrowing: false, bound_at: Some(at) }
        }
        2 if loose != tight => {
            // the verifier still rejects: part of its fixed offset belongs to the base pointer
            push_clamp(tight);
            Plan::Apply { what: format!("clamp ptr at {at}: variable offset <= {tight} (room after the base offset)"), narrowing: false, bound_at: Some(at) }
        }
        _ => Plan::GiveUp("clamp did not satisfy the verifier at this site".into()),
    }
}

fn plan_helper_mem(parsed: &Parsed, at: u32, reg: u8, ps: &mut PlanState, d: &mut Directives) -> Plan {
    let Some(st) = parsed.regs.get(&reg) else {
        return Plan::GiveUp("no register state".into());
    };
    if !st.ty.is_map_value() && st.ty != RegType::Mem {
        return Plan::GiveUp(format!("R{reg} is {:?}; only map-value/mem pointers are handled", st.ty));
    }
    let size_reg = reg + 1;
    let Some(room) = ptr_room(st, 0, 0) else {
        return Plan::GiveUp("pointer is already outside the object".into());
    };
    let step = ps.step.entry((at, Family::HelperMem)).or_insert(0);
    let s = *step;
    *step += 1;
    match s {
        0 => {
            d.remat.push(format!("{at}:{}", call_operand(reg)));
            d.remat.push(format!("{at}:{}", call_operand(size_reg)));
            Plan::Apply { what: format!("remat at {at} operands R{reg}, R{size_reg}"), narrowing: false, bound_at: None }
        }
        1 => {
            d.clamp.push(format!("narrow:{at}:{}:{}:{room}", call_operand(reg), call_operand(size_reg)));
            Plan::Apply {
                what: format!("clamp narrow at {at}: offset and size each get half of the {room}-byte object (non-relational verifier)"),
                narrowing: true,
                bound_at: Some(at),
            }
        }
        _ => Plan::GiveUp("narrowing did not satisfy the verifier".into()),
    }
}

fn plan_helper_size(parsed: &Parsed, at: u32, size_reg: u8, ps: &mut PlanState, d: &mut Directives) -> Plan {
    let ptr_reg = size_reg.saturating_sub(1);
    let Some(pst) = parsed.regs.get(&ptr_reg) else {
        return Plan::GiveUp("no state for the buffer argument".into());
    };
    let max = match &pst.ty {
        RegType::Fp => u64::try_from(-pst.off).ok(),
        t if t.is_map_value() => ptr_room(pst, 0, 0).map(|r| r.saturating_sub(if pst.umax < (1 << 40) { pst.umax } else { 0 })),
        _ => None,
    };
    let Some(max) = max else {
        return Plan::GiveUp(format!("cannot derive a size bound from R{ptr_reg} ({:?})", pst.ty));
    };
    let min = u64::from(matches!(parsed.class, ErrClass::ZeroSizedRead { .. }));
    let step = ps.step.entry((at, Family::HelperSize)).or_insert(0);
    let s = *step;
    *step += 1;
    match s {
        0 => {
            d.remat.push(format!("{at}:{}", call_operand(size_reg)));
            Plan::Apply { what: format!("remat at {at} operand R{size_reg} (size)"), narrowing: false, bound_at: None }
        }
        1 => {
            d.clamp.push(format!("size:{at}:{}:{max}:{min}", call_operand(size_reg)));
            // A lower bound of 1 rejects calls the helper itself would accept
            // (size 0): that changes the behavior of valid executions.
            Plan::Apply { what: format!("clamp size at {at}: R{size_reg} in [{min},{max}]"), narrowing: min > 0, bound_at: Some(at) }
        }
        _ => Plan::GiveUp("size clamp did not satisfy the verifier".into()),
    }
}

/// `math between map_value pointer and register with unbounded min value is
/// not allowed` at `rD += rS`: bound the scalar before the add.
fn plan_ptr_math(parsed: &Parsed, at: u32, ps: &mut PlanState, d: &mut Directives) -> Plan {
    let text = parsed.fail_text.clone().unwrap_or_default();
    let reg = |t: &str| t.trim().strip_prefix('r').and_then(|n| n.parse::<u8>().ok());
    let Some((dst, src)) = text.split_once(" += ").and_then(|(a, b)| Some((reg(a)?, reg(b)?))) else {
        return Plan::GiveUp(format!("pointer arithmetic `{text}` is not a register add"));
    };
    let (ptr, scalar_opnd) = match (parsed.regs.get(&dst), parsed.regs.get(&src)) {
        (Some(a), Some(b)) if a.ty.is_pointer() && !b.ty.is_pointer() => (a, 1),
        (Some(a), Some(b)) if b.ty.is_pointer() && !a.ty.is_pointer() => (b, 0),
        _ => return Plan::GiveUp("cannot tell which operand of the add is the pointer (need log level 2)".into()),
    };
    if !ptr.ty.is_map_value() {
        return Plan::GiveUp(format!("pointer arithmetic on {:?}; only map values are handled", ptr.ty));
    }
    let Some(room) = ptr_room(ptr, 0, 1) else {
        return Plan::GiveUp("pointer offset already outside the object".into());
    };
    let step = ps.step.entry((at, Family::PtrOffset)).or_insert(0);
    let s = *step;
    *step += 1;
    if s > 0 {
        return Plan::GiveUp("scalar clamp did not satisfy the verifier".into());
    }
    d.clamp.push(format!("size:{at}:{scalar_opnd}:{room}:0"));
    Plan::Apply { what: format!("clamp scalar at {at} (pointer arithmetic): value <= {room}"), narrowing: false, bound_at: Some(at) }
}

/// Like [`plan`], but when the ladder gives up and an oracle range table is available, bound the scalar operand of a
/// failing pointer-arithmetic instruction by the range the newer kernel holds for it (proof transfer). The guard
/// `if v > UMAX goto trap` (and `v < UMIN`) is inserted before the instruction; the certificate (poisoned trap accepted by
/// the oracle) is what shows that it never fires.
pub fn plan_ctx(parsed: &Parsed, origin: Option<u32>, n_insns: usize, ps: &mut PlanState, d: &mut Directives, cx: &PlanCtx<'_>) -> Plan {
    if let (Some(r), ErrClass::NullDeref { kind, .. }) = (cx.ranges, &parsed.class) {
        if kind.ends_with("_or_null") {
            if let Some(p) = plan_nullreg(ps, d, cx, r) {
                return p;
            }
        }
    }
    let before = d.clone();
    let p = match plan(parsed, origin, n_insns, ps, d) {
        Plan::GiveUp(why) => {
            *d = before;
            let Some(r) = cx.ranges else { return Plan::GiveUp(why) };
            match plan_oracle(parsed, origin.unwrap_or(0), ps, d, cx, r) {
                Some(p) => p,
                None => Plan::GiveUp(why),
            }
        }
        p => p,
    };
    shared_function_narrows(p, cx.calls)
}

/// A guard whose bound comes from the failing verifier state, placed in a
/// function that more than one call path enters, can cut valid executions of
/// the other callers (the bound fits the caller that failed): report it as
/// narrowing.
pub fn shared_function_narrows(p: Plan, calls: &CallGraph) -> Plan {
    match p {
        Plan::Apply { what, narrowing: false, bound_at: Some(at) } if calls.paths_to(at) > 1 => Plan::Apply {
            what: format!("{what} [narrowing: the guard's function is entered through {} call paths, its bound comes from the one that failed]", calls.paths_to(at)),
            narrowing: true,
            bound_at: Some(at),
        },
        p => p,
    }
}

fn plan_oracle(parsed: &Parsed, at: u32, ps: &mut PlanState, d: &mut Directives, cx: &PlanCtx<'_>, r: &Ranges) -> Option<Plan> {
    // The range table has one register file per instruction: it cannot tell
    // the call frames of a subprogram apart, so it is used in the main
    // function only.
    if cx.calls.function_of(at) != 0 {
        return None;
    }
    let oi = cx.orig.get(at as usize)?;
    // register-register ALU add/sub: `rD += rS` / `rD -= rS`, 32 or 64 bit
    let class = oi.code & 0x07;
    let op = oi.code & 0xf0;
    if !((class == 0x07 || class == 0x04) && (op == 0x00 || op == 0x10) && oi.code & 0x08 != 0) {
        return None;
    }
    let text = parsed.fail_text.clone().unwrap_or_default();
    let reg = |t: &str| t.trim().strip_prefix('r').and_then(|n| n.parse::<u8>().ok());
    let sep = if text.contains(" += ") { " += " } else { " -= " };
    let (dst, src) = text.split_once(sep).and_then(|(a, b)| Some((reg(a)?, reg(b)?)))?;
    let (scalar_opnd, orig_reg) = match (parsed.regs.get(&dst), parsed.regs.get(&src)) {
        (Some(a), Some(b)) if a.ty.is_pointer() && !b.ty.is_pointer() => (1usize, oi.src),
        (Some(a), Some(b)) if b.ty.is_pointer() && !a.ty.is_pointer() => (0usize, oi.dst),
        _ => return None,
    };
    let (umin, umax, smin, _smax) = r.get(at, orig_reg)?;
    if umax > i64::MAX as u64 || smin < 0 || umin > umax {
        return None;
    }
    let step = ps.step.entry((at, Family::Oracle)).or_insert(0);
    let s = *step;
    *step += 1;
    if s > 0 {
        return Some(Plan::GiveUp("oracle guard did not satisfy the verifier at this site".into()));
    }
    d.clamp.push(format!("size:{at}:{scalar_opnd}:{umax}:{umin}"));
    Some(Plan::Apply { what: format!("oracle guard at {at}: R{orig_reg} in [{umin},{umax}] (range held by the newer kernel)"), narrowing: false, bound_at: Some(at) })
}

/// A pointer that may be NULL is checked with `if rA == rB` / `if rA != rB` where the newer kernel holds the constant 0 for
/// `rB`: the older verifier only recognises a null check against the immediate 0, so the register is replaced by the
/// immediate (guarded: `rB != 0` throws, which the oracle certifies to be dead).
fn plan_nullreg(ps: &mut PlanState, d: &mut Directives, cx: &PlanCtx<'_>, r: &Ranges) -> Option<Plan> {
    let step = ps.step.entry((u32::MAX, Family::Oracle)).or_insert(0);
    if *step > 0 {
        return None;
    }
    let mut items = Vec::new();
    for (i, ins) in cx.orig.iter().enumerate() {
        // BPF_JMP | BPF_JEQ|BPF_JNE | BPF_X
        if (ins.code == 0x1d || ins.code == 0x5d) && cx.calls.function_of(i as u32) == 0 {
            if let Some((0, 0, _, _)) = r.get(i as u32, ins.src) {
                items.push(format!("const:{i}:1:0"));
            }
        }
    }
    if items.is_empty() {
        return None;
    }
    *step += 1;
    let n = items.len();
    d.clamp.extend(items);
    Some(Plan::Apply { what: format!("oracle constant: {n} null check(s) `if p == rB` with rB = 0 rewritten to `if p == 0`"), narrowing: false, bound_at: None })
}
