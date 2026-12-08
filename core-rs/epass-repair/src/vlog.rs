//! Parser for the Linux eBPF verifier's textual log (`log_level` 1 and 2).
//!
//! The goal is to get, from a failed `BPF_PROG_LOAD` and without any kernel
//! change, what the old kernel-side "VI map" recorder provided:
//!
//! * the index of the instruction the verifier stopped at,
//! * an error class (plus the numbers in the message),
//! * the abstract register state *before* that instruction.
//!
//! Level 1 prints, after every executed instruction, only the registers that
//! changed; a parser must therefore replay the log to know the state before the
//! failing instruction (and the state is incomplete for registers that were not
//! touched recently). Level 2 prints the full state before every instruction,
//! which is exact but much larger. [`parse`] accepts both and reports whether
//! the state it returns is complete ([`Parsed::full_state`]).
//!
//! **Format dialects.** The register-state syntax changed over kernel
//! versions. Modern kernels (this parser was written and tested against
//! 7.2.8) print `scalar(smin=smin32=0,smax=umax=…,var_off=(0x0; 0xff))`,
//! `map_value(id=1,map=m,ks=4,vs=64,…)`, `fp-8`; kernels up to about 6.0 print
//! `inv(id=0,umax_value=255,var_off=(0x0; 0xff))`, `invP`, `map_value(id=0,
//! off=0,ks=4,vs=64,imm=0)`, with `_w`/`_r` liveness suffixes on register names.
//! Field names and type names are normalised by [`parse_reg`]; anything it does
//! not understand is kept verbatim in [`RegState::raw`] with
//! [`RegType::Other`], and never makes the whole parse fail. Error messages are
//! classified by keyword, not by exact text, because several changed wording
//! ("use unsigned index or mask" vs "use unsigned or 'var &= const'").
//! Unknown messages become [`ErrClass::Other`] and the repair driver simply
//! gives up on them. See `REPORT.md` section 2 for the facts the log cannot
//! provide.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// `scalar(...)`, no liveness suffixes (>= 6.x, tested on 7.2.8).
    Modern,
    /// `inv(...)`, `R1_w=` suffixes, `umax_value=` field names.
    Legacy,
    /// No register state seen.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegType {
    /// A number (known constant or range).
    Scalar,
    MapValue,
    MapValueOrNull,
    MapPtr,
    Ctx,
    /// Frame pointer (`fp-8`); the offset is in [`RegState::off`].
    Fp,
    Pkt,
    PktEnd,
    PktMeta,
    Mem,
    MemOrNull,
    Other(String),
}

impl RegType {
    pub fn is_pointer(&self) -> bool {
        !matches!(self, RegType::Scalar)
    }
    pub fn is_map_value(&self) -> bool {
        matches!(self, RegType::MapValue | RegType::MapValueOrNull)
    }
}

/// One register's abstract value. For pointers the ranges describe the
/// *variable* part of the offset, `off` and `imm` the fixed part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegState {
    pub ty: RegType,
    pub id: Option<u32>,
    /// Fixed offset (`off=`, or the `-8` of `fp-8`).
    pub off: i64,
    /// Known constant value of a scalar, or the constant part of a pointer's
    /// offset (`imm=`).
    pub imm: Option<i64>,
    pub umin: u64,
    pub umax: u64,
    pub smin: i64,
    pub smax: i64,
    pub umin32: u32,
    pub umax32: u32,
    pub smin32: i32,
    pub smax32: i32,
    /// `var_off=(value; mask)`; mask bits are unknown.
    pub var_off: Option<(u64, u64)>,
    pub map: Option<String>,
    pub key_size: Option<u32>,
    pub value_size: Option<u32>,
    /// Verified packet range (`r=`).
    pub range: Option<u32>,
    /// The text the state was parsed from.
    pub raw: String,
}

impl RegState {
    fn new(ty: RegType, raw: &str) -> RegState {
        RegState {
            ty,
            id: None,
            off: 0,
            imm: None,
            umin: 0,
            umax: u64::MAX,
            smin: i64::MIN,
            smax: i64::MAX,
            umin32: 0,
            umax32: u32::MAX,
            smin32: i32::MIN,
            smax32: i32::MAX,
            var_off: None,
            map: None,
            key_size: None,
            value_size: None,
            range: None,
            raw: raw.to_string(),
        }
    }

    /// Whether the value is a known constant.
    pub fn is_const(&self) -> bool {
        self.ty == RegType::Scalar && self.umin == self.umax
    }

    /// Whether the unsigned maximum is bounded below 2^32.
    pub fn bounded_u32(&self) -> bool {
        self.umax <= u32::MAX as u64
    }
}

/// What the verifier complained about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrClass {
    /// `invalid access to map value, value_size=V off=O size=S` (`off` is the
    /// offending end of the range; follows or precedes a `R? min/max value is
    /// outside` line).
    MapValueAccess { value_size: u32, off: i64, size: i64 },
    /// `R? max value is outside of the allowed memory range`.
    MaxOutside { reg: u8 },
    /// `R? min value is outside of the allowed memory range`.
    MinOutside { reg: u8 },
    /// `R? unbounded memory access, make sure to bounds check any such access`
    /// (pointer + scalar with no upper bound).
    UnboundedPtrOffset { reg: u8 },
    /// `R? unbounded memory access, use 'var &= const' or 'if (var < const)'`
    /// (a helper size/length argument without an upper bound).
    UnboundedSize { reg: u8 },
    /// `R? min value is negative, either use unsigned index or mask` /
    /// `... use unsigned or 'var &= const'`.
    MinNegative { reg: u8 },
    /// `R? invalid zero-sized read` (ARG_CONST_SIZE with a possible 0).
    ZeroSizedRead { reg: u8 },
    /// `R? invalid mem access 'map_value_or_null'` (missing NULL check).
    NullDeref { reg: u8, kind: String },
    /// `R? invalid mem access 'scalar'` (or `'inv'`).
    ScalarDeref { reg: u8 },
    /// `math between X pointer and register with unbounded min value is not
    /// allowed` / `R? pointer arithmetic ... prohibited`.
    PtrArith { reg: Option<u8>, text: String },
    /// `BPF program is too large. Processed N insn`.
    TooLarge { processed: u64 },
    /// `The sequence of N jumps is too complex` / `too many states`.
    TooComplex,
    /// `infinite loop detected at insn N`.
    InfiniteLoop { at: u32 },
    /// `back-edge from insn A to B`.
    BackEdge { from: u32, to: u32 },
    /// `invalid indirect read from stack R? off A+B size S` / `invalid read from stack`.
    StackUninitRead { reg: Option<u8>, off: i64, size: i64 },
    /// `invalid variable-offset read from stack R? var_off=… off=… size=…`.
    StackVarOffset { reg: u8, size: i64 },
    /// Access outside the 512-byte frame (`invalid stack off=… size=…`).
    StackBounds,
    /// `combined stack size of N calls is M. Too large`.
    CombinedStack,
    /// `R? !read_ok`: use of a register never written.
    UninitReg { reg: u8 },
    /// `invalid bpf_context access off=… size=…`.
    CtxAccess,
    /// `invalid access to packet, off=… size=… R?(id=…,off=…,r=…)`.
    PktAccess { off: i64, size: i64, range: i64 },
    /// Helper called with bad arguments (`Caller passes invalid args`, `R? type=… expected=…`).
    BadHelperArg { reg: Option<u8> },
    /// Anything else.
    Other,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// `processed N insns`.
    pub processed: Option<u64>,
    pub limit: Option<u64>,
    pub verification_time_us: Option<u64>,
    pub max_states_per_insn: Option<u64>,
    pub total_states: Option<u64>,
    pub peak_states: Option<u64>,
    pub stack_depth: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Parsed {
    pub dialect: Dialect,
    /// Index of the last instruction the verifier started to process. For
    /// `TooLarge`, `InfiniteLoop` and `BackEdge` it is only where it stopped.
    pub fail_insn: Option<u32>,
    /// Disassembly the kernel printed for it, e.g. `*(u64 *)(r7 +0)`.
    pub fail_text: Option<String>,
    /// Message lines after the last instruction line (before the statistics).
    pub msgs: Vec<String>,
    pub class: ErrClass,
    /// Registers before the failing instruction (as far as the log tells).
    pub regs: BTreeMap<u8, RegState>,
    /// `fp-N` slot summaries before the failing instruction.
    pub stack: BTreeMap<i32, String>,
    /// The log contained full-state lines (level 2): `regs` is exact.
    pub full_state: bool,
    pub stats: Stats,
    /// Number of instruction lines seen.
    pub insn_lines: usize,
    /// For loops: the instruction index the verifier visited most often.
    pub hottest_insn: Option<(u32, u64)>,
}

/// A failing instruction's memory operand, parsed from the verifier's
/// disassembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemOp {
    pub is_store: bool,
    pub size: u32,
    pub base: u8,
    pub off: i64,
}

impl Parsed {
    /// Parse `*(u64 *)(r7 +0)` / `*(u8 *)(r3 +0) = r4` style failing text.
    pub fn mem_op(&self) -> Option<MemOp> {
        let t = self.fail_text.as_deref()?;
        let star = t.find("*(")?;
        let is_store = t.trim_start().starts_with("*(") || t.trim_start().starts_with("lock ");
        let rest = t.get(star + 2..)?;
        let ty_end = rest.find(')')?;
        let ty = rest.get(..ty_end)?;
        let bits: u32 = ty.trim_start_matches(['u', 's']).split_whitespace().next()?.parse().ok()?;
        let after = rest.get(ty_end + 1..)?;
        let lp = after.find('(')?;
        let inner = after.get(lp + 1..after.find(')')?)?;
        let mut it = inner.split_whitespace();
        let base: u8 = it.next()?.strip_prefix('r')?.parse().ok()?;
        let off: i64 = it.next().map_or(Some(0), |o| o.replace('+', "").parse().ok())?;
        Some(MemOp { is_store, size: bits / 8, base, off })
    }

    /// The helper id of a failing `call`.
    pub fn call_name(&self) -> Option<&str> {
        let t = self.fail_text.as_deref()?;
        t.strip_prefix("call ").map(|s| s.split('#').next().unwrap_or(s))
    }
}

// ----------------------------------------------------------------- numbers

fn parse_num(s: &str) -> Option<i128> {
    let s = s.trim();
    let (neg, d) = match s.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, s),
    };
    let v = match d.strip_prefix("0x") {
        Some(h) => i128::from_str_radix(h, 16).ok()?,
        None => d.parse::<i128>().ok()?,
    };
    Some(if neg { -v } else { v })
}

fn as_u64(v: i128) -> u64 {
    v as u64
}

fn as_i64(v: i128) -> i64 {
    v as i64
}

/// Split at `sep` outside parentheses.
fn split_top(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            c if c == sep && depth == 0 => {
                if i > start {
                    out.push(s.get(start..i).unwrap_or(""));
                }
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    if start < s.len() {
        out.push(s.get(start..).unwrap_or(""));
    }
    out
}

/// Parse the value after `Rn=` (or a stack slot), e.g.
/// `map_value(id=1,map=m,ks=4,vs=1024,smin=smin32=0,smax=umax=1023,var_off=(0x0; 0x3ff))`.
pub fn parse_reg(val: &str) -> RegState {
    let raw = val;
    let val = val.trim();
    // Constant scalar.
    if let Some(n) = parse_num(val) {
        let mut r = RegState::new(RegType::Scalar, raw);
        r.imm = Some(n as i64);
        r.umin = as_u64(n);
        r.umax = as_u64(n);
        r.smin = as_i64(n);
        r.smax = as_i64(n);
        r.umin32 = n as u32;
        r.umax32 = n as u32;
        r.smin32 = n as i32;
        r.smax32 = n as i32;
        r.var_off = Some((as_u64(n), 0));
        return r;
    }
    if let Some(rest) = val.strip_prefix("fp") {
        if let Some(n) = parse_num(rest) {
            let mut r = RegState::new(RegType::Fp, raw);
            r.off = n as i64;
            return r;
        }
    }
    let (name, args) = match val.find('(') {
        Some(p) => (val.get(..p).unwrap_or(""), val.get(p + 1..).unwrap_or("").trim_end_matches(')')),
        None => (val, ""),
    };
    let ty = match name {
        "scalar" | "inv" | "invP" => RegType::Scalar,
        "map_value" => RegType::MapValue,
        "map_value_or_null" => RegType::MapValueOrNull,
        "map_ptr" | "const_map_ptr" => RegType::MapPtr,
        "ctx" => RegType::Ctx,
        "fp" => RegType::Fp,
        "pkt" => RegType::Pkt,
        "pkt_end" => RegType::PktEnd,
        "pkt_meta" => RegType::PktMeta,
        "mem" | "ringbuf_mem" => RegType::Mem,
        "mem_or_null" | "ringbuf_mem_or_null" => RegType::MemOrNull,
        other => RegType::Other(other.to_string()),
    };
    let mut r = RegState::new(ty, raw);
    for item in split_top(args, ',') {
        let parts: Vec<&str> = item.split('=').collect();
        if parts.len() < 2 {
            continue;
        }
        let value = parts.last().copied().unwrap_or("");
        for key in parts.iter().take(parts.len() - 1) {
            apply_field(&mut r, key.trim(), value.trim());
        }
    }
    r
}

fn apply_field(r: &mut RegState, key: &str, value: &str) {
    let n = parse_num(value);
    match (key, n) {
        ("id", Some(n)) => r.id = Some(n as u32),
        ("off", Some(n)) => r.off = n as i64,
        ("imm", Some(n)) => r.imm = Some(n as i64),
        ("r", Some(n)) => r.range = Some(n as u32),
        ("ks", Some(n)) => r.key_size = Some(n as u32),
        ("vs", Some(n)) => r.value_size = Some(n as u32),
        ("umin" | "umin_value", Some(n)) => r.umin = as_u64(n),
        ("umax" | "umax_value", Some(n)) => r.umax = as_u64(n),
        ("smin" | "smin_value", Some(n)) => r.smin = as_i64(n),
        ("smax" | "smax_value", Some(n)) => r.smax = as_i64(n),
        ("umin32" | "u32_min_value", Some(n)) => r.umin32 = n as u32,
        ("umax32" | "u32_max_value", Some(n)) => r.umax32 = n as u32,
        ("smin32" | "s32_min_value", Some(n)) => r.smin32 = n as i32,
        ("smax32" | "s32_max_value", Some(n)) => r.smax32 = n as i32,
        ("map", None) => r.map = Some(value.to_string()),
        ("var_off", None) => {
            let v = value.trim().trim_start_matches('(').trim_end_matches(')');
            let mut it = v.split(';');
            if let (Some(a), Some(b)) = (it.next().and_then(parse_num), it.next().and_then(parse_num)) {
                r.var_off = Some((as_u64(a), as_u64(b)));
            }
        }
        _ => {}
    }
}

/// Parse a whitespace-separated state list into registers and stack slots.
fn parse_state(s: &str, regs: &mut BTreeMap<u8, RegState>, stack: &mut BTreeMap<i32, String>, replace: bool) -> bool {
    let mut seen = false;
    if replace {
        regs.clear();
        stack.clear();
    }
    for tok in split_top(s, ' ') {
        let Some((k, v)) = tok.split_once('=') else { continue };
        let k = k.trim();
        if let Some(rest) = k.strip_prefix('R') {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(n) = digits.parse::<u8>() {
                if n <= 10 {
                    regs.insert(n, parse_reg(v));
                    seen = true;
                }
            }
        } else if let Some(rest) = k.strip_prefix("fp-") {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(n) = digits.parse::<i32>() {
                stack.insert(-n, v.to_string());
                seen = true;
            }
        }
    }
    seen
}

fn is_insn_line(l: &str) -> Option<(u32, &str)> {
    let (idx, rest) = l.split_once(':')?;
    let idx: u32 = idx.parse().ok()?;
    let rest = rest.trim_start();
    if rest.starts_with('(') && rest.get(1..3).is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())) && rest.get(3..4) == Some(")") {
        Some((idx, rest))
    } else {
        None
    }
}

/// `frameN:` prefix of a printed state (the verifier prints it for frames other than 0).
fn strip_frame(s: &str) -> (u32, &str) {
    let t = s.trim_start();
    if let Some(r) = t.strip_prefix("frame") {
        let digits: String = r.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            if let (Ok(n), Some(rest)) = (digits.parse::<u32>(), r.get(digits.len()..).and_then(|x| x.strip_prefix(':'))) {
                return (n, rest.trim_start());
            }
        }
    }
    (0, t)
}

/// A standalone state line: `N: [frameK:] R0=... R10=fp0` (the full state: it always lists R10) or,
/// on Linux 6.x after `mark_precise:` output, `N: R2_w=... R4=...` (only the registers the previous
/// instruction changed). Returns the frame, the registers text and whether it is a full state.
fn state_line(l: &str) -> Option<(u32, &str, bool)> {
    let (idx, rest) = l.split_once(':')?;
    let _: u32 = idx.parse().ok()?;
    let (frame, text) = strip_frame(rest);
    let r = text.strip_prefix('R')?;
    let digits: String = r.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() || !matches!(r.get(digits.len()..).and_then(|x| x.chars().next()), Some('=' | '_')) {
        return None;
    }
    let full = text.split(' ').any(|t| t.starts_with("R10="));
    Some((frame, text, full))
}

/// The state of the frame the log is currently in, and of the other frames
/// seen so far. The verifier prints only the current frame (with a `frameN:`
/// prefix for N > 0), so a call into a subprogram must not overwrite the
/// caller's registers and a return must find them again.
type FrameState = (BTreeMap<u8, RegState>, BTreeMap<i32, String>);

struct Frames {
    cur: u32,
    regs: BTreeMap<u8, RegState>,
    stack: BTreeMap<i32, String>,
    saved: BTreeMap<u32, FrameState>,
}

impl Frames {
    fn new() -> Frames {
        Frames { cur: 0, regs: BTreeMap::new(), stack: BTreeMap::new(), saved: BTreeMap::new() }
    }
    fn switch(&mut self, frame: u32) {
        if frame == self.cur {
            return;
        }
        let old = (std::mem::take(&mut self.regs), std::mem::take(&mut self.stack));
        self.saved.insert(self.cur, old);
        let (r, st) = self.saved.remove(&frame).unwrap_or_default();
        self.regs = r;
        self.stack = st;
        self.cur = frame;
    }
    /// Apply printed state text (`[frameN:] R1=... fp-8=...`): switch to its frame, then
    /// replace (full state) or merge (registers that changed).
    fn apply(&mut self, text: &str, replace: bool) -> bool {
        let (frame, t) = strip_frame(text);
        if t.starts_with('R') || t.starts_with("fp-") {
            self.switch(frame);
        }
        parse_state(t, &mut self.regs, &mut self.stack, replace)
    }
}

fn after_number<'a>(l: &'a str, key: &str) -> Option<&'a str> {
    let p = l.find(key)?;
    Some(l.get(p + key.len()..)?.trim_start())
}

fn first_int(s: &str) -> Option<i64> {
    let t: String = s.chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
    t.parse().ok()
}

fn kv(l: &str, key: &str) -> Option<i64> {
    let p = l.find(key)?;
    first_int(l.get(p + key.len()..)?)
}

fn reg_of(l: &str) -> Option<u8> {
    let b = l.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'R' && b[i + 1].is_ascii_digit() && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
            let digits: String = l.get(i + 1..)?.chars().take_while(char::is_ascii_digit).collect();
            return digits.parse().ok();
        }
        i += 1;
    }
    None
}

/// Classify the message lines.
pub fn classify(msgs: &[String]) -> ErrClass {
    let mut map_access: Option<(u32, i64, i64)> = None;
    for m in msgs {
        if m.starts_with("invalid access to map value") {
            if let (Some(v), Some(o), Some(s)) = (kv(m, "value_size="), kv(m, " off="), kv(m, " size=")) {
                map_access = Some((v as u32, o, s));
            }
        }
    }
    for m in msgs.iter().rev() {
        let m = m.as_str();
        let reg = reg_of(m);
        if m.contains("max value is outside of the allowed memory range") {
            return ErrClass::MaxOutside { reg: reg.unwrap_or(0) };
        }
        if m.contains("min value is outside of the allowed memory range") {
            return ErrClass::MinOutside { reg: reg.unwrap_or(0) };
        }
        if m.contains("unbounded memory access, make sure to bounds check") {
            return ErrClass::UnboundedPtrOffset { reg: reg.unwrap_or(0) };
        }
        if m.contains("unbounded memory access, use 'var &= const'") || m.contains("unbounded memory access, use") {
            return ErrClass::UnboundedSize { reg: reg.unwrap_or(0) };
        }
        if m.contains("min value is negative") {
            return ErrClass::MinNegative { reg: reg.unwrap_or(0) };
        }
        if m.contains("invalid zero-sized read") {
            return ErrClass::ZeroSizedRead { reg: reg.unwrap_or(0) };
        }
        if m.contains("invalid mem access '") {
            let kind = m.split('\'').nth(1).unwrap_or("").to_string();
            if kind.ends_with("_or_null") || kind == "ptr_or_null_" {
                return ErrClass::NullDeref { reg: reg.unwrap_or(0), kind };
            }
            if kind == "scalar" || kind == "inv" {
                return ErrClass::ScalarDeref { reg: reg.unwrap_or(0) };
            }
        }
        if m.contains("math between") && m.contains("unbounded min value") || m.contains("pointer arithmetic") && m.contains("prohibited") || m.starts_with("math between") {
            return ErrClass::PtrArith { reg, text: m.to_string() };
        }
        if m.starts_with("BPF program is too large") {
            let n = after_number(m, "Processed ").and_then(first_int).unwrap_or(0);
            return ErrClass::TooLarge { processed: n as u64 };
        }
        if m.contains("is too complex") || m.contains("too many states") {
            return ErrClass::TooComplex;
        }
        if let Some(r) = after_number(m, "infinite loop detected at insn ") {
            return ErrClass::InfiniteLoop { at: first_int(r).unwrap_or(0) as u32 };
        }
        if m.starts_with("back-edge from insn") {
            let from = after_number(m, "from insn ").and_then(first_int).unwrap_or(0) as u32;
            let to = after_number(m, " to ").and_then(first_int).unwrap_or(0) as u32;
            return ErrClass::BackEdge { from, to };
        }
        if m.contains("invalid variable-offset") && m.contains("stack") {
            return ErrClass::StackVarOffset { reg: reg.unwrap_or(0), size: kv(m, "size=").unwrap_or(0) };
        }
        if m.contains("invalid indirect read from stack") || m.starts_with("invalid read from stack") {
            let off = kv(m, " off ").or_else(|| kv(m, "off=")).unwrap_or(0);
            return ErrClass::StackUninitRead { reg, off, size: kv(m, "size ").or_else(|| kv(m, "size=")).unwrap_or(0) };
        }
        if m.starts_with("invalid stack") || (m.contains("invalid") && m.contains("stack") && m.contains("off=")) {
            return ErrClass::StackBounds;
        }
        if m.starts_with("combined stack size") {
            return ErrClass::CombinedStack;
        }
        if m.contains("!read_ok") {
            return ErrClass::UninitReg { reg: reg.unwrap_or(0) };
        }
        if m.starts_with("invalid bpf_context access") {
            return ErrClass::CtxAccess;
        }
        if m.starts_with("invalid access to packet") {
            return ErrClass::PktAccess {
                off: kv(m, "off=").unwrap_or(0),
                size: kv(m, "size=").unwrap_or(0),
                range: kv(m, ",r=").unwrap_or(0),
            };
        }
        if m.starts_with("Caller passes invalid args") || m.contains("expected=") || m.contains("type=") && m.contains("expected") {
            return ErrClass::BadHelperArg { reg };
        }
    }
    if let Some((value_size, off, size)) = map_access {
        return ErrClass::MapValueAccess { value_size, off, size };
    }
    ErrClass::Other
}

pub(crate) fn parse_stats(l: &str, st: &mut Stats) {
    if let Some(r) = l.strip_prefix("verification time ") {
        st.verification_time_us = first_int(r).map(|v| v as u64);
    } else if let Some(r) = l.strip_prefix("stack depth ") {
        st.stack_depth = first_int(r).map(|v| v as u64);
    } else if let Some(r) = l.strip_prefix("processed ") {
        st.processed = first_int(r).map(|v| v as u64);
        st.limit = after_number(l, "(limit ").and_then(first_int).map(|v| v as u64);
        st.max_states_per_insn = after_number(l, "max_states_per_insn ").and_then(first_int).map(|v| v as u64);
        st.total_states = after_number(l, "total_states ").and_then(first_int).map(|v| v as u64);
        st.peak_states = after_number(l, "peak_states ").and_then(first_int).map(|v| v as u64);
    }
}

fn is_trailer(l: &str) -> bool {
    l.starts_with("verification time ") || l.starts_with("stack depth ") || l.starts_with("insns processed ") || l.starts_with("processed ")
}

/// Parse a verifier log (level 1 or 2; leading text before the first
/// instruction, e.g. BTF messages, is kept as messages too).
pub fn parse(log: &str) -> Parsed {
    let mut p = Parsed {
        dialect: Dialect::Unknown,
        fail_insn: None,
        fail_text: None,
        msgs: Vec::new(),
        class: ErrClass::Other,
        regs: BTreeMap::new(),
        stack: BTreeMap::new(),
        full_state: false,
        stats: Stats::default(),
        insn_lines: 0,
        hottest_insn: None,
    };
    let mut counts: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    // State before the most recent instruction line.
    let mut pre_regs: BTreeMap<u8, RegState> = BTreeMap::new();
    let mut pre_stack: BTreeMap<i32, String> = BTreeMap::new();
    let mut fs = Frames::new();
    // A full state (with R10) was printed on the current path: the registers the
    // log prints afterwards (annotations, partial state lines) are merged into it
    // and the replay is exact. Not reset per instruction: on Linux 6.x only the
    // registers that changed are printed before an instruction.
    let mut pending_full = false;
    let mut pre_full = false;
    let mut tail_msgs: Vec<String> = Vec::new();
    let mut tail_msgs_extra: Vec<String> = Vec::new();
    for line in log.lines() {
        let l = line.trim_end();
        if l.is_empty() {
            continue;
        }
        if l.contains("=inv(") || l.contains("=invP") || l.contains("umax_value=") {
            p.dialect = Dialect::Legacy;
        } else if p.dialect == Dialect::Unknown && (l.contains("=scalar(") || l.contains("R10=fp0")) {
            p.dialect = Dialect::Modern;
        }
        if is_trailer(l) {
            parse_stats(l, &mut p.stats);
            continue;
        }
        if let Some((idx, text)) = is_insn_line(l) {
            // State before this instruction = state after the previous one
            // (or the explicit full state of level 2 just printed).
            pre_regs = fs.regs.clone();
            pre_stack = fs.stack.clone();
            pre_full = pending_full;
            p.insn_lines += 1;
            *counts.entry(idx).or_insert(0) += 1;
            p.fail_insn = Some(idx);
            // `N: (op) text ; R1=... [goto pc+x M: R..]`
            // A conditional branch's line may continue with the verifier's
            // verdict on the same line (no newline after `goto pc+N`).
            let mut text = text;
            for marker in ["BPF program is too large", "infinite loop detected", "The sequence of", "back-edge from"] {
                if let Some(pos) = text.find(marker) {
                    tail_msgs_extra.push(text.get(pos..).unwrap_or("").to_string());
                    text = text.get(..pos).unwrap_or(text).trim_end();
                    break;
                }
            }
            let (code, anno) = match text.split_once(" ; ") {
                Some((c, a)) => (c, Some(a)),
                None => (text, None),
            };
            let code = code.trim();
            // strip "(hex) " prefix
            p.fail_text = Some(code.get(5..).unwrap_or(code).trim().to_string());
            if let Some(a) = anno {
                fs.apply(a, false);
            }
            // Level 1 prints a branch's full state after `goto pc+x M:`; the
            // verifier then continues at M, so it is the next pre-state.
            if let Some(g) = code.find(" goto pc") {
                if let Some(c) = code.get(g..).and_then(|t| t.find(": R")) {
                    if let Some(state) = code.get(g + c + 2..) {
                        fs.apply(state, true);
                        pending_full = false;
                    }
                    let cut = code.get(..g).unwrap_or(code);
                    p.fail_text = Some(cut.get(5..).unwrap_or(cut).trim().to_string());
                    let _ = c;
                }
            }
            tail_msgs.clear();
            for m in tail_msgs_extra.drain(..) {
                tail_msgs.push(m.clone());
                p.msgs.push(m);
            }
            continue;
        }
        if let Some((frame, st, full)) = state_line(l) {
            // Level 2. A full state (it lists R10) replaces the frame's registers; on
            // Linux 6.x the line that precedes an instruction after `mark_precise:`
            // output holds only the registers the previous instruction changed:
            // merge it into the state of its frame.
            fs.switch(frame);
            parse_state(st, &mut fs.regs, &mut fs.stack, full);
            if full {
                pending_full = true;
                p.full_state = true;
            }
            tail_msgs.clear();
            continue;
        }
        if l.starts_with("mark_precise:") {
            continue;
        }
        if l.starts_with("from ") && l.contains(" to ") {
            if let Some((_, st)) = l.split_once(": ") {
                fs.apply(st, true);
                pending_full = true;
            }
            continue;
        }
        if l.starts_with(';') || l.starts_with("propagating") || l.starts_with("last_idx") || l.starts_with("regs=") || l.starts_with("parent didn't") || l.starts_with("safe") || l.starts_with("frame") {
            continue;
        }
        if l.contains("goto pc") && l.contains(": R") {
            // "N: (op) if ... goto pc+x M: R0=..." printed on one line is handled above.
            continue;
        }
        tail_msgs.push(l.to_string());
        p.msgs.push(l.to_string());
    }
    // Messages that came before the failing insn line (e.g. BTF notes) stay
    // in `msgs`; the class uses the trailing ones first.
    p.class = classify(&if tail_msgs.is_empty() { p.msgs.clone() } else { tail_msgs.clone() });
    if let ErrClass::TooLarge { .. } = p.class {
        // keep `fail_insn` as is
    }
    // Registers before the failing instruction.
    p.regs = pre_regs;
    p.stack = pre_stack;
    if !pre_full {
        p.full_state = false;
    }
    p.hottest_insn = counts.into_iter().max_by_key(|&(i, c)| (c, std::cmp::Reverse(i)));
    p
}
