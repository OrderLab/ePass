//! Verifier hints that travel with a BPF object: the `.epass.hints` section.
//!
//! A kernel with `CONFIG_BPF_HINTS` takes, with `BPF_PROG_LOAD`, an array of `struct bpf_hint_info` records:
//! checked advice the verifier applies only where its own value already lies inside the record's range
//! (`BPF_HINT_GENERALIZE`), and contracts on global functions. A record names an instruction by its index in the
//! program *as loaded*, and that index is not known when an object is written: libbpf appends the subprograms a
//! main program calls to its code, per main program and in call order. So a record here is keyed by what is
//! stable in the object, and the loader computes the index with the arithmetic it uses for line info
//! (`index = place of the function in the loaded program + offset inside the function`):
//!
//! * the **main program** (libbpf program name) the record is for: a record that helps one program can make
//!   another fail, so a subprogram shared by several programs gets separate records per program;
//! * the **function** the instruction is in (its symbol name; the program's own name for its entry function) and
//!   the **offset** of the instruction inside that function, in 8-byte slots;
//! * kind, location (register or stack slot) and ranges, as in `struct bpf_hint_info`;
//! * the opcode and registers of the instruction found there when the record was made: the loader drops a record
//!   whose instruction differs (a record one instruction off would otherwise be ignored silently by the verifier).
//!
//! # Section format, version 1 (all fields little-endian, independent of the object's byte order)
//!
//! ```text
//! header, 24 bytes                          record, 56 bytes (rec_size >= 56: readers skip the rest)
//!  0 u32 magic    "EPHT"                      0 u32 prog      string offset: main program
//!  4 u16 version  1                           4 u32 func      string offset: function
//!  6 u16 hdr_len  24 (first record)           8 u32 off       instruction index inside the function
//!  8 u32 rec_size 56                         12 u8  kind      1 GENERALIZE, 2 CONTRACT_PRE, 3 CONTRACT_POST
//! 12 u32 rec_cnt                             13 u8  loc_kind  0 register, 1 stack slot
//! 16 u32 str_off  string table (from the     14 s16 loc       register number or frame offset
//!                 start of the section)      16 u8  code      opcode of the instruction at that place
//! 20 u32 str_len  NUL-terminated names,      17 u8  regs      dst | src << 4 of that instruction
//!                 offset 0 is ""             18 u16 flags     0
//!                                            20 u32 reserved  0
//!                                            24 u64 umin, 32 u64 umax, 40 s64 smin, 48 s64 smax
//! ```
//!
//! Records are sorted by program, function, offset and location. A reader rejects the whole section if any part
//! of it is malformed (libbpf then ignores it with a warning; the object still opens).
//!
//! The section is written by [`elf_set_section`] (ELF64 little-endian objects: the original bytes stay where they
//! are, a copy of `.shstrtab` with the new name, the section data and a new section header table are appended) or
//! by `llvm-objcopy --add-section .epass.hints=FILE` from the bytes of [`encode`].

use std::collections::BTreeMap;

use epass_core::bpf::BpfInsn;

/// Name of the section.
pub const SECTION: &str = ".epass.hints";
/// `"EPHT"` as a little-endian `u32`.
pub const MAGIC: u32 = u32::from_le_bytes(*b"EPHT");
pub const VERSION: u16 = 1;
pub const HDR_LEN: usize = 24;
pub const REC_SIZE: usize = 56;

/// `BPF_HINT_*` kinds (`include/uapi/linux/bpf.h` of the ePass kernel).
pub const GENERALIZE: u8 = 1;
pub const CONTRACT_PRE: u8 = 2;
pub const CONTRACT_POST: u8 = 3;
/// `BPF_HINT_LOC_*`.
pub const LOC_REG: u8 = 0;
pub const LOC_STACK: u8 = 1;

/// One record of the section.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Record {
    /// Main program (libbpf program name).
    pub prog: String,
    /// Function the instruction is in; `prog` for the program's entry function.
    pub func: String,
    /// Instruction index inside `func` (8-byte slots).
    pub off: u32,
    pub kind: u8,
    pub loc_kind: u8,
    pub loc: i16,
    /// Opcode and `dst | src << 4` of the instruction at that place when the record was made.
    pub insn_code: u8,
    pub insn_regs: u8,
    pub umin: u64,
    pub umax: u64,
    pub smin: i64,
    pub smax: i64,
}

/// `dst | src << 4` of an instruction (the `regs` byte of a record).
pub fn insn_regs(i: &BpfInsn) -> u8 {
    (i.dst & 0xf) | (i.src & 0xf) << 4
}

impl Record {
    /// Is the record something the kernel accepts (kind, location, non-empty ranges)? Offsets are checked against
    /// the program by the loader.
    pub fn well_formed(&self) -> Result<(), String> {
        if self.prog.is_empty() || self.func.is_empty() {
            return Err("empty program or function name".into());
        }
        if !matches!(self.kind, GENERALIZE | CONTRACT_PRE | CONTRACT_POST) {
            return Err(format!("unknown kind {}", self.kind));
        }
        match self.loc_kind {
            LOC_REG if (0..=10).contains(&self.loc) => {}
            LOC_STACK if self.loc <= -8 && self.loc >= -512 && self.loc % 8 == 0 => {}
            _ => return Err(format!("bad location {}/{}", self.loc_kind, self.loc)),
        }
        if self.umin > self.umax || self.smin > self.smax {
            return Err("empty range".into());
        }
        Ok(())
    }

    /// The `struct bpf_hint_info` the kernel takes, for the record placed at instruction `abs` of the loaded
    /// program (40 bytes, host byte order as the syscall expects).
    pub fn kernel_bytes(&self, abs: u32) -> [u8; 40] {
        let mut b = [0u8; 40];
        b[0..4].copy_from_slice(&abs.to_ne_bytes());
        b[4] = self.kind;
        b[5] = self.loc_kind;
        b[6..8].copy_from_slice(&self.loc.to_ne_bytes());
        b[8..16].copy_from_slice(&self.umin.to_ne_bytes());
        b[16..24].copy_from_slice(&self.umax.to_ne_bytes());
        b[24..32].copy_from_slice(&self.smin.to_ne_bytes());
        b[32..40].copy_from_slice(&self.smax.to_ne_bytes());
        b
    }
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// The section bytes for `recs` (sorted, duplicates removed).
pub fn encode(recs: &[Record]) -> Vec<u8> {
    let mut recs = recs.to_vec();
    recs.sort();
    recs.dedup();
    let mut strs: Vec<u8> = vec![0];
    let mut index: BTreeMap<String, u32> = BTreeMap::new();
    let mut intern = |s: &str| -> u32 {
        if let Some(&o) = index.get(s) {
            return o;
        }
        let o = strs.len() as u32;
        strs.extend_from_slice(s.as_bytes());
        strs.push(0);
        index.insert(s.to_string(), o);
        o
    };
    let names: Vec<(u32, u32)> = recs.iter().map(|r| (intern(&r.prog), intern(&r.func))).collect();
    let str_off = HDR_LEN + recs.len() * REC_SIZE;
    let mut out = Vec::with_capacity(str_off + strs.len());
    out.extend_from_slice(&MAGIC.to_le_bytes());
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&(HDR_LEN as u16).to_le_bytes());
    out.extend_from_slice(&(REC_SIZE as u32).to_le_bytes());
    out.extend_from_slice(&(recs.len() as u32).to_le_bytes());
    out.extend_from_slice(&(str_off as u32).to_le_bytes());
    out.extend_from_slice(&(strs.len() as u32).to_le_bytes());
    for (r, (p, f)) in recs.iter().zip(names) {
        out.extend_from_slice(&p.to_le_bytes());
        out.extend_from_slice(&f.to_le_bytes());
        out.extend_from_slice(&r.off.to_le_bytes());
        out.push(r.kind);
        out.push(r.loc_kind);
        out.extend_from_slice(&r.loc.to_le_bytes());
        out.push(r.insn_code);
        out.push(r.insn_regs);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&r.umin.to_le_bytes());
        out.extend_from_slice(&r.umax.to_le_bytes());
        out.extend_from_slice(&r.smin.to_le_bytes());
        out.extend_from_slice(&r.smax.to_le_bytes());
    }
    out.extend_from_slice(&strs);
    out
}

/// Parse a section. An empty section has no records. Anything malformed (header, bounds, a name that is not a
/// NUL-terminated string of the table, a record that is not well-formed, unknown flags) is an error for the whole
/// section.
pub fn decode(b: &[u8]) -> Result<Vec<Record>, String> {
    if b.is_empty() {
        return Ok(Vec::new());
    }
    let bad = |w: &str| Err(format!("malformed {SECTION}: {w}"));
    let (Some(magic), Some(version), Some(hdr_len), Some(rec_size), Some(cnt), Some(str_off), Some(str_len)) =
        (rd32(b, 0), rd16(b, 4), rd16(b, 6), rd32(b, 8), rd32(b, 12), rd32(b, 16), rd32(b, 20))
    else {
        return bad("short header");
    };
    if magic != MAGIC {
        return bad("bad magic");
    }
    if version != VERSION {
        return Err(format!("{SECTION}: unsupported version {version}"));
    }
    let (hdr_len, rec_size, cnt, str_off, str_len) = (hdr_len as usize, rec_size as usize, cnt as usize, str_off as usize, str_len as usize);
    if hdr_len < HDR_LEN || rec_size < REC_SIZE || !rec_size.is_multiple_of(8) {
        return bad("bad header or record size");
    }
    let recs_end = cnt.checked_mul(rec_size).and_then(|n| n.checked_add(hdr_len));
    let str_end = str_off.checked_add(str_len);
    match (recs_end, str_end) {
        (Some(re), Some(se)) if re <= b.len() && se <= b.len() && str_off >= re && str_len > 0 => {}
        _ => return bad("records or string table out of bounds"),
    }
    let strs = &b[str_off..str_off + str_len];
    if strs.first() != Some(&0) || strs.last() != Some(&0) {
        return bad("string table");
    }
    let name = |o: u32| -> Option<String> {
        let s = strs.get(o as usize..)?;
        let n = s.iter().position(|&c| c == 0)?;
        std::str::from_utf8(&s[..n]).ok().map(str::to_string)
    };
    let mut out = Vec::with_capacity(cnt);
    for k in 0..cnt {
        let o = hdr_len + k * rec_size;
        let r = (|| {
            Some(Record {
                prog: name(rd32(b, o)?)?,
                func: name(rd32(b, o + 4)?)?,
                off: rd32(b, o + 8)?,
                kind: *b.get(o + 12)?,
                loc_kind: *b.get(o + 13)?,
                loc: rd16(b, o + 14)? as i16,
                insn_code: *b.get(o + 16)?,
                insn_regs: *b.get(o + 17)?,
                umin: rd64(b, o + 24)?,
                umax: rd64(b, o + 32)?,
                smin: rd64(b, o + 40)? as i64,
                smax: rd64(b, o + 48)? as i64,
            })
        })();
        let Some(r) = r else { return bad(&format!("record {k}: bad name offset")) };
        if rd16(b, o + 18) != Some(0) {
            return bad(&format!("record {k}: unknown flags"));
        }
        if let Err(e) = r.well_formed() {
            return bad(&format!("record {k}: {e}"));
        }
        out.push(r);
    }
    Ok(out)
}

/// Keep the records of the other programs, replace those of `prog` by `new`.
pub fn merge(existing: &[Record], prog: &str, new: &[Record]) -> Vec<Record> {
    let mut v: Vec<Record> = existing.iter().filter(|r| r.prog != prog).cloned().collect();
    v.extend(new.iter().cloned());
    v.sort();
    v.dedup();
    v
}

// ---------------------------------------------------------------------------------------------------------------
// Text form (`epass-tune --show-hints`, record files): one record per line, tab separated:
//   prog  func  off  kind  loc  umin  umax  smin  smax  insn
// kind: generalize | pre | post; loc: rN or fp-N; insn: 0xCODE/DST/SRC. Lines starting with '#' are comments.

fn kind_name(k: u8) -> &'static str {
    match k {
        GENERALIZE => "generalize",
        CONTRACT_PRE => "pre",
        CONTRACT_POST => "post",
        _ => "?",
    }
}

/// `r3` or `fp-8`.
pub fn loc_name(loc_kind: u8, loc: i16) -> String {
    if loc_kind == LOC_STACK {
        format!("fp{loc}")
    } else {
        format!("r{loc}")
    }
}

pub fn to_line(r: &Record) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:#04x}/{}/{}",
        r.prog,
        r.func,
        r.off,
        kind_name(r.kind),
        loc_name(r.loc_kind, r.loc),
        r.umin,
        r.umax,
        r.smin,
        r.smax,
        r.insn_code,
        r.insn_regs & 0xf,
        r.insn_regs >> 4
    )
}

pub fn from_line(l: &str) -> Result<Record, String> {
    let f: Vec<&str> = l.split('\t').map(str::trim).collect();
    if f.len() != 10 {
        return Err(format!("expected 10 tab-separated fields: {l}"));
    }
    let num = |s: &str| -> Result<u64, String> {
        if let Some(h) = s.strip_prefix("0x") {
            u64::from_str_radix(h, 16).map_err(|e| format!("{s}: {e}"))
        } else if s.starts_with('-') {
            s.parse::<i64>().map(|v| v as u64).map_err(|e| format!("{s}: {e}"))
        } else {
            s.parse::<u64>().map_err(|e| format!("{s}: {e}"))
        }
    };
    let kind = match f[3] {
        "generalize" => GENERALIZE,
        "pre" => CONTRACT_PRE,
        "post" => CONTRACT_POST,
        k => return Err(format!("unknown kind {k}")),
    };
    let (loc_kind, loc) = if let Some(n) = f[4].strip_prefix("fp") {
        (LOC_STACK, n.parse::<i16>().map_err(|e| format!("{}: {e}", f[4]))?)
    } else if let Some(n) = f[4].strip_prefix('r') {
        (LOC_REG, n.parse::<i16>().map_err(|e| format!("{}: {e}", f[4]))?)
    } else {
        return Err(format!("bad location {}", f[4]));
    };
    let ins: Vec<&str> = f[9].split('/').collect();
    if ins.len() != 3 {
        return Err(format!("bad instruction {}", f[9]));
    }
    let r = Record {
        prog: f[0].to_string(),
        func: f[1].to_string(),
        off: num(f[2])? as u32,
        kind,
        loc_kind,
        loc,
        insn_code: num(ins[0])? as u8,
        insn_regs: (num(ins[1])? as u8 & 0xf) | (num(ins[2])? as u8 & 0xf) << 4,
        umin: num(f[5])?,
        umax: num(f[6])?,
        smin: num(f[7])? as i64,
        smax: num(f[8])? as i64,
    };
    r.well_formed()?;
    Ok(r)
}

/// Parse the text form (comments and empty lines skipped).
pub fn parse_text(s: &str) -> Result<Vec<Record>, String> {
    s.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')).map(from_line).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Offsets: a loaded program is its functions, each at some start slot. A record names (function, offset inside
// it); the loader places it at start + offset.

/// The functions of one loaded program: `(first slot, name)`, sorted by slot, and the program length.
#[derive(Clone, Debug, Default)]
pub struct Layout {
    funcs: Vec<(u32, String)>,
    len: u32,
}

impl Layout {
    pub fn new(mut funcs: Vec<(u32, String)>, len: u32) -> Layout {
        funcs.sort();
        funcs.dedup_by_key(|f| f.0);
        Layout { funcs, len }
    }

    pub fn funcs(&self) -> &[(u32, String)] {
        &self.funcs
    }

    /// `(function, offset inside it)` of slot `abs`.
    pub fn locate(&self, abs: u32) -> Option<(&str, u32)> {
        if abs >= self.len {
            return None;
        }
        let k = self.funcs.iter().rposition(|(s, _)| *s <= abs)?;
        let (s, n) = &self.funcs[k];
        Some((n.as_str(), abs - s))
    }

    /// Slot of `off` inside `func`: `None` when the program has no such function (or more than one of that name),
    /// or `off` is beyond the function's end.
    pub fn place(&self, func: &str, off: u32) -> Option<u32> {
        let mut it = self.funcs.iter().enumerate().filter(|(_, (_, n))| n == func);
        let (k, (start, _)) = it.next()?;
        if it.next().is_some() {
            return None;
        }
        let end = self.funcs.get(k + 1).map_or(self.len, |f| f.0);
        let abs = start.checked_add(off)?;
        (abs < end).then_some(abs)
    }
}

/// Is slot `abs` of `insns` an instruction the kernel accepts a record at (inside, not the second half of an
/// `ld_imm64`)?
pub fn valid_slot(insns: &[BpfInsn], abs: u32) -> bool {
    let a = abs as usize;
    if a >= insns.len() {
        return false;
    }
    // Walk from the start: the second half of an ld_imm64 is the slot after one.
    let mut i = 0usize;
    while i < a {
        i += if insns[i].code == 0x18 { 2 } else { 1 };
    }
    i == a
}

// ---------------------------------------------------------------------------------------------------------------
// ELF64 little-endian section access (BPF objects).

const SHT_PROGBITS: u32 = 1;
const EM_BPF: u16 = 247;

struct Elf<'a> {
    b: &'a [u8],
    shoff: usize,
    shnum: usize,
    shstrndx: usize,
}

#[derive(Clone, Copy)]
struct Shdr {
    name: u32,
    offset: u64,
    size: u64,
}

impl<'a> Elf<'a> {
    fn parse(b: &'a [u8]) -> Result<Elf<'a>, String> {
        if b.len() < 64 || &b[0..4] != b"\x7fELF" {
            return Err("not an ELF file".into());
        }
        if b[4] != 2 || b[5] != 1 {
            return Err("only 64-bit little-endian ELF objects are supported".into());
        }
        if rd16(b, 18) != Some(EM_BPF) {
            return Err("not a BPF object (e_machine)".into());
        }
        let shoff = rd64(b, 0x28).ok_or("short ELF header")? as usize;
        let shentsize = rd16(b, 0x3a).ok_or("short ELF header")? as usize;
        let shnum = rd16(b, 0x3c).ok_or("short ELF header")? as usize;
        let shstrndx = rd16(b, 0x3e).ok_or("short ELF header")? as usize;
        if shentsize != 64 || shnum == 0 || shstrndx == 0xffff || shstrndx >= shnum {
            return Err("unsupported section header table (extended numbering or bad entry size)".into());
        }
        if shoff.checked_add(shnum * 64).is_none_or(|e| e > b.len()) {
            return Err("section header table out of bounds".into());
        }
        Ok(Elf { b, shoff, shnum, shstrndx })
    }

    fn shdr(&self, k: usize) -> Shdr {
        let o = self.shoff + k * 64;
        Shdr { name: rd32(self.b, o).unwrap_or(0), offset: rd64(self.b, o + 24).unwrap_or(0), size: rd64(self.b, o + 32).unwrap_or(0) }
    }

    fn data(&self, k: usize) -> Result<&'a [u8], String> {
        let h = self.shdr(k);
        let (o, n) = (h.offset as usize, h.size as usize);
        self.b.get(o..o.checked_add(n).ok_or("section out of bounds")?).ok_or_else(|| "section out of bounds".to_string())
    }

    fn find(&self, name: &str) -> Result<Option<usize>, String> {
        let strs = self.data(self.shstrndx)?;
        for k in 1..self.shnum {
            let n = self.shdr(k).name as usize;
            let s = strs.get(n..).unwrap_or(&[]);
            let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
            if &s[..end] == name.as_bytes() {
                return Ok(Some(k));
            }
        }
        Ok(None)
    }
}

/// The bytes of section `name` of an ELF64 little-endian BPF object, if it has one.
pub fn elf_section<'a>(elf: &'a [u8], name: &str) -> Result<Option<&'a [u8]>, String> {
    let e = Elf::parse(elf)?;
    match e.find(name)? {
        Some(k) => e.data(k).map(Some),
        None => Ok(None),
    }
}

fn pad8(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(8) {
        v.push(0);
    }
}

fn put64(v: &mut [u8], o: usize, x: u64) {
    v[o..o + 8].copy_from_slice(&x.to_le_bytes());
}

/// A copy of `elf` whose section `name` holds `data` (`None`: without the section). Everything else stays byte for
/// byte where it was; new contents are appended. An existing section gets the new data (its header is updated in
/// place); a new one is appended to the section header table, with a copy of `.shstrtab` that has its name.
/// Removing the last section shortens the table; removing another one leaves it empty (size 0).
pub fn elf_set_section(elf: &[u8], name: &str, data: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let e = Elf::parse(elf)?;
    let found = e.find(name)?;
    let mut out = elf.to_vec();
    match (found, data) {
        (None, None) => Ok(out),
        (Some(k), None) => {
            if k + 1 == e.shnum {
                out[0x3c..0x3e].copy_from_slice(&((e.shnum - 1) as u16).to_le_bytes());
            } else {
                put64(&mut out, e.shoff + k * 64 + 32, 0);
            }
            Ok(out)
        }
        (Some(k), Some(d)) => {
            pad8(&mut out);
            let off = out.len() as u64;
            out.extend_from_slice(d);
            put64(&mut out, e.shoff + k * 64 + 24, off);
            put64(&mut out, e.shoff + k * 64 + 32, d.len() as u64);
            Ok(out)
        }
        (None, Some(d)) => {
            if e.shnum + 1 >= 0xff00 {
                return Err("too many sections".into());
            }
            // .shstrtab copy with the new name.
            let old = e.data(e.shstrndx)?;
            let str_off = out.len() as u64;
            let name_idx = old.len() as u32;
            out.extend_from_slice(old);
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            let str_size = (old.len() + name.len() + 1) as u64;
            pad8(&mut out);
            let data_off = out.len() as u64;
            out.extend_from_slice(d);
            pad8(&mut out);
            let sht_off = out.len();
            let mut sht = elf[e.shoff..e.shoff + e.shnum * 64].to_vec();
            put64(&mut sht, e.shstrndx * 64 + 24, str_off);
            put64(&mut sht, e.shstrndx * 64 + 32, str_size);
            let mut h = [0u8; 64];
            h[0..4].copy_from_slice(&name_idx.to_le_bytes());
            h[4..8].copy_from_slice(&SHT_PROGBITS.to_le_bytes());
            put64(&mut h, 24, data_off);
            put64(&mut h, 32, d.len() as u64);
            put64(&mut h, 48, 8);
            sht.extend_from_slice(&h);
            out.extend_from_slice(&sht);
            put64(&mut out, 0x28, sht_off as u64);
            out[0x3c..0x3e].copy_from_slice(&((e.shnum + 1) as u16).to_le_bytes());
            Ok(out)
        }
    }
}

/// The ELF symbol (the name libbpf gives a function) of every function that has a BTF `func_info` record in the
/// object's `.BTF.ext`, keyed by the record's BTF type id. A compiler may name the symbol differently from the BTF
/// function (GCC's `foo.part.0` clone of `foo`); libbpf matches records by symbol. Names that are not unique among
/// the object's function symbols are left out (a record could not tell those functions apart).
pub fn elf_func_symbols(elf: &[u8]) -> Result<BTreeMap<u32, String>, String> {
    let e = Elf::parse(elf)?;
    let shstr = e.data(e.shstrndx)?;
    let sec_name = |k: usize| -> &[u8] {
        let n = e.shdr(k).name as usize;
        let s = shstr.get(n..).unwrap_or(&[]);
        &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
    };
    let cstr = |b: &[u8], o: usize| -> Option<String> {
        let s = b.get(o..)?;
        let n = s.iter().position(|&c| c == 0)?;
        std::str::from_utf8(&s[..n]).ok().map(str::to_string)
    };
    let mut out = BTreeMap::new();
    let (Some(btf_k), Some(ext_k)) = ((1..e.shnum).find(|&k| sec_name(k) == b".BTF"), (1..e.shnum).find(|&k| sec_name(k) == b".BTF.ext")) else {
        return Ok(out);
    };
    // Function symbols: (section index, byte offset) -> name; and how often each name occurs.
    let mut syms: BTreeMap<(usize, u64), String> = BTreeMap::new();
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    for k in 1..e.shnum {
        let o = e.shoff + k * 64;
        if rd32(elf, o + 4) != Some(2) {
            continue; // SHT_SYMTAB
        }
        let tab = e.data(k)?;
        let link = rd32(elf, o + 40).unwrap_or(0) as usize;
        if link == 0 || link >= e.shnum {
            continue;
        }
        let strs = e.data(link)?;
        for j in 0..tab.len() / 24 {
            let b = j * 24;
            let (Some(nm), Some(&info), Some(shndx), Some(val)) = (rd32(tab, b), tab.get(b + 4), rd16(tab, b + 6), rd64(tab, b + 8)) else { continue };
            if info & 0xf != 2 {
                continue; // STT_FUNC
            }
            if let Some(n) = cstr(strs, nm as usize) {
                *count.entry(n.clone()).or_default() += 1;
                syms.insert((shndx as usize, val), n);
            }
        }
    }
    // BTF strings: section names of .BTF.ext.
    let btf = e.data(btf_k)?;
    let (Some(hl), Some(so), Some(sl)) = (rd32(btf, 4), rd32(btf, 16), rd32(btf, 20)) else { return Ok(out) };
    let bstr = btf.get(hl as usize + so as usize..hl as usize + so as usize + sl as usize).unwrap_or(&[]);
    let ext = e.data(ext_k)?;
    let (Some(eh), Some(fo), Some(fl)) = (rd32(ext, 4), rd32(ext, 8), rd32(ext, 12)) else { return Ok(out) };
    let fi = ext.get(eh as usize + fo as usize..eh as usize + fo as usize + fl as usize).unwrap_or(&[]);
    let Some(rec) = rd32(fi, 0) else { return Ok(out) };
    let rec = rec as usize;
    if rec < 8 {
        return Ok(out);
    }
    let mut p = 4usize;
    while p + 8 <= fi.len() {
        let (Some(sn), Some(n)) = (rd32(fi, p), rd32(fi, p + 4)) else { break };
        p += 8;
        let name = cstr(bstr, sn as usize).unwrap_or_default();
        let shndx = (1..e.shnum).find(|&k| sec_name(k) == name.as_bytes());
        for j in 0..n as usize {
            let (Some(off), Some(tid)) = (rd32(fi, p + j * rec), rd32(fi, p + j * rec + 4)) else { break };
            if let Some(sym) = shndx.and_then(|k| syms.get(&(k, u64::from(off)))) {
                if count.get(sym) == Some(&1) {
                    out.insert(tid, sym.clone());
                }
            }
        }
        p += n as usize * rec;
    }
    Ok(out)
}

/// The records of an object file's section (none without one).
pub fn read_object(path: &str) -> Result<Vec<Record>, String> {
    let b = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    match elf_section(&b, SECTION)? {
        Some(s) => decode(s),
        None => Ok(Vec::new()),
    }
}

/// Write `out`: the object `src` with exactly `recs` in its section (no section when `recs` is empty).
pub fn write_object(src: &str, out: &str, recs: &[Record]) -> Result<(), String> {
    let b = std::fs::read(src).map_err(|e| format!("{src}: {e}"))?;
    let data = if recs.is_empty() { None } else { Some(encode(recs)) };
    let n = elf_set_section(&b, SECTION, data.as_deref())?;
    let tmp = format!("{out}.tmp{}", std::process::id());
    std::fs::write(&tmp, n).map_err(|e| format!("{tmp}: {e}"))?;
    std::fs::rename(&tmp, out).map_err(|e| format!("{out}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(prog: &str, func: &str, off: u32, loc: i16) -> Record {
        Record {
            prog: prog.into(),
            func: func.into(),
            off,
            kind: GENERALIZE,
            loc_kind: LOC_REG,
            loc,
            insn_code: 0xbf,
            insn_regs: 0x13,
            umin: 0,
            umax: u64::MAX,
            smin: i64::MIN,
            smax: i64::MAX,
        }
    }

    #[test]
    fn magic_is_epht_in_little_endian() {
        assert_eq!(&encode(&[])[0..4], b"EPHT");
    }

    #[test]
    fn kernel_bytes_follow_struct_bpf_hint_info() {
        let r = rec("p", "p", 5, 3);
        let b = r.kernel_bytes(77);
        assert_eq!(u32::from_ne_bytes(b[0..4].try_into().unwrap()), 77);
        assert_eq!((b[4], b[5]), (GENERALIZE, LOC_REG));
        assert_eq!(i16::from_ne_bytes(b[6..8].try_into().unwrap()), 3);
        assert_eq!(u64::from_ne_bytes(b[16..24].try_into().unwrap()), u64::MAX);
        assert_eq!(i64::from_ne_bytes(b[24..32].try_into().unwrap()), i64::MIN);
    }

    #[test]
    fn valid_slot_skips_ld_imm64_halves() {
        let p = [BpfInsn::new(0x18, 1, 0, 0, 0), BpfInsn::new(0, 0, 0, 0, 0), BpfInsn::new(0x95, 0, 0, 0, 0)];
        assert!(valid_slot(&p, 0));
        assert!(!valid_slot(&p, 1));
        assert!(valid_slot(&p, 2));
        assert!(!valid_slot(&p, 3));
    }
}
