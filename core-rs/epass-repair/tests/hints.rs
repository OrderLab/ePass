//! Verifier hints carried in the object (`.epass.hints`): the section format, the ELF writer, and the offset
//! mapping from where the record search sees an instruction to where the loader places it. None of this needs a
//! kernel: the objects are built here, and libbpf only opens them (no load).

use std::ffi::CString;

use epass_core::bpf::BpfInsn;
use epass_core::facts::DefaultFacts;
use epass_repair::drive::compile;
use epass_repair::hints::{self, Layout, Record, GENERALIZE, LOC_REG, LOC_STACK};
use epass_repair::rtune::{name_records, records_of, set_records, Variant};
use epass_repair::tune::list_candidates;
use libbpf_sys as bpf;

fn i(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> BpfInsn {
    BpfInsn { code, dst, src, off, imm }
}

fn rec(prog: &str, func: &str, off: u32, loc: i16) -> Record {
    Record {
        prog: prog.into(),
        func: func.into(),
        off,
        kind: GENERALIZE,
        loc_kind: LOC_REG,
        loc,
        insn_code: 0xbf,
        insn_regs: 0x21,
        umin: 0,
        umax: u64::MAX,
        smin: i64::MIN,
        smax: i64::MAX,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Section format

#[test]
fn section_round_trips_sorted_and_without_duplicates() {
    let mut a = rec("p2", "f", 9, 3);
    a.umax = 0xffff_ffff;
    a.smin = 0;
    a.smax = 0xffff_ffff;
    let b = rec("p1", "p1", 4, 1);
    let mut c = rec("p1", "g", 0, -8);
    c.loc_kind = LOC_STACK;
    let bytes = hints::encode(&[a.clone(), b.clone(), c.clone(), b.clone()]);
    assert_eq!(&bytes[0..4], b"EPHT");
    assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), hints::VERSION);
    assert_eq!(u32::from_le_bytes(bytes[12..16].try_into().unwrap()), 3, "duplicate removed");
    let back = hints::decode(&bytes).unwrap();
    let mut want = vec![a, b, c];
    want.sort();
    assert_eq!(back, want);
    assert!(hints::decode(&[]).unwrap().is_empty(), "an empty section has no records");
}

#[test]
fn section_header_layout_is_fixed() {
    let bytes = hints::encode(&[rec("prog", "prog", 7, 2)]);
    let u32at = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
    assert_eq!(u16::from_le_bytes([bytes[6], bytes[7]]) as usize, hints::HDR_LEN);
    assert_eq!(u32at(8) as usize, hints::REC_SIZE);
    assert_eq!(u32at(16) as usize, hints::HDR_LEN + hints::REC_SIZE, "string table after the records");
    let r = hints::HDR_LEN;
    assert_eq!(u32at(r + 8), 7, "offset inside the function");
    assert_eq!(bytes[r + 12], GENERALIZE);
    assert_eq!((bytes[r + 16], bytes[r + 17]), (0xbf, 0x21), "opcode and dst | src << 4 of the instruction");
    // prog and func share one string
    assert_eq!(u32at(r), u32at(r + 4));
}

#[test]
fn a_larger_record_size_is_read_and_its_tail_skipped() {
    let mut b = hints::encode(&[rec("p", "p", 1, 1), rec("p", "p", 2, 2)]);
    let (n, rs, so) = (2usize, hints::REC_SIZE, hints::HDR_LEN + 2 * hints::REC_SIZE);
    let strs = b[so..].to_vec();
    let mut grown = b[..hints::HDR_LEN].to_vec();
    for k in 0..n {
        grown.extend_from_slice(&b[hints::HDR_LEN + k * rs..hints::HDR_LEN + (k + 1) * rs]);
        grown.extend_from_slice(&[0xaa; 8]);
    }
    grown.extend_from_slice(&strs);
    grown[8..12].copy_from_slice(&((rs + 8) as u32).to_le_bytes());
    grown[16..20].copy_from_slice(&((hints::HDR_LEN + n * (rs + 8)) as u32).to_le_bytes());
    assert_eq!(hints::decode(&grown).unwrap(), hints::decode(&b).unwrap());
    b.truncate(hints::HDR_LEN - 1);
    assert!(hints::decode(&b).is_err());
}

#[test]
fn malformed_sections_are_errors() {
    let good = hints::encode(&[rec("p", "f", 3, 1)]);
    let r = hints::HDR_LEN;
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut m = good.clone();
    m[0] = b'X';
    cases.push(("magic", m));
    let mut m = good.clone();
    m[4] = 2;
    cases.push(("version", m));
    let mut m = good.clone();
    m[12..16].copy_from_slice(&9u32.to_le_bytes());
    cases.push(("count beyond the section", m));
    let mut m = good.clone();
    m[r..r + 4].copy_from_slice(&999u32.to_le_bytes());
    cases.push(("name offset", m));
    let mut m = good.clone();
    m[r + 12] = 9;
    cases.push(("kind", m));
    let mut m = good.clone();
    m[r + 14] = 11;
    cases.push(("register", m));
    let mut m = good.clone();
    m[r + 13] = LOC_STACK;
    m[r + 14..r + 16].copy_from_slice(&(-4i16).to_le_bytes());
    cases.push(("stack slot", m));
    let mut m = good.clone();
    m[r + 18] = 1;
    cases.push(("flags", m));
    let mut m = good.clone();
    m[r + 24..r + 32].copy_from_slice(&5u64.to_le_bytes());
    m[r + 32..r + 40].copy_from_slice(&4u64.to_le_bytes());
    cases.push(("empty range", m));
    let mut m = good.clone();
    let last = m.len() - 1;
    m[last] = b'x';
    cases.push(("unterminated string table", m));
    for (what, b) in cases {
        assert!(hints::decode(&b).is_err(), "{what} accepted");
    }
}

#[test]
fn text_form_round_trips() {
    let mut a = rec("sys_execve", "read_fds_impl", 83, 2);
    a.insn_code = 0x61;
    a.insn_regs = 0x13;
    let mut b = rec("p", "p", 0, -16);
    b.loc_kind = LOC_STACK;
    b.umax = 255;
    b.smin = 0;
    b.smax = 255;
    let text = [hints::to_line(&a), "# comment".into(), String::new(), hints::to_line(&b)].join("\n");
    assert_eq!(hints::parse_text(&text).unwrap(), vec![a, b]);
    assert!(hints::from_line("p\tp\t0\tgeneralize\tr11\t0\t1\t0\t1\t0x61/1/1").is_err());
}

#[test]
fn merge_replaces_one_programs_records_only() {
    let old = vec![rec("a", "a", 1, 1), rec("b", "b", 2, 2), rec("a", "f", 3, 3)];
    let m = hints::merge(&old, "a", &[rec("a", "g", 9, 4)]);
    assert_eq!(m, vec![rec("a", "g", 9, 4), rec("b", "b", 2, 2)]);
    assert_eq!(hints::merge(&old, "a", &[]), vec![rec("b", "b", 2, 2)]);
}

// ---------------------------------------------------------------------------------------------------------------
// Offset mapping: (function, offset) is invariant; the slot is not.

/// Functions of a small object: main programs `m1`, `m2` and subprograms `f`, `g`, `h` (bodies of distinct
/// instructions, so a misplaced record shows as a different instruction).
fn bodies() -> Vec<(&'static str, Vec<BpfInsn>)> {
    let body = |tag: i32, n: usize| -> Vec<BpfInsn> { (0..n).map(|k| i(0xb7, (k % 9) as u8, 0, 0, tag * 100 + k as i32)).collect() };
    vec![("m1", body(1, 7)), ("m2", body(2, 5)), ("f", body(3, 6)), ("g", body(4, 4)), ("h", body(5, 3))]
}

/// Lay a main program out as libbpf does: its own code, then the subprograms in the order given.
fn link(main: &str, subs: &[&str]) -> (Vec<BpfInsn>, Layout) {
    let b = bodies();
    let get = |n: &str| b.iter().find(|(m, _)| *m == n).unwrap().1.clone();
    let mut insns = get(main);
    let mut funcs = vec![(0u32, main.to_string())];
    for s in subs {
        funcs.push((insns.len() as u32, s.to_string()));
        insns.extend(get(s));
    }
    let n = insns.len() as u32;
    (insns, Layout::new(funcs, n))
}

#[test]
fn a_record_lands_on_the_instruction_it_was_made_for_in_any_layout() {
    // The search's libbpf appended the subprograms in one order, the loader's in another; a subprogram is shared by
    // both main programs at different slots.
    for (main, seen, loaded) in [("m1", vec!["f", "g", "h"], vec!["h", "f", "g"]), ("m2", vec!["g", "f"], vec!["f", "g"])] {
        let (si, sl) = link(main, &seen);
        let (li, ll) = link(main, &loaded);
        let mut moved = 0;
        for abs in 0..si.len() as u32 {
            let (func, off) = sl.locate(abs).unwrap();
            let at = ll.place(func, off).unwrap();
            assert_eq!(li[at as usize], si[abs as usize], "{main}: {func}+{off}");
            moved += usize::from(at != abs);
        }
        assert!(moved > 0, "{main}: the layouts differ");
    }
}

#[test]
fn places_that_do_not_exist_are_refused() {
    let (_, l) = link("m1", &["f", "g"]);
    assert_eq!(l.place("f", 6), None, "past the end of f");
    assert_eq!(l.place("h", 0), None, "not in this program");
    assert_eq!(l.locate(99), None);
    let dup = Layout::new(vec![(0, "m".into()), (4, "f".into()), (8, "f".into())], 12);
    assert_eq!(dup.place("f", 1), None, "two functions of one name");
}

#[test]
fn named_records_carry_function_offset_and_the_instruction() {
    let (insns, layout) = link("m1", &["f", "g"]);
    let c = epass_core::passes::forget::Candidate { at: 2, reg: 3, func: 7, loop_header: false, inputs: 2, const_inputs: 0, fits32: true, scalar: true };
    let recs = set_records(&[c], &[(0, Variant::Clobber)]);
    assert_eq!(recs.len(), 5, "r3 and the clobbered r1, r2, r4, r5");
    let (named, unnamed) = name_records("m1", &layout, &insns, &recs);
    assert!(unnamed.is_empty());
    for r in &named {
        assert_eq!((r.prog.as_str(), r.func.as_str(), r.off), ("m1", "f", 2));
        assert_eq!((r.insn_code, r.insn_regs), (insns[9].code, hints::insn_regs(&insns[9])));
        assert_eq!(layout.place(&r.func, r.off), Some(9));
    }
    assert_eq!(records_of(&c, Variant::U32)[0].umax, 0xffff_ffff);
}

#[test]
fn records_never_sit_on_the_second_half_of_ld_imm64() {
    let p = [i(0x18, 1, 0, 0, 0), i(0, 0, 0, 0, 0), i(0xbf, 0, 1, 0, 0), i(0x95, 0, 0, 0, 0)];
    assert!(hints::valid_slot(&p, 0) && !hints::valid_slot(&p, 1) && hints::valid_slot(&p, 2));
}

// ---------------------------------------------------------------------------------------------------------------
// The record search needs lifting only.

#[test]
fn candidates_exist_where_code_generation_refuses_the_program() {
    // A `gotol` over 40,000 instructions: below ISA v4 code generation cannot express the jump.
    let n = 40_000;
    let mut p = vec![i(0x61, 2, 1, 0, 0), i(0xb7, 0, 0, 0, 1), i(0x25, 2, 0, 1, 3), i(0xb7, 0, 0, 0, 2), i(0x25, 2, 0, 1, 5), i(0x06, 0, 0, 0, n)];
    p.extend((0..n).map(|_| i(0x0f, 0, 2, 0, 0)));
    p.push(i(0x95, 0, 0, 0, 0));
    let f = DefaultFacts::default();
    let e = compile(&p, &f, "isa=v3", "!phi").err().expect("code generation refuses the program");
    assert!(e.contains("jump out of range"), "{e}");
    let cands = list_candidates(&p, &f, "isa=v3", "!phi").unwrap();
    assert!(!cands.is_empty());
    let layout = Layout::new(vec![(0, "prog".into())], p.len() as u32);
    let recs = set_records(&cands, &(0..cands.len()).map(|k| (k, Variant::Full)).collect::<Vec<_>>());
    let (named, unnamed) = name_records("prog", &layout, &p, &recs);
    assert!(unnamed.is_empty() && named.len() == cands.len());
    for (r, c) in named.iter().zip(&cands) {
        assert_eq!(r.off, c.func + c.at);
        assert!(hints::valid_slot(&p, r.off));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// ELF: the section travels with the object; libbpf opens the result unchanged.

/// A section of [`tiny_object`]: name, type, flags, data, link, info, alignment, entry size.
type Sec = (u32, u32, u64, Vec<u8>, u32, u32, u64, u64);

/// A minimal BPF object: `xdp` section with one program `prog` (r0 = 2; exit), a `.text` subprogram `sub`, symbol
/// and string tables, a license, `.shstrtab` last.
fn tiny_object() -> Vec<u8> {
    let prog: Vec<u8> = [i(0xb7, 0, 0, 0, 2), i(0x95, 0, 0, 0, 0)].iter().flat_map(|x| x.to_u64().to_le_bytes()).collect();
    let text: Vec<u8> = [i(0xb7, 0, 0, 0, 1), i(0x95, 0, 0, 0, 0)].iter().flat_map(|x| x.to_u64().to_le_bytes()).collect();
    let strtab = b"\0prog\0sub\0".to_vec();
    let mut symtab = vec![0u8; 24];
    let sym = |name: u32, info: u8, shndx: u16, size: u64| -> Vec<u8> {
        let mut s = Vec::new();
        s.extend_from_slice(&name.to_le_bytes());
        s.push(info);
        s.push(0);
        s.extend_from_slice(&shndx.to_le_bytes());
        s.extend_from_slice(&0u64.to_le_bytes());
        s.extend_from_slice(&size.to_le_bytes());
        s
    };
    symtab.extend(sym(6, 0x02, 2, 16)); // sub: local FUNC in .text
    symtab.extend(sym(1, 0x12, 1, 16)); // prog: global FUNC in xdp
    let shstr = b"\0xdp\0.text\0license\0.symtab\0.strtab\0.shstrtab\0".to_vec();
    let name = |n: &str| -> u32 { shstr.windows(n.len() + 1).position(|w| &w[..n.len()] == n.as_bytes() && w[n.len()] == 0).unwrap() as u32 };
    let secs: Vec<Sec> = vec![
        (name("xdp"), 1, 0x6, prog, 0, 0, 8, 0),
        (name(".text"), 1, 0x6, text, 0, 0, 8, 0),
        (name("license"), 1, 0x3, b"GPL\0".to_vec(), 0, 0, 1, 0),
        (name(".symtab"), 2, 0, symtab, 5, 2, 8, 24),
        (name(".strtab"), 3, 0, strtab, 0, 0, 1, 0),
        (name(".shstrtab"), 3, 0, shstr.clone(), 0, 0, 1, 0),
    ];
    let mut out = vec![0u8; 64];
    let mut hdrs = vec![0u8; 64];
    for (nm, ty, fl, data, link, info, al, es) in &secs {
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let off = out.len() as u64;
        out.extend_from_slice(data);
        let mut h = Vec::new();
        h.extend_from_slice(&nm.to_le_bytes());
        h.extend_from_slice(&ty.to_le_bytes());
        h.extend_from_slice(&fl.to_le_bytes());
        h.extend_from_slice(&0u64.to_le_bytes());
        h.extend_from_slice(&off.to_le_bytes());
        h.extend_from_slice(&(data.len() as u64).to_le_bytes());
        h.extend_from_slice(&link.to_le_bytes());
        h.extend_from_slice(&info.to_le_bytes());
        h.extend_from_slice(&al.to_le_bytes());
        h.extend_from_slice(&es.to_le_bytes());
        hdrs.extend(h);
    }
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let shoff = out.len() as u64;
    out.extend(hdrs);
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // 64-bit
    out[5] = 1; // little-endian
    out[6] = 1;
    out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    out[18..20].copy_from_slice(&247u16.to_le_bytes()); // EM_BPF
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
    out[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    out[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
    out[0x3c..0x3e].copy_from_slice(&((secs.len() + 1) as u16).to_le_bytes());
    out[0x3e..0x40].copy_from_slice(&(secs.len() as u16).to_le_bytes());
    out
}

/// Programs of an in-memory object as libbpf opens it (no kernel involved).
fn libbpf_programs(elf: &[u8]) -> Option<Vec<(String, Vec<u64>)>> {
    let name = CString::new("t").unwrap();
    let opts = bpf::bpf_object_open_opts { sz: std::mem::size_of::<bpf::bpf_object_open_opts>() as _, object_name: name.as_ptr(), ..Default::default() };
    // SAFETY: libbpf C API on a buffer that outlives the object; the object is closed here.
    unsafe {
        bpf::libbpf_set_print(None);
        let obj = bpf::bpf_object__open_mem(elf.as_ptr().cast(), elf.len() as _, &opts);
        if obj.is_null() || bpf::libbpf_get_error(obj.cast()) != 0 {
            return None;
        }
        let mut out = Vec::new();
        let mut p = bpf::bpf_object__next_program(obj, std::ptr::null_mut());
        while !p.is_null() {
            let n = std::ffi::CStr::from_ptr(bpf::bpf_program__name(p)).to_string_lossy().into_owned();
            let raw = bpf::bpf_program__insns(p).cast::<u64>();
            let k = bpf::bpf_program__insn_cnt(p) as usize;
            out.push((n, (0..k).map(|j| raw.add(j).read_unaligned()).collect()));
            p = bpf::bpf_object__next_program(obj, p);
        }
        bpf::bpf_object__close(obj);
        Some(out)
    }
}

#[test]
fn the_section_is_added_replaced_and_removed_and_libbpf_still_opens_the_object() {
    let obj = tiny_object();
    let before = libbpf_programs(&obj).expect("the test object opens");
    assert_eq!(before.len(), 1);
    assert!(hints::elf_section(&obj, hints::SECTION).unwrap().is_none());
    let s1 = hints::encode(&[rec("prog", "prog", 0, 0)]);
    let with = hints::elf_set_section(&obj, hints::SECTION, Some(&s1)).unwrap();
    assert_eq!(hints::elf_section(&with, hints::SECTION).unwrap(), Some(&s1[..]));
    // Every byte of the original stays where it was, except the header's section table offset and count.
    for (k, (a, b)) in obj.iter().zip(&with).enumerate() {
        if !(0x28..0x30).contains(&k) && !(0x3c..0x3e).contains(&k) {
            assert_eq!(a, b, "byte {k}");
        }
    }
    assert_eq!(libbpf_programs(&with), Some(before.clone()), "same programs and instructions");
    let s2 = hints::encode(&[rec("prog", "prog", 1, 0), rec("prog", "sub", 0, 1)]);
    let replaced = hints::elf_set_section(&with, hints::SECTION, Some(&s2)).unwrap();
    assert_eq!(hints::elf_section(&replaced, hints::SECTION).unwrap(), Some(&s2[..]));
    assert_eq!(hints::decode(hints::elf_section(&replaced, hints::SECTION).unwrap().unwrap()).unwrap().len(), 2);
    assert_eq!(libbpf_programs(&replaced), Some(before.clone()));
    let removed = hints::elf_set_section(&replaced, hints::SECTION, None).unwrap();
    assert!(hints::elf_section(&removed, hints::SECTION).unwrap().is_none());
    assert_eq!(libbpf_programs(&removed), Some(before));
    assert_eq!(hints::elf_set_section(&obj, hints::SECTION, None).unwrap(), obj, "nothing to remove: unchanged");
    assert!(hints::elf_set_section(b"not an object", hints::SECTION, Some(&s1)).is_err());
}

#[test]
fn function_symbols_are_found_through_btf_ext() {
    // An object without .BTF/.BTF.ext names nothing.
    assert!(hints::elf_func_symbols(&tiny_object()).unwrap().is_empty());
    // .BTF: header + string table ".text"; .BTF.ext: func_info with one record (section .text, byte 0, type 7).
    let mut btf = Vec::new();
    btf.extend_from_slice(&0xeb9fu16.to_le_bytes());
    btf.push(1);
    btf.push(0);
    btf.extend_from_slice(&24u32.to_le_bytes());
    btf.extend_from_slice(&0u32.to_le_bytes());
    btf.extend_from_slice(&0u32.to_le_bytes());
    btf.extend_from_slice(&0u32.to_le_bytes());
    btf.extend_from_slice(&7u32.to_le_bytes());
    btf.extend_from_slice(b"\0.text\0");
    let mut ext = Vec::new();
    ext.extend_from_slice(&0xeb9fu16.to_le_bytes());
    ext.push(1);
    ext.push(0);
    ext.extend_from_slice(&32u32.to_le_bytes());
    ext.extend_from_slice(&0u32.to_le_bytes());
    ext.extend_from_slice(&20u32.to_le_bytes());
    ext.extend_from_slice(&[0u8; 16]);
    ext.extend_from_slice(&8u32.to_le_bytes()); // rec_size
    ext.extend_from_slice(&1u32.to_le_bytes()); // sec_name_off -> ".text"
    ext.extend_from_slice(&1u32.to_le_bytes()); // num_info
    ext.extend_from_slice(&0u32.to_le_bytes()); // insn_off (bytes)
    ext.extend_from_slice(&7u32.to_le_bytes()); // type_id
    let o = hints::elf_set_section(&tiny_object(), ".BTF", Some(&btf)).unwrap();
    let o = hints::elf_set_section(&o, ".BTF.ext", Some(&ext)).unwrap();
    let m = hints::elf_func_symbols(&o).unwrap();
    assert_eq!(m.get(&7).map(String::as_str), Some("sub"));
}
