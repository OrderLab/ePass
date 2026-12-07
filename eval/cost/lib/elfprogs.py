"""Minimal ELF64 reader for BPF objects: per-function instruction bytes.

prog_funcs(path) -> {name: dict(section, insns, sha1)} for every STT_FUNC
symbol with a size (programs and subprograms). No external dependencies.
"""
import hashlib, struct


def _sections(data):
    e_shoff, = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        name, typ, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, off)
        secs.append(dict(name_off=name, type=typ, offset=offset, size=size, link=link, entsize=entsize))
    strtab = secs[e_shstrndx]
    for s in secs:
        s["name"] = _cstr(data, strtab["offset"] + s["name_off"])
    return secs


def _cstr(data, off):
    end = data.index(b"\0", off)
    return data[off:end].decode(errors="replace")


def prog_funcs(path):
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF":
        return {}
    secs = _sections(data)
    out = {}
    for s in secs:
        if s["type"] != 2:  # SHT_SYMTAB
            continue
        strs = secs[s["link"]]
        for i in range(s["size"] // 24):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, s["offset"] + i * 24)
            if (st_info & 0xF) != 2 or st_size == 0 or st_shndx == 0 or st_shndx >= len(secs):
                continue
            sec = secs[st_shndx]
            name = _cstr(data, strs["offset"] + st_name)
            code = data[sec["offset"] + st_value: sec["offset"] + st_value + st_size]
            out[name] = dict(section=sec["name"], insns=st_size // 8,
                             sha1=hashlib.sha1(code).hexdigest()[:16])
    return out


def has_bpf_calls(path, name):
    """True if function @name contains a BPF_PSEUDO_CALL (call with src_reg=1)
    or a callback reference (ld_imm64 with src_reg=4, BPF_PSEUDO_FUNC)."""
    data = open(path, "rb").read()
    secs = _sections(data)
    for s in secs:
        if s["type"] != 2:
            continue
        strs = secs[s["link"]]
        for i in range(s["size"] // 24):
            st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, s["offset"] + i * 24)
            if (st_info & 0xF) != 2 or _cstr(data, strs["offset"] + st_name) != name:
                continue
            sec = secs[st_shndx]
            code = data[sec["offset"] + st_value: sec["offset"] + st_value + st_size]
            for j in range(0, len(code), 8):
                op, regs = code[j], code[j + 1]
                if op == 0x85 and (regs >> 4) == 1:
                    return True
                if op == 0x18 and (regs >> 4) == 4:
                    return True
    return False
