"""Minimal ELF64 little-endian reader for BPF objects: function symbols and their instructions."""
import struct


def functions(path):
    """{name: [(code, dst, src, off, imm), ...]} for every FUNC symbol with a size."""
    b = open(path, 'rb').read()
    shoff, = struct.unpack_from('<Q', b, 0x28)
    shnum, shstrndx = struct.unpack_from('<HH', b, 0x3c)
    secs = []
    for k in range(shnum):
        nm, ty, fl, ad, off, sz, link, info, al, es = struct.unpack_from('<IIQQQQIIQQ', b, shoff + k * 64)
        secs.append((nm, ty, off, sz, link))
    out = {}
    for nm, ty, off, sz, link in secs:
        if ty != 2:
            continue
        strs = b[secs[link][2]:secs[link][2] + secs[link][3]]
        for j in range(sz // 24):
            st_name, info, other, shndx, val, size = struct.unpack_from('<IBBHQQ', b, off + j * 24)
            if info & 0xf != 2 or not size or shndx >= len(secs):
                continue
            name = strs[st_name:strs.index(b'\0', st_name)].decode()
            so = secs[shndx][2] + val
            ins = []
            for q in range(size // 8):
                code, regs, o, imm = struct.unpack_from('<BBhi', b, so + q * 8)
                ins.append((code, regs & 0xf, regs >> 4, o, imm))
            out[name] = ins
    return out
