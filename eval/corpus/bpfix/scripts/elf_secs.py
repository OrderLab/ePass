#!/usr/bin/env python3
"""List executable (SHF_EXECINSTR) section names and sizes of ELF64LE objects: elf_secs.py out.tsv obj..."""
import struct, sys
def secs(path):
    b = open(path, "rb").read()
    shoff, = struct.unpack_from("<Q", b, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", b, 0x3a)
    def sh(i):
        o = shoff + i * shentsize
        name, typ, flags, addr, off, size = struct.unpack_from("<IIQQQQ", b, o)
        return name, typ, flags, off, size
    _, _, _, stroff, _ = sh(shstrndx)
    res = []
    for i in range(shnum):
        name, typ, flags, off, size = sh(i)
        e = b.index(b"\0", stroff + name)
        nm = b[stroff + name:e].decode()
        if typ == 1 and flags & 4:
            res.append((nm, size // 8))
    return res
out = open(sys.argv[1], "w")
import os
for p in sys.argv[2:]:
    c = os.path.basename(p)[:-2]
    for nm, n in secs(p):
        out.write(f"{c}\t{nm}\t{n}\n")
