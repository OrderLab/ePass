#!/usr/bin/env python3
"""elf_bss.py OBJ...: offsets and sizes of the variables in .bss (ELF64 LE symbol table), as JSON {obj: {name: [off, size]}}."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


EVAL_ROOT = env("EVAL_ROOT")
LOOP_WORK = _os.path.join(env("EVAL_RAW"), "repair", "loop")
_os.makedirs(LOOP_WORK, exist_ok=True)
_os.chdir(LOOP_WORK)       # the scripts use the relative directories stage/ raw/ work/ results/ below this directory
OBJROOT = env("EVAL_OBJS")

import json, struct, sys
def bss_syms(path):
    b = open(path, 'rb').read()
    shoff, = struct.unpack_from('<Q', b, 0x28); shentsize, shnum, shstrndx = struct.unpack_from('<HHH', b, 0x3a)
    secs = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + i * shentsize) for i in range(shnum)]
    shstr = secs[shstrndx]
    name = lambda off, tab: b[tab[4] + off:b.index(b'\0', tab[4] + off)].decode()
    names = [name(s[0], shstr) for s in secs]
    bss = names.index('.bss')
    symtab = next(s for s in secs if s[1] == 2); strtab = secs[symtab[6]]
    out = {}
    for i in range(symtab[5] // 24):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', b, symtab[4] + i * 24)
        if st_shndx == bss and st_info & 0xf == 1:
            out[name(st_name, strtab)] = [st_value, st_size]
    return out
if __name__ == '__main__':
    print(json.dumps({p: bss_syms(p) for p in sys.argv[1:]}, indent=1))
