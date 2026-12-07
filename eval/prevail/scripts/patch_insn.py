#!/usr/bin/env python3
"""patch_insn.py <in.o> <out.o> <function> <slot> [--opcode 0xNN] [--regs 0xNN] [--off N] [--imm N]
Overwrites fields of one BPF instruction slot (8 bytes) of <function> in a copy of the ELF object. In-place only: no instruction is inserted or removed.
slot numbering = instruction slots from the start of the function (lddw uses two slots), as printed by llvm-objdump / prevail --asm."""
import sys, struct, shutil
def main():
    a = sys.argv[1:]
    src, dst, fn, slot = a[0], a[1], a[2], int(a[3])
    opts = {a[i]: a[i + 1] for i in range(4, len(a), 2)}
    b = bytearray(open(src, 'rb').read())
    assert b[:4] == b'\x7fELF' and b[4] == 2 and b[5] == 1
    shoff, = struct.unpack_from('<Q', b, 0x28); shentsize, shnum, shstrndx = struct.unpack_from('<HHH', b, 0x3A)
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from('<IIQQQQIIQQ', b, o)
        secs.append(dict(name=name, type=typ, off=off, size=size, link=link, entsize=entsize))
    stro = secs[shstrndx]['off']
    def sname(n, base): 
        e = b.index(b'\0', base + n); return bytes(b[base + n:e]).decode()
    for s in secs: s['sname'] = sname(s['name'], stro)
    symtab = [s for s in secs if s['type'] == 2][0]
    strtab = secs[symtab['link']]
    found = None
    for i in range(symtab['size'] // 24):
        o = symtab['off'] + i * 24
        n, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', b, o)
        if sname(n, strtab['off']) == fn and (info & 0xf) == 2:
            found = (shndx, value); break
    assert found, 'function symbol not found'
    sec = secs[found[0]]
    pos = sec['off'] + found[1] + slot * 8
    old = bytes(b[pos:pos + 8])
    if '--opcode' in opts: b[pos] = int(opts['--opcode'], 0)
    if '--regs' in opts: b[pos + 1] = int(opts['--regs'], 0)
    if '--off' in opts: struct.pack_into('<h', b, pos + 2, int(opts['--off'], 0))
    if '--imm' in opts: struct.pack_into('<i', b, pos + 4, int(opts['--imm'], 0))
    open(dst, 'wb').write(b)
    print('patched %s:%s slot %d (section %s, file offset 0x%x): %s -> %s' % (dst, fn, slot, sec['sname'], pos, old.hex(), bytes(b[pos:pos + 8]).hex()))
main()
