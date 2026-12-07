#!/usr/bin/env python3
"""scan_may_goto.py OUT.tsv DIR_OR_OBJ... : find BPF objects that contain the may_goto opcode (BPF_JMP|BPF_JCOND = 0xe5, src_reg = 0)
in executable sections, with a proper instruction walk (ld_imm64 is two slots). One row per (object, section, function symbol):
path<TAB>sha256<TAB>section<TAB>function<TAB>n_may_goto<TAB>offsets (comma list of the jump offsets)<TAB>section_insns"""
import sys, os, struct, hashlib
def elf_sections(b):
    if b[:4] != b'\x7fELF' or b[4] != 2 or b[5] != 1: return None
    shoff, = struct.unpack_from('<Q', b, 0x28); shentsize, shnum, shstrndx = struct.unpack_from('<HHH', b, 0x3A)
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from('<IIQQQQIIQQ', b, o)
        secs.append(dict(name=name, type=typ, flags=flags, off=off, size=size, link=link, entsize=entsize, idx=i))
    stro = secs[shstrndx]['off']
    for s in secs:
        e = b.index(b'\0', stro + s['name']); s['name'] = b[stro + s['name']:e].decode('latin1')
    return secs
def symbols(b, secs):
    out = []
    for s in secs:
        if s['type'] == 2:  # SYMTAB
            st = secs[s['link']]['off']
            for k in range(s['size'] // 24):
                nm, info, other, shndx, val, size = struct.unpack_from('<IBBHQQ', b, s['off'] + k * 24)
                e = b.index(b'\0', st + nm); name = b[st + nm:e].decode('latin1')
                if (info & 0xf) == 2 and shndx < len(secs): out.append((shndx, val, size, name))
    return out
def scan(path):
    b = open(path, 'rb').read()
    secs = elf_sections(b)
    if secs is None: return []
    syms = symbols(b, secs); rows = []
    for s in secs:
        if s['type'] != 1 or not (s['flags'] & 4) or s['size'] % 8: continue
        n = s['size'] // 8; i = 0; hits = []
        while i < n:
            code, rg, off, imm = struct.unpack_from('<BBhi', b, s['off'] + i * 8)
            if code == 0xe5 and (rg >> 4) == 0 and (rg & 0xf) == 0: hits.append((i, off, imm))
            i += 2 if code == 0x18 else 1
        if not hits: continue
        fs = sorted((v // 8, sz // 8, nm) for (sh, v, sz, nm) in syms if sh == s['idx'])
        per = {}
        for (i, off, imm) in hits:
            f = next((nm for (st, sz, nm) in fs if st <= i < st + max(sz, 1)), s['name'])
            per.setdefault(f, []).append((i, off, imm))
        for f, h in per.items():
            rows.append((path, hashlib.sha256(b).hexdigest()[:16], s['name'], f, len(h), ','.join(f'{o}' + (f'/imm{m}' if m else '') for (_, o, m) in h), n))
    return rows
if __name__ == '__main__':
    out = sys.argv[1]; paths = []
    for a in sys.argv[2:]:
        if os.path.isdir(a):
            for r, d, fl in os.walk(a):
                paths += [os.path.join(r, f) for f in fl if f.endswith('.o')]
        else: paths.append(a)
    n = 0
    with open(out, 'w') as o:
        for p in sorted(paths):
            try: rows = scan(p)
            except Exception as e:
                print('ERR', p, e, file=sys.stderr); continue
            for r in rows: o.write('\t'.join(map(str, r)) + '\n'); n += 1
    print(len(paths), 'objects scanned,', n, 'rows')
