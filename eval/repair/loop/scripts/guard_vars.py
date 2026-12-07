#!/usr/bin/env python3
"""guard_vars.py: for every clamp item of the no-oracle repairs, the .bss variable its instruction addresses: walk back from
the item's instruction (same function) to the nearest `ld_imm64 rX, map_value(.bss) + OFF` (src_reg 2) and name the variable
at OFF (ELF symbol table of the object). Prints the original instruction for inspection."""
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

import json, os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from elf_bss import bss_syms
from analyze import read_bin, dec, starts_of, func_of
Q = OBJROOT
R = {json.loads(l)['id']: json.loads(l) for l in open('work/all.jsonl')}
out = {}
for l in open('stage/dt_jobs.txt'):
    t = l.split()
    if not t[0].startswith('cand__'): continue
    id_, obj, prog = t[0], t[2], t[3]
    jid = 'R__' + id_[len('cand__'):]
    ins = read_bin(f'raw/all/raw/{jid}.orig.bin'); st = starts_of(ins)
    syms = bss_syms(f'{Q}/{obj[2:]}')
    res = []
    for m in re.finditer(r'(size|ptr):(\d+):', R[jid]['after']['popt']):
        at = int(m.group(2)); f = func_of(st, at); var = None; k = at
        while k >= st[f]:
            c, d, s, o, imm = dec(ins[k])
            if c == 0x18 and s == 2 and k + 1 < len(ins):
                off = dec(ins[k + 1])[4]
                var = next((n for n, (a, z) in syms.items() if a <= off < a + z), f'off{off}'); break
            k -= 1
        c, d, s, o, imm = dec(ins[at])
        res.append({'item': m.group(0) + '..', 'at': at, 'func': f, 'var': var, 'ld_at': k, 'insn': f'code={c:#04x} dst=r{d} src=r{s} off={o} imm={imm}'})
    out[id_] = res
json.dump(out, open('work/guard_vars.json', 'w'), indent=1)
for k, v in out.items():
    print(k, [(x['at'], x['func'], x['var'], x['at'] - x['ld_at']) for x in v])
