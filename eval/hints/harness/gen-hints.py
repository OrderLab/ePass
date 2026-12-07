#!/usr/bin/env python3
"""Generate hint files (hints/<prog>.hint) for the hint experiments from the
bytecode dumps ($HINTS_WORK/progs/out/*.dis). Hint file format: see harness/hload.c.
Writes $HINTS_WORK/gen/hints/<prog>.hint; the committed copies are in hints/records/ (which also holds the hand-written records)."""
import re
import os, sys
def env(name):
    v = os.environ.get(name)
    if not v: sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HINTS_WORK = os.environ.get('HINTS_WORK') or os.path.join(env('EVAL_WORK'), 'hints')
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from insn import parse

OUT = HINTS_WORK + '/gen/hints'
os.makedirs(OUT, exist_ok=True)

def w(name, lines):
    with open(f'{OUT}/{name}.hint', 'w') as f:
        f.write('\n'.join(lines) + '\n')

def mg_hints(dis, func, bounds):
    """one GENERALIZE hint per may_goto insn: the counter register (the
    register added to a pointer in the loop body) lies in [0, bound-1]."""
    rows = parse(f'{HINTS_WORK}/progs/out/{dis}.dis', func)
    mgs = [i for i, t in rows if t.startswith('may_goto')]
    assert len(mgs) == len(bounds), (func, mgs, bounds)
    regs = []
    # counter register: the register added to a pointer in the loop body
    for mi in mgs:
        for i, t in rows:
            m = re.match(r'r(\d+) \+= r(\d+)$', t)
            if m:
                regs.append(int(m.group(2))); break
    return [f'{mi} r{r} 0 {b - 1}' for mi, r, b in zip(mgs, regs, bounds)]

# L3a / L3b: single counted loop with may_goto (arr[i])
for n in (100, 1000, 10000, 100000, 1000000):
    w(f'l3a_{n}', mg_hints('l3', f'l3a_{n}', [n]))
    w(f'l3b_{n}', mg_hints('l3', f'l3b_{n}', [n]))
for n in (100000,):
    w(f'rt_mg_{n}', mg_hints('rt', f'rt_mg_{n}', [n]))
w('rt_mg_50000', mg_hints('rt', 'rt_mg_50000', [50000]))
w('rt_mg_1000000', mg_hints('rt', 'rt_mg_1000000', [1000000]))
# L3e nested: outer loop counter first, inner counter second (grid[i][j])
import subprocess
def sym(obj, name):
    out = subprocess.check_output([env('EVAL_LLVM_BIN') + '/llvm-readelf', '-s', f'{HINTS_WORK}/progs/out/{obj}.o'], text=True)
    for l in out.splitlines():
        f = l.split()
        if len(f) >= 8 and f[7] == name:
            return int(f[1], 16)
    raise KeyError(name)
GRID = sym('l3', 'grid')
for n, m in ((10, 10), (100, 100), (1000, 1000)):
    rows = parse(f'{HINTS_WORK}/progs/out/l3.dis', f'l3e_{n}x{m}')
    mgs = [i for i, t in rows if t.startswith('may_goto')]
    # clang strength-reduced grid[i][j]: r2 is a PTR_TO_MAP_VALUE induction variable
    w(f'l3e_{n}x{m}', [f'{mgs[0]} r1 0 {n - 1}', f'{mgs[0]} r2 {GRID} {GRID + 1000 * (n - 1)}',
                       f'{mgs[1]} r3 0 {m - 1}'])
    # scalar-only variant (pointer induction variable left alone): expected to fail
    w(f'l3e_{n}x{m}_scalar', [f'{mgs[0]} r1 0 {n - 1}', f'{mgs[1]} r3 0 {m - 1}'])

# L6a: second bounded variable (off) carried through the loop; may_goto at the head
for mx in (256, 1024, 4096, 16384, 65535, 131072, 262144):
    rows = parse(f'{HINTS_WORK}/progs/out/l6.dis', f'l6a_{mx}')
    mg = [i for i, t in rows if t.startswith('may_goto')][0]
    w(f'l6a_{mx}', [f'{mg} r1 0 {mx}'])
w('rt_mg_50000', mg_hints('rt', 'rt_mg_50000', [50000]))

# L3f: nested loops with scalar-only loop-carried values
for n, m in ((10, 10), (100, 100), (1000, 1000)):
    rows = parse(f'{HINTS_WORK}/progs/out/l2h.dis', f'l3f_{n}x{m}')
    mgs = [i for i, t in rows if t.startswith('may_goto')]
    w(f'l3f_{n}x{m}', [f'{mgs[0]} r1 0 {n - 1}', f'{mgs[1]} r3 0 {m - 1}'])

# L1 plain loops (no may_goto): hint at the loop header -> expected "infinite loop detected"
for n in (100, 1000, 10000):
    rows = parse(f'{HINTS_WORK}/progs/out/l1.dis', f'l1_{n}')
    for i, t in rows:
        m = re.match(r'goto -0x([0-9a-f]+) ', t)
        if m:
            hdr = i + 1 - int(m.group(1), 16)
            w(f'l1_{n}', [f'{hdr} r1 0 {n - 1}'])

# P1: GENERALIZE the accumulator at every merge point (target of the forward
# goto that ends the 'then' arm): after diamond k acc lies in [0, 2^(k+1)-1].
def p1_hints(func):
    rows = parse(f'{HINTS_WORK}/progs/out/p1.dis', func)
    d = dict(rows)
    lines = []; k = 0
    for i, t in rows:
        m = re.match(r'goto \+0x([0-9a-f]+) ', t)
        if m:
            tgt = i + 1 + int(m.group(1), 16)
            prev = d[i - 1]
            r = re.match(r'r(\d+) \+= 0x', prev)
            assert r, (func, i, prev)
            lines.append(f'{tgt} r{r.group(1)} 0 {(1 << (k + 1)) - 1}')
            k += 1
    return lines
for K in (4, 6, 8, 10, 12, 14, 15, 16, 17, 18, 20, 24):
    w(f'p1x_{K}', p1_hints(f'p1x_{K}'))
print('hint files:', len(os.listdir(OUT)))
