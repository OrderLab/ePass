#!/usr/bin/env python3
"""nooracle_compare.py OUT.md: differential test without an analyser. Per candidate (repaired program, run by the runprog helper in a 6.12.120 guest) and its reference build
(the reference tree $EVAL_OBJS/ref, clang-21 -O2, loaded unmodified): input by input, retval, ctx_out (__sk_buff after the run) and every .bss
variable after the run, compared in each object's own layout (ELF symbol table: gcc orders .bss differently from clang).
'reaches X' = the run changed variable X: the guarded instructions are the increments of dtimes/errs (test_tc_dtime) and
counts/time (softirqs). softirqs: time[] accumulates ktime deltas, so only which elements changed is compared there."""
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

import glob, json, os, sys, collections
Q = OBJROOT
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from elf_bss import bss_syms
def load(f):
    r = {}
    for l in open(f):
        t = l.split()
        if t and t[0] == 'RUN': r[int(t[1])] = (t[2], t[5], t[6])
    return r
def split(obj, bss):
    b = bytes.fromhex(bss); return {n: b[o:o + s] for n, (o, s) in bss_syms(obj).items()}
jobs = [l.split() for l in open('stage/dt_jobs.txt')]
inpf = {j[0]: j[5] for j in jobs}
rows = []
for j in jobs:
    id_, tree, obj, prog = j[:4]
    if not id_.startswith('cand'): continue
    o = obj.split('/')[-1]
    refid = f'ref__{o}__{prog}'
    ref, cand = load(f'raw/dt/{refid}.txt'), load(f'raw/dt/{id_}.txt')
    inp = [l.split() for l in open(f'stage/{inpf[id_]}')]
    rinp = [l.split() for l in open(f'stage/{inpf[refid]}')]
    ro, co = f'{Q}/ref/{o}', f'{Q}/{obj[2:]}'
    soft = 'softirqs' in o
    n = len(inp); eq = 0; reach = collections.Counter(); reach_eq = collections.Counter(); diff = collections.Counter(); ex = []
    for k in range(n):
        (rr, rc, rb), (cr, cc, cb) = ref[k], cand[k]
        R, C = split(ro, rb), split(co, cb)
        R0, C0 = split(ro, rinp[k][2]), split(co, inp[k][2])
        if soft:
            R['time'] = bytes(int(R['time'][i:i + 8] != R0['time'][i:i + 8]) for i in range(0, 80, 8))
            C['time'] = bytes(int(C['time'][i:i + 8] != C0['time'][i:i + 8]) for i in range(0, 80, 8))
            R0['time'] = C0['time'] = bytes(10)
        same = rr == cr and rc == cc and R == C
        eq += same
        for v in C:
            if v != 'test' and C[v] != C0[v]:
                reach[v] += 1; reach_eq[v] += same
        if not same:
            diff['ret' if rr != cr else ('ctx' if rc != cc else 'bss')] += 1
            if len(ex) < 2: ex.append(k)
    rows.append((id_, n, eq, dict(reach), dict(reach_eq), dict(diff), ex))
with open(sys.argv[1], 'w') as f:
    f.write('| candidate (repaired, 6.12.120) | inputs | equal to the reference build (retval, ctx_out, every .bss variable) | inputs reaching a guarded variable (per variable) | of those equal | differences |\n|---|---|---|---|---|---|\n')
    for r in rows:
        f.write(f'| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5] or "none"} |\n')
print(open(sys.argv[1]).read())
