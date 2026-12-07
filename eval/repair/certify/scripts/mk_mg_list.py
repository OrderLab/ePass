#!/usr/bin/env python3
"""mk_mg_list.py : list (object, program) pairs of every object under the three corpora that contains may_goto.
program = global FUNC symbol in an executable section that is not .text (libbpf program name)."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the certificate runs (raw output in results/raw, generated lists and tables in results/)
W = env("CERTIFY_WORK", _os.path.join(env("EVAL_RAW"), "repair", "certify"))
SCRIPTS = _os.path.dirname(_os.path.abspath(__file__))

import sys, struct, os
sys.path.insert(0, SCRIPTS)
from scan_may_goto import elf_sections, symbols
# object directories to scan: the reference tree of the compiler matrix, and optionally the portability reference set (EVAL_MG_SRC_W)
# and the reference set built against the 7.2.8 tree (EVAL_MG_SRC_D); scan_may_goto.py must have been run on each (results/mg/scan_<k>.tsv)
srcs = {'Q': env('EVAL_OBJS') + '/ref'}
for _k in ('W', 'D'):
    if _os.environ.get('EVAL_MG_SRC_' + _k):
        srcs[_k] = _os.environ['EVAL_MG_SRC_' + _k]
import csv
hits = {}
for k in srcs:
    for l in open(f'{W}/results/mg/scan_{k}.tsv'):
        f = l.split('\t'); hits.setdefault(f[0], 0); hits[f[0]] += int(f[4])
rows = []
for p, n in sorted(hits.items()):
    if not any(p.startswith(srcs[k] + '/') for k in srcs): continue
    b = open(p, 'rb').read(); secs = elf_sections(b); syms = symbols(b, secs)
    progs = sorted({nm for (sh, v, sz, nm) in syms if (secs[sh]['flags'] & 4) and secs[sh]['name'] != '.text'})
    for pr in progs: rows.append((p, pr, n))
with open(f'{W}/results/mg/mg_progs.tsv', 'w') as o:
    for p, pr, n in rows: o.write(f'{p}\t{pr}\t{n}\n')
print(len({r[0] for r in rows}), 'objects', len(rows), 'programs')
