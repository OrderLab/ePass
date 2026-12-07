#!/usr/bin/env python3
"""Compare hload RESULT lines: 6.12 ($HINTS_RESULTS) vs 7.2.8 ($HINTS_REF728, default hints/results/reference-7.2.8) per program.
   cmp72.py [-m REGEX] [--diff] [--short] NAME...      NAME = stock-<name> (without .txt)"""
import os, re, sys, argparse
def env(name):
    v = os.environ.get(name)
    if not v: sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HINTS_WORK = os.environ.get('HINTS_WORK') or os.path.join(env('EVAL_WORK'), 'hints')
# raw run output; to rebuild the tables from the committed data use HINTS_RESULTS=<eval>/hints/results/raw
R = (os.environ.get('HINTS_RESULTS') or os.path.join(HINTS_WORK, 'results')) + '/'
C = (os.environ.get('HINTS_REF728') or os.path.join(env('EVAL_ROOT'), 'hints', 'results', 'reference-7.2.8')) + '/'
U = R
ap = argparse.ArgumentParser()
ap.add_argument('-m', default='.')
ap.add_argument('--diff', action='store_true', help='only rows that differ')
ap.add_argument('--cdir', default=C)
ap.add_argument('--short', action='store_true')
ap.add_argument('names', nargs='+')
a = ap.parse_args()
def rd(path):
    out = {}
    order = []
    try:
        for l in open(path):
            if not l.startswith('RESULT'): continue
            d = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', l))
            out[d['prog']] = d; order.append(d['prog'])
    except FileNotFoundError:
        pass
    return out, order
if a.short:
    print('| prog | 6.12 verdict | 6.12 insns | 7.2.8 verdict | 7.2.8 insns | 6.12 message (if FAIL) |')
    print('|---|---|---|---|---|---|')
else:
    print('| prog | 6.12 verdict | 6.12 insns | 6.12 states | 6.12 message | 7.2.8 verdict | 7.2.8 insns | 7.2.8 message | same |')
    print('|---|---|---|---|---|---|---|---|---|')
nd = 0; nt = 0
for n in a.names:
    u, order = rd(U + n + '.txt')
    c, _ = rd(a.cdir + n + '.txt')
    for p in order:
        if not re.search(a.m, p): continue
        x = u[p]; y = c.get(p)
        mx = x.get('msg', '').strip('"').replace('|', '/')[:70]
        if y:
            my = y.get('msg', '').strip('"').replace('|', '/')[:70]
            same = (x['verdict'] == y['verdict'] and x['insns'] == y['insns'] and mx == my)
            row = [p, x['verdict'], x['insns'], x['total_states'], mx, y['verdict'], y['insns'], my, 'yes' if same else '**NO**']
        else:
            same = None
            row = [p, x['verdict'], x['insns'], x['total_states'], mx, '-', '-', '-', 'n/a']
        nt += 1
        if same is False: nd += 1
        if a.diff and same is not False: continue
        if a.short:
            row = [row[0], row[1], row[2], row[5], row[6], row[4]]
            if row[1] == 'FAIL' and row[5]: pass
            row[5] = row[5] if row[1] == 'FAIL' else ''
            if row[3] == '-' : row[3] = 'n/a (not run on 7.2.8)'
        print('| ' + ' | '.join(row) + ' |')
print(f'\n{nt} rows, {nd} differ from 7.2.8', file=sys.stderr)
