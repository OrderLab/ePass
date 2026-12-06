#!/usr/bin/env python3
"""verdict matrix: for each CMD line of the mut/mut2/neg logs, the verdict on each test kernel."""
import os, re, sys
def env(name):
    v = os.environ.get(name)
    if not v: sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HINTS_WORK = os.environ.get('HINTS_WORK') or os.path.join(env('EVAL_WORK'), 'hints')
# raw run output; to rebuild the tables from the committed data use HINTS_RESULTS=<eval>/hints/results/raw
R = (os.environ.get('HINTS_RESULTS') or os.path.join(HINTS_WORK, 'results')) + '/'
tags = sys.argv[1].split(',')
sets = sys.argv[2].split(',')
rows = {}
order = []
for t in tags:
    for s in sets:
        try:
            lines = open(f'{R}vm-{s}-{t}.log', errors='replace').read().splitlines()
        except FileNotFoundError:
            continue
        cmd = None
        for l in lines:
            if l.startswith('CMD '):
                cmd = (s, l[4:])
            elif l.startswith('RESULT') and cmd:
                d = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', l))
                v = 'ACC' if d['verdict'] == 'OK' else 'rej'
                key = ('', cmd[1])
                if key not in rows:
                    rows[key] = {}
                    order.append(key)
                rows[key][t] = v
                cmd = None
print('| test (hload args) | ' + ' | '.join(tags) + ' |')
print('|---|' + '---|' * len(tags))
only_diff = len(sys.argv) > 3 and sys.argv[3] == 'diff'
for k in order:
    r = rows[k]
    vals = [r.get(t, '-') for t in tags]
    if only_diff and len(set(vals)) == 1:
        continue
    print(f'| {k[1].replace("-l 4 ", "", 1)[:80]} | ' + ' | '.join(vals) + ' |')
