#!/usr/bin/env python3
"""add_linux612_column.py [reverse_table.txt] > table_with_612.txt

Appends the verdict of the stock Linux 6.12.120 verifier to every row of results/reverse_table.txt (which holds the Linux 7.2.8
verdicts and the PREVAIL verdicts, written by reverse_table.py). The 6.12 verdicts are read from the RESULT lines of the stock
runs in hints/results/raw/stock-{l1,p1,p2,p2n}.txt (override the directory with HINTS_RESULTS)."""
import os, re, sys

def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v

root = env('EVAL_ROOT')
res = os.environ.get('HINTS_RESULTS') or os.path.join(root, 'hints', 'results', 'raw')
lin = {}
for f in ('l1', 'p1', 'p2', 'p2n'):
    for l in open(os.path.join(res, f'stock-{f}.txt')):
        m = re.match(r'RESULT prog=(\S+) verdict=(\S+) .*insns=(\d+)', l)
        if m:
            msg = re.search(r'msg="([^"]*)"', l)
            lin[m.group(1)] = (m.group(2), int(m.group(3)), msg.group(1) if msg else '')
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, 'prevail', 'results', 'reverse_table.txt')
lines = open(src).read().splitlines()
for i, line in enumerate(lines):
    if i == 0:
        print(line.rstrip() + '  Linux 6.12.120')
        continue
    prog = line.split()[0] if line.strip() else ''
    l = lin.get(prog)
    if prog and prog[0] != '=' and l:
        extra = '; ' + l[2][:40] if l[2] else ''
        print(line.rstrip() + '  %s (%d insns%s)' % (l[0], l[1], extra))
    elif prog and prog[0] != '=':
        print(line.rstrip() + '  not measured')
    else:
        print(line)
