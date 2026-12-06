#!/usr/bin/env python3
import re, sys, statistics as st
rows = {}
for l in open(sys.argv[1]):
    if l.startswith('#'): continue
    m = re.match(r'RESULT prog=(\S+) verdict=(\S+) err=(\S+) insns=(\d+)', l)
    if m:
        rows.setdefault(m.group(1), {'v': m.group(2), 'insns': int(m.group(4)), 'ns': [], 'ret': set()}); continue
    m = re.match(r'TESTRUN prog=(\S+) err=(\S+) retval=(\d+) repeat=(\d+) duration_ns=(\d+)', l)
    if m:
        n = int(m.group(1).split('_')[-1]); d = int(m.group(5))
        rows[m.group(1)]['ns'].append(d / n); rows[m.group(1)]['ret'].add(int(m.group(3)))
print('| program | verdict | verifier insns | runs | ns/iter median | min | max | retval |')
print('|---|---|---|---|---|---|---|---|')
for p, r in rows.items():
    ns = r['ns']
    if ns:
        print(f"| {p} | {r['v']} | {r['insns']} | {len(ns)} | {st.median(ns):.3f} | {min(ns):.3f} | {max(ns):.3f} | {','.join(map(str,sorted(r['ret'])))} |")
    else:
        print(f"| {p} | {r['v']} | {r['insns']} | 0 | - | - | - | - |")
