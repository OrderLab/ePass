#!/usr/bin/env python3
"""Render RESULT lines of hload as a markdown table.
   tab.py [-m REGEX] [-x] FILE...   (-x: show hint columns)"""
import re, sys, argparse
ap = argparse.ArgumentParser()
ap.add_argument('-m', default='.')
ap.add_argument('-x', action='store_true')
ap.add_argument('files', nargs='+')
a = ap.parse_args()
rows = []
for f in a.files:
    for l in open(f):
        if not l.startswith('RESULT'):
            continue
        d = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', l))
        if not re.search(a.m, d['prog']):
            continue
        rows.append(d)
hdr = ['prog', 'verdict', 'insns', 'states', 'peak', 'max/insn', 'vtime us']
if a.x:
    hdr += ['hints', 'applied', 'ignored']
hdr.append('message')
print('| ' + ' | '.join(hdr) + ' |')
print('|' + '---|' * len(hdr))
for d in rows:
    c = [d['prog'], d['verdict'], d['insns'], d['total_states'], d['peak_states'],
         d['max_states_per_insn'], d['vtime_us']]
    if a.x:
        c += [d.get('hints', '-'), d.get('applied', '-'), d.get('ignored', '-')]
    c.append(d.get('msg', '').strip('"').replace('|', '/'))
    print('| ' + ' | '.join(c) + ' |')
