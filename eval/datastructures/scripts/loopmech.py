#!/usr/bin/env python3
"""may_goto loops (B, C, Cc, D, De, Bn) vs open-coded-iterator loops (the *66 objects, the same source built for 6.6) on 6.12, same process, interleaved.
usage: loopmech.py results/loopmech_r1.jsonl,..."""
import json, sys, statistics as st, collections
files = sys.argv[1].split(',')
by = collections.defaultdict(list)
for fi, p in enumerate(files):
    for l in open(p):
        if l.startswith('{'):
            r = json.loads(l)
            if r['kind'] == 'res' and 'nsop' in r and r['ns']:
                by[(r['op'], r['v'], fi)].append(r['nsop'])
ops = ['alloc_free_pair', 'list_ins', 'list_find', 'listS_find', 'bst_ins', 'bst_find', 'bst_del', 'ht_ins', 'ht_find', 'ht_del']
print('| op | ' + ' | '.join(f'{v}66 / {v}' for v in ['B', 'Bn', 'C', 'Cc', 'D', 'De']) + ' |')
print('|---|' + '---|' * 6)
for o in ops:
    cs = []
    for v in ['B', 'Bn', 'C', 'Cc', 'D', 'De']:
        rs = []
        for fi in range(len(files)):
            a, b = by.get((o, v + '66', fi)), by.get((o, v, fi))
            if a and b: rs.append(st.median(a) / st.median(b))
        cs.append(f'{st.median(rs):.2f} [{min(rs):.2f}..{max(rs):.2f}]' if rs else '-')
    print(f'| {o} | ' + ' | '.join(cs) + ' |')
