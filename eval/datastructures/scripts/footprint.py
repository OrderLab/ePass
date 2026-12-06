#!/usr/bin/env python3
"""Map memory per backend (kernel's own memlock figure of every map of the object, fdinfo), 6.12 vs 7.2.8.  usage: footprint.py bpf_r1.jsonl E_bpf_r1.jsonl"""
import json, sys, collections
def load(p):
    tot = {}; maps = collections.defaultdict(list)
    for l in open(p):
        if not l.startswith('{'): continue
        r = json.loads(l)
        if r['kind'] == 'maps_total': tot[r['v']] = r['memlock']
        elif r['kind'] == 'map': maps[r['v']].append((r['map'], r['type'], r['value_size'], r['max_entries'], r['memlock']))
    return tot, maps
a, am = load(sys.argv[1]); b, bm = load(sys.argv[2])
print('| backend | maps memlock 6.12 (KiB) | maps memlock 7.2.8 (KiB) | largest map(s) on 6.12 |')
print('|---|---|---|---|')
for v in ['A', 'Ap', 'Ad', 'Ade', 'B', 'Bn', 'C', 'Cc', 'D', 'De', 'N', 'Bch', 'Ach']:
    big = sorted(am[v], key=lambda m: -m[4])[:2]
    print(f'| {v} | {a.get(v, 0) / 1024:.0f} | {(b.get(v, 0) / 1024):.0f} | ' + ', '.join(f'{m[0]} {m[4] / 1024:.0f}' for m in big) + ' |')
print('\n(arena maps report memlock 0 in fdinfo on both kernels; arena pages are populated on demand and are not in this figure)')
