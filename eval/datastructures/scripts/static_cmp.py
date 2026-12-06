#!/usr/bin/env python3
"""6.12 vs 7.2.8 static program sizes.  usage: python3 -I static_cmp.py <6.12 loadstats.jsonl> <7.2.8 loadstats.jsonl>"""
import json, sys, collections
def load(p):
    d = collections.defaultdict(dict)
    for l in open(p):
        if l.startswith('{'):
            r = json.loads(l)
            if r['kind'] == 'prog': d[r['v']][r['prog']] = r
    return d
a, b = load(sys.argv[1]), load(sys.argv[2])
vs = ['A', 'Ap', 'Ad', 'Ade', 'B', 'Bn', 'C', 'Cc', 'D', 'De', 'N']
progs = ['p_alloc', 'p_list_ins', 'p_list_find', 'p_list_del', 'p_bst_ins', 'p_bst_find', 'p_bst_del', 'p_ht_ins', 'p_ht_find', 'p_ht_del']
for key, title in (('jited_bytes', 'JITed x86-64 bytes'), ('xlated_insns', 'xlated instructions'), ('verified_insns', 'verifier instructions processed')):
    print(f'\n{title}: 6.12 / 7.2.8\n\n| prog | ' + ' | '.join(vs) + ' |\n|---|' + '---|' * len(vs))
    for p in progs:
        cs = []
        for v in vs:
            x, y = a[v].get(p), b[v].get(p)
            cs.append('-' if not x or not y else f'{x[key]} / {y[key]}')
        print(f'| {p} | ' + ' | '.join(cs) + ' |')
