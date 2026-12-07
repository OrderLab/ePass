#!/usr/bin/env python3
"""The `memleak` row of the portability results: reference programs of lbt/memleak.bpf.o that no clang rebuild loads on a kernel
(stock v1..v4) but ePass with the default pipeline does (clang emits a fetching atomic for __sync_fetch_and_sub at every -mcpu).

usage: python3 -I memleak-count.py <results-dir>     (results-dir = $PORT_RES; classify.py has made <k>/matrix.csv of the base flow and
                                                       lowerings/<k>/matrix.csv of the lowerings flow)
"""
import csv, collections, sys
if len(sys.argv) < 2:
    sys.exit('usage: python3 -I memleak-count.py <results-dir>')
R = sys.argv[1]
def load(p):
    d = collections.defaultdict(dict)
    for r in csv.DictReader(open(p)): d[r['tag']][(r['obj'], r['prog'])] = r
    return d
ok = lambda d, t, x: d.get(t, {}).get(x, {}).get('stage') == 'ok'
ref = {x for x, r in load(f'{R}/d13/matrix.csv')['stock-v4'].items() if r['stage'] == 'ok'}
mem = sorted(x for x in ref if x[0] == 'lbt/memleak.bpf.o')
print(f'reference programs of memleak: {len(mem)}')
print('| kernel | no rebuild loads | of those, ePass loads | stock v1 loads | ePass loads |'); print('|---|---:|---:|---:|---:|')
for k, name, L in (('u2004', '5.4', 3), ('d11', '5.10', 3), ('u2204', '5.15', 3), ('d12', '6.1', 3), ('u2404', '6.8', 4)):
    base = load(f'{R}/{k}/matrix.csv'); low = load(f'{R}/lowerings/{k}/matrix.csv')
    none = [x for x in mem if not any(ok(base, t, x) for t in ('stock-v4', 'stock-v3', 'stock-v2', 'stock-v1'))]
    both = [x for x in none if ok(low, f'epass-v4-isa{L}', x)]
    print(f'| {name} | {len(none)} | {len(both)} | {sum(ok(base, "stock-v1", x) for x in mem)} | {sum(ok(low, f"epass-v4-isa{L}", x) for x in mem)} |')
