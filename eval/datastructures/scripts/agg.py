#!/usr/bin/env python3
"""Aggregate dsbench JSON lines.  usage: agg.py results/run.jsonl [--order A,Ap,B,...] [--ratio A]"""
import sys, json, statistics as st, collections
args = sys.argv[1:]
paths = args[0].split(",")
order = None; ratio_to = None; ops_sel = None; derive = False; perround = None; cvs = False
i = 1
while i < len(args):
    if args[i] == '--order': order = args[i+1].split(','); i += 2
    elif args[i] == '--ratio': ratio_to = args[i+1]; i += 2
    elif args[i] == '--ops': ops_sel = args[i+1].split(','); i += 2
    elif args[i] == '--derive': derive = True; i += 1
    elif args[i] == '--per-round': perround = args[i+1].split(','); i += 2
    elif args[i] == '--cv': cvs = True; i += 1
    else: i += 1
rows = collections.defaultdict(list)   # (op, v) -> [nsop]
byfile = collections.defaultdict(list)  # (op, v, fileidx) -> [nsop]
meta = {}
chk = collections.defaultdict(set)     # (op) -> {(sum,aux,err)}
bad = []
safety = []
def lines():
    for fi, pth in enumerate(paths):
        for l in open(pth): yield fi, l
for fi, line in lines():
    line = line.strip()
    if not line.startswith('{'): continue
    r = json.loads(line)
    if r['kind'] == 'res' and 'nsop' in r and r['ns'] != 0:
        rows[(r['op'], r['v'])].append(r['nsop'])
        byfile[(r['op'], r['v'], fi)].append(r['nsop'])
        meta[r['op']] = r['unit']
        if r['err'] != 0 and r['op'] not in ('alloc_fresh',):
            bad.append((r['v'], r['op'], r['rep'], r['err']))
        if r['op'] in ('list_find','bst_find','ht_find','listS_find'):
            chk[r['op']].add((r['v'], r['sum'], r['aux']))
    elif r['kind'] == 'safety':
        safety.append(r)
if derive:
    # allocator-free structure cost: insert minus a fresh bump allocation, delete minus a free
    for (o, v) in list(rows):
        base = {'list_ins':'alloc_fresh','bst_ins':'alloc_fresh','ht_ins':'alloc_fresh','listS_ins':'alloc_reuse',
                'list_del':'free','bst_del':'free','ht_del':'free','listS_del':'free'}.get(o)
        if base and (base, v) in rows and len(rows[(base, v)]) == len(rows[(o, v)]):
            rows[(o + '-alloc', v)] = [a - b for a, b in zip(rows[(o, v)], rows[(base, v)])]
            meta[o + '-alloc'] = meta[o] + ' (ds only)'
vs = order or sorted({v for (_, v) in rows})
ops = []
for (o, v) in rows:
    if o not in ops: ops.append(o)
if ops_sel: ops = [o for o in ops_sel if o in ops]
def stat(x):
    return st.median(x), min(x), (st.pstdev(x) if len(x) > 1 else 0.0), len(x)
print('| op | unit | ' + ' | '.join(vs) + ' |')
print('|---|---|' + '---|' * len(vs))
for o in ops:
    cells = []
    base = None
    if ratio_to and (o, ratio_to) in rows: base = stat(rows[(o, ratio_to)])[0]
    for v in vs:
        if (o, v) not in rows: cells.append('-'); continue
        med, mn, sd, n = stat(rows[(o, v)])
        c = f'{med:.2f} ({mn:.2f}; sd {sd:.2f})' if med < 1e4 else f'{med:.0f} ({mn:.0f}; sd {sd:.0f})'
        if base: c += f' x{med/base:.2f}'
        cells.append(c)
    print(f'| {o} | {meta[o]} | ' + ' | '.join(cells) + ' |')
if perround:
    print('\nper-round medians')
    nf = len(paths)
    print('| op | variant | ' + ' | '.join(f'run{i+1}' for i in range(nf)) + ' |')
    print('|---|---|' + '---|' * nf)
    for o in perround:
        for v in vs:
            cells = []
            for fi in range(nf):
                x = byfile.get((o, v, fi))
                cells.append(f'{st.median(x):.2f}' if x else '-')
            if any(c != '-' for c in cells): print(f'| {o} | {v} | ' + ' | '.join(cells) + ' |')
n = {len(x) for x in rows.values()}
print(f'\nreps per cell: {sorted(n)}')
if bad: print('NONZERO err:', bad[:10])
for o, s in chk.items():
    vals = {(a, b) for (_, a, b) in s}
    if len(vals) > 1: print('MISMATCH across backends in', o, sorted(s))
if safety:
    print('\nsafety tests (retval -14 = trapped):')
    seen = set()
    for r in safety:
        k = (r['v'], r['test'])
        if k in seen: continue
        seen.add(k)
        print(f"  {r['v']:4} {r['test']:30} rc={r['rc']} retval={r['retval'] if r['retval'] < 2**31 else r['retval']-2**32} sum={r['sum']} aux={r['aux']:#x}")
