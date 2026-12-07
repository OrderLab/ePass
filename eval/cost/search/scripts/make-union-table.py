#!/usr/bin/env python3
"""Best-of-three (forget, flips, forget+flips) per program and the full 'top 100 by cost' list of the compiler matrix's known-good set (searchable + entry-function-only + not searchable).
Output results/table_union.md (reads results/tune/*.csv written by make-tune-tables.py and the set files in sets/)."""
import csv, collections, os, statistics
HERE = os.path.dirname(os.path.abspath(__file__))
S = os.path.normpath(os.path.join(HERE, '..')); T = f'{S}/results/tune'
def rd(n):
    p = f'{T}/{n}.csv'
    return {r['id']: r for r in csv.DictReader(open(p))} if os.path.exists(p) else {}
def bucket(x):
    return '>=10x' if x >= 10 else '2x-10x' if x >= 2 else '1.1x-2x' if x >= 1.1 else '2%-1.1x' if x >= 1.02 else 'no gain'
def best_ratio(rs):
    """rs: list of rows (forget, flips, combo); ratio vs baseline of the cheapest accepted variant"""
    base = None; best = None
    for r in rs:
        if not r or r['status'] in ('not-run', 'no-search', 'no-compile', 'loader-cannot-load-original', 'baseline-regression'): continue
        if r['base_ok'] != '1' or r['base_processed'] in ('', '-'): continue
        base = int(r['base_processed'])
        c = int(r['best_processed']) if r['best_ok'] == '1' and r['best_processed'] not in ('', '-') else base
        best = c if best is None else min(best, c)
    return (base / best) if base and best else None
L = ['# Best of the three searches per program (forget only, flips only, forget+flips), Linux 6.12.120', '']
# BCF
g = dict(l.split() for l in open(f'{S}/sets/bcf100_groups.tsv'))
f, fl, co = rd('bcf100u'), rd('fl_bcf100u'), rd('combo_bcf100u')
rat = {i: best_ratio([f.get(i), fl.get(i), co.get(i)]) for i in set(g.values())}
fr = {i: (float(f[i]['ratio_vs_base']) if f[i]['ratio_vs_base'] else None) for i in f}
L += ['## BCF: the 100 most expensive accepted programs (32 distinct bytecodes)', '']
for title, d in (('forget only', fr), ('best of the three', rat)):
    vals = [v for v in d.values() if v]
    c = collections.Counter(bucket(v) for v in vals)
    L.append(f'* {title}: {len(vals)} evaluable distinct bytecodes: ' + ', '.join(f'{k}: {c[k]}' for k in ('>=10x', '2x-10x', '1.1x-2x', '2%-1.1x', 'no gain')) + f'; ratio min {min(vals):.2f} median {statistics.median(vals):.2f} max {max(vals):.2f}')
rows100 = [v for i in g for v in [rat[g[i]]] if v]
L.append(f'* the 100 rows (each bytecode counted by its group size), best of three: ratio min {min(rows100):.2f} median {statistics.median(rows100):.2f} max {max(rows100):.2f}')
L.append('')
# ref100all
allr = [l.rstrip('\n').split('\t') for l in open(f'{S}/sets/ref100all.tsv')]
pools = [('ref100', rd('ref100'), rd('fl_ref100'), rd('combo_ref100')), ('ref100sp', rd('ref100sp'), rd('fl_ref100sp'), {}), ('ref100np', rd('ref100np'), {}, {})]
# map (obj, prog) -> rows per pool
key = {}
for name, a, b, c in pools:
    for l in open(f'{S}/sets/{name}.tsv'):
        t = l.rstrip('\n').split('\t')
        key.setdefault((os.path.basename(t[2]), t[3]), []).append((name, a.get(t[0]), b.get(t[0]), c.get(t[0])))
cat = collections.Counter(); cat_f = collections.Counter(); detail = []
for t in allr:
    k = (os.path.basename(t[2]), t[3])
    ptype = t[4]
    hits = key.get(k, [])
    hits = sorted(hits, key=lambda h: (h[1] or {}).get('status') == 'no-search')
    ff = [h[1] for h in hits if h[1]]
    if ptype == 'struct_ops' or not ff or ff[0]['status'] in ('loader-cannot-load-original', 'no-search', 'no-compile'):
        why = 'struct_ops (not loadable as a plain program)' if ptype == 'struct_ops' else ('loader cannot load the original (callbacks/BTF func_info)' if ff and ff[0]['status'] == 'loader-cannot-load-original' else 'not searchable')
        cat[why] += 1; cat_f[why] += 1; detail.append((t[0], k, 'excluded', why)); continue
    r = ff[0]
    x = float(r['ratio_vs_base']) if r['ratio_vs_base'] else 1.0
    b = bucket(x) if r['status'].startswith('improved') else 'no gain'
    cat[b] += 1
    br = best_ratio([h for h in (hits[0][1], hits[0][2], hits[0][3])])
    cat_f[bucket(br) if br else 'no gain'] += 1
n_eval = sum(v for k, v in cat.items() if k in ('>=10x', '2x-10x', '1.1x-2x', '2%-1.1x', 'no gain'))
L += ['## Top-100 accepted programs of the compiler matrix\'s known-good set by 6.12 cost that ePass compiles (searchable ones + entry-function-only build for programs with subprograms)', '',
      f'{len(allr)} programs; evaluable {n_eval}; excluded: ' + '; '.join(f'{k}: {v}' for k, v in cat.items() if k not in ('>=10x', '2x-10x', '1.1x-2x', '2%-1.1x', 'no gain')), '',
      '| search | ' + ' | '.join(('>=10x', '2x-10x', '1.1x-2x', '2%-1.1x', 'no gain')) + ' |', '|---|---|---|---|---|---|',
      '| forget only | ' + ' | '.join(str(cat[k]) for k in ('>=10x', '2x-10x', '1.1x-2x', '2%-1.1x', 'no gain')) + ' |',
      '| best of forget / flips / forget+flips (flips on all; combo only on programs >= 1000 baseline insns) | ' + ' | '.join(str(cat_f[k]) for k in ('>=10x', '2x-10x', '1.1x-2x', '2%-1.1x', 'no gain')) + ' |', '']
open(f'{S}/results/table_union.md', 'w').write('\n'.join(L))
print('\n'.join(L))
