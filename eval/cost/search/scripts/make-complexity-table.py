#!/usr/bin/env python3
"""Complexity rejections on 6.12: union of the searches (re-codegen alone, forget, flips, forget+flips, entry-function-only builds) per row.
Rows: the compiler matrix's complexity rows, the original evaluation's programs (old), BCF (none). Output results/table_complexity.md|csv
(reads results/tune/*.csv written by make-tune-tables.py and the set files in sets/)."""
import csv, collections, os
HERE = os.path.dirname(os.path.abspath(__file__))
S = os.path.normpath(os.path.join(HERE, '..'))      # cost/search: sets/ and results/ live here
T = f'{S}/results/tune'
def rd(n):
    p = f'{T}/{n}.csv'
    return {r['id']: r for r in csv.DictReader(open(p))} if os.path.exists(p) else {}
def groups(n):
    return dict(l.split() for l in open(f'{S}/sets/{n}_groups.tsv'))
def rows(n):
    return [l.rstrip('\n').split('\t') for l in open(f'{S}/sets/{n}.tsv')]
def outcome_of(id_, sources, cxset=True):
    """sources: list of (label, rowdict) in priority order; returns (outcome, detail, best_processed, orig, base)"""
    ev = []
    first = None
    for label, r in sources:
        if not r or r['status'] == 'not-run': continue
        first = first or r
        if r['orig_ok'] == '1': return ('original accepted', label, '', r['orig_processed'], r['base_processed'])
    if first is None: return ('not run', '', '', '', '')
    msg = first['orig_msg']
    iscx = any(k in msg for k in ('too large', 'jumps', 'too complex', 'infinite loop'))
    rec = [(label, r) for label, r in sources if r and r['status'] != 'not-run' and r['base_ok'] == '1']
    if not iscx:
        extra = ' (accepted after the ePass re-codegen: %s insns processed)' % rec[0][1]['base_processed'] if rec else ''
        return ('not a complexity rejection', msg[:45] + extra, '', first['orig_processed'], first['base_processed'])
    if rec:
        label, r = rec[0]
        best = [(l2, r2) for l2, r2 in sources if r2 and r2['status'] != 'not-run' and r2['best_ok'] == '1' and r2['best_processed'] not in ('', '-') and int(r2['best_processed']) < int(r['base_processed'])]
        det = ''
        if best:
            l2, r2 = min(best, key=lambda x: int(x[1]['best_processed']))
            det = f' (flips/forget then lower it to {r2["best_processed"]})'
        return ('accepted by the ePass re-codegen alone', det.strip(), r['base_processed'], first['orig_processed'], r['base_processed'])
    for label, r in sources:
        if r and r['status'] != 'not-run' and r['best_ok'] == '1':
            how = 'flips' if (r['kept_flips'] not in ('', '0') and r['kept_sites'] in ('', '0')) else ('forget' if r['kept_flips'] in ('', '0') else 'forget+flips')
            return (f'fixed by {how}', label, r['best_processed'], first['orig_processed'], first['base_processed'])
    if any(l.startswith('entry-only') and r and r['status'] != 'not-run' for l, r in sources):
        return ('still rejected', 'entry-function-only search: no candidate', '', first['orig_processed'], first['base_processed'])
    return ('still rejected', '', '', first['orig_processed'], first['base_processed'])
out = []
# Q matrix rows
g = groups('cx')
cx = {r[0]: r for r in rows('cx')}
rep = {i: [('forget', rd('cxu').get(i)), ('flips', rd('fl_cxu').get(i)), ('forget+flips', rd('combo_cxu').get(i)), ('entry-only forget', rd('cxspu').get(i)), ('entry-only flips', rd('fl_cxspu').get(i))] for i in set(g.values())}
for id_, r in cx.items():
    o = outcome_of(id_, rep[g[id_]])
    out.append(('Compiler matrix (complexity rows)', id_, g[id_], r[2].split('/', 1)[1], r[3], r[6][:60], *o))
# old corpus
g = groups('old')
oc = {r[0]: r for r in rows('old')}
rep = {i: [('forget', rd('oldu').get(i)), ('flips', rd("fl_oldu").get(i)), ('forget+flips', rd('combo_oldu').get(i))] for i in set(g.values())}
for id_, r in oc.items():
    o = outcome_of(id_, rep[g[id_]])
    out.append(("original evaluation programs", id_, g[id_], r[2].split('/', 1)[1], r[3], r[6][:60], *o))
cols = ['set', 'row', 'bytecode of', 'object', 'program', 'stock 6.12 message', 'outcome', 'which search', 'tuned/accepted insns processed', 'orig processed', 'ePass baseline processed']
with open(f'{S}/results/table_complexity.csv', 'w', newline='') as f:
    w = csv.writer(f); w.writerow(cols); w.writerows(out)
L = ['# Complexity rejections on Linux 6.12.120 and what the searches do with them', '',
     'BCF: **0 rows** (0 `too large`, 0 `8193 jumps` among the 3,496 rejections of the 10,358 programs; on 7.2.8 there were 30 rows / 8 distinct bytecodes).', '']
for sname in ('Compiler matrix (complexity rows)', "original evaluation programs"):
    rs = [x for x in out if x[0] == sname]
    dist = collections.Counter(x[6] for x in rs)
    dd = collections.Counter(x[6] for x in rs if x[1] == x[2])
    L += [f'## {sname}: {len(rs)} rows, {len({x[2] for x in rs})} distinct bytecodes', '', '| outcome | rows | distinct bytecodes |', '|---|---|---|']
    for k in sorted(dist, key=lambda k: -dist[k]): L.append(f'| {k} | {dist[k]} | {dd[k]} |')
    L += ['', '| row | bytecode of | object | program | stock 6.12 message | outcome | by | accepted insns | orig | baseline |', '|---|---|---|---|---|---|---|---|---|---|']
    for x in rs: L.append('| ' + ' | '.join(str(v) for v in x[1:]) + ' |')
    L.append('')
open(f'{S}/results/table_complexity.md', 'w').write('\n'.join(L))
print('\n'.join(L[:60]))
