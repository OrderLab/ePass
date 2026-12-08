#!/usr/bin/env python3
"""table-e.py OUT.md TRANSFER.txt TABLE_A.tsv...: records found for one build of tracexec put unchanged into the other
builds (vm/guest-transfer.sh). Per (source, target, program): records libbpf placed (function and offset exist, same
opcode and registers), whether the verifier applied one, and the verdict/count against the target's stock load and its
own pipeline result (TABLE_A rows, if any). Builds are LABEL = COMMIT_cCLANG_FLAVOUR."""
import collections, csv, re, sys

kv = lambda s: dict(re.findall(r'(\w+)=("[^"]*"|\S+)', s))
stock, xfer = {}, []
for l in open(sys.argv[2]):
    w = l.rstrip('\n').split(' ', 4)
    if w[0] == 'STOCK' and len(w) >= 4:
        stock[(w[1], w[2])] = kv(' '.join(w[3:]))
    elif w[0] == 'XFER' and len(w) >= 5:
        xfer.append((w[1], w[2], w[3], kv(w[4])))
own = {}
for t in sys.argv[3:]:
    for r in csv.DictReader(open(t), delimiter='\t'):
        if r['set'].startswith('tx_'):
            lab, prog = r['id'].split('__')
            own[(lab, prog)] = int(r['pipe']) if r['pipe_ok'] == 'True' and r['pipe'] else None


def relation(x, y):
    (cx, kx, fx), (cy, ky, fy) = x.split('_'), y.split('_')
    if x == y:
        return '0 same build (control)'
    if cx == cy and kx == ky:
        return '1 same commit and compiler, other flavour'
    if cx == cy and fx == fy:
        return '2 same commit and flavour, other compiler'
    if cx == cy:
        return '3 same commit, other compiler and flavour'
    if fx == fy:
        return '4 other commit, same flavour'
    return '5 other commit, other flavour'


rows = collections.defaultdict(collections.Counter)
for x, y, p, d in xfer:
    s = stock.get((y, p), {})
    for kind in ([relation(x, y)] + (['6 all transfers (source != target)'] if x != y else [])):
        k = rows[kind]
        k['loads'] += 1
        k['records_placed'] += int(d.get('placed', 0))
        k['loads_with_records'] += d.get('hinted') == '1'
        k['applied'] += int(d.get('applied', -1)) > 0
        ok, sok = d.get('verdict') == 'OK', s.get('verdict') == 'OK'
        pr, sp = int(d.get('processed', -1)), int(s.get('processed', -1))
        k['target_rejected'] += not sok
        k['repaired'] += (not sok) and ok
        k['improved'] += sok and ok and pr <= 0.98 * sp
        k['lost'] += sok and not ok
        k['same_as_stock'] += ok == sok and pr == sp
        o = own.get((y, p))
        k['own_known'] += o is not None
        k['as_good_as_own'] += o is not None and ok and pr <= o * 1.02
        k['fell_back'] += int(d.get('loads', 1)) > 1
out = ['# Records found for one build, used unchanged in another (key: function + offset)', '',
       'Sources: the sections written by the pipeline for %d tracexec objects (the four big programs each); targets: all %d builds '
       '(3 commits x 5 clang versions x release/debug), the source itself as a control.' % (len({x for x, _, _, _ in xfer}), len({y for _, y, _, _ in xfer})), '',
       '| source -> target | program loads | stock rejects | loads that sent records | records placed | a record applied | repaired | improved (>= 2 %) | unchanged (= stock) | target has its own search result / as good as it | fell back (2 loads) | lost |',
       '|---|---|---|---|---|---|---|---|---|---|---|---|']
for kind in sorted(rows):
    k = rows[kind]
    out.append('| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d / %d | %d | %d |' % (
        kind[2:], k['loads'], k['target_rejected'], k['loads_with_records'], k['records_placed'], k['applied'], k['repaired'],
        k['improved'], k['same_as_stock'], k['own_known'], k['as_good_as_own'], k['fell_back'], k['lost']))
open(sys.argv[1], 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
