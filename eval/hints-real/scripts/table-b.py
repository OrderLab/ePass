#!/usr/bin/env python3
"""table-b.py OUT.md TABLE_A.tsv... [--earlier EXP.txt] [--diff DIFF.txt...]: does the original program run?
For every program loaded both ways (stock, and from the object with the section with records sent): the xlated
program (hash, ld_imm64 immediates masked) and the JIT image size; the same for the earlier measurement's record sets
(EXP.txt: STOCK/EXP lines of vm/guest-exp.sh); and the test runs of vm/guest-diff.sh."""
import csv, re, sys
args = sys.argv[2:]
tabs, exp, diffs, mode = [], None, [], 'tab'
for a in args:
    if a == '--earlier':
        mode = 'exp'
    elif a == '--diff':
        mode = 'diff'
    elif mode == 'tab':
        tabs.append(a)
    elif mode == 'exp':
        exp = a
    else:
        diffs.append(a)
out = ['# Does the original program run? Loaded code and test runs with and without records', '']
both = same = 0
bad = []
for t in tabs:
    for r in csv.DictReader(open(t), delimiter='\t'):
        if r['stock_ok'] == 'True' and r['pipe_ok'] == 'True' and r['pipe_hinted'] == '1':
            both += 1
            if r['stock_xhash'] == r['pipe_xhash'] and r['stock_jited'] == r['pipe_jited']:
                same += 1
            else:
                bad.append('%s %s: xlated %s -> %s, jited %s -> %s' % (r['set'], r['id'], r['stock_xlated'], r['pipe_xlated'], r['stock_jited'], r['pipe_jited']))
out += ['Pipeline records: %d programs load with and without their records; xlated program and JIT image size identical in %d.' % (both, same), '']
out += ['* ' + b for b in bad]
if exp:
    kv = lambda s: dict(re.findall(r'(\w+)=("[^"]*"|\S+)', s))
    st, ex = {}, {}
    for l in open(exp):
        w = l.rstrip('\n').split(' ', 2)
        (st if w[0] == 'STOCK' else ex)[w[1]] = kv(w[2])
    n = s2 = 0
    bad2 = []
    for k, s in st.items():
        e = ex.get(k, {})
        if s.get('verdict') == 'OK' and e.get('verdict') == 'OK':
            n += 1
            if s.get('xlated_hash') == e.get('xlated_hash') and s.get('jited') == e.get('jited'):
                s2 += 1
            else:
                bad2.append('%s: xlated %s -> %s, jited %s -> %s' % (k, s.get('xlated'), e.get('xlated'), s.get('jited'), e.get('jited')))
    out += ['', 'Earlier measurement\'s record sets through the same pipeline: %d programs load both ways; identical in %d.' % (n, s2), '']
    out += ['* ' + b for b in bad2]
if diffs:
    rows, cur = [], None
    for d in diffs:
        for l in open(d):
            if l.startswith('== '):
                cur = {'id': l.split()[1]}
                rows.append(cur)
            elif l.startswith('RUNHINTS') and cur is not None:
                cur.update(re.findall(r'(\w+)=(\S+)', l))
            elif l.startswith('DIFF') and cur is not None:
                cur['diff'], cur['line'] = l.split('\t')[1], l
    wr = [r for r in rows if int(r.get('placed', '0')) > 0]
    ran = [r for r in wr if r.get('diff') == 'ran']
    same_runs = sum(1 for r in ran if re.search(r'same=(\d+)/\1 ', r['line']))
    same_maps = sum(1 for r in ran if 'maps_same=1' in r['line'])
    out += ['', 'Test runs (`epass-tune --run-hints --diff`, guest with one CPU): of %d programs with records, %d have a program type with a '
            'side-effect-free test run; on the %d differential inputs, return value and output packet are identical with and without the '
            'records on every input in %d, and the map contents after the runs in %d.' % (
                len(wr), len(ran), int(re.search(r'inputs=(\d+)', ran[0]['line']).group(1)) if ran else 0, same_runs, same_maps)]
open(sys.argv[1], 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
