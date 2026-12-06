#!/usr/bin/env python3
"""Headline numbers of the search runs on 6.12 (from results/tune/*.csv written by make-tune-tables.py); prints to stdout, saved as results/final_stats.txt."""
import csv, collections, statistics, sys, os, re
T = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'results', 'tune')
def rows(n):
    p = f'{T}/{n}.csv'
    return list(csv.DictReader(open(p))) if os.path.exists(p) else []
def med(x): return statistics.median(x) if x else None
def diffs(rs):
    c = collections.Counter()
    for r in rs:
        d = r['diff']
        if not d: continue
        if d.startswith('ran'):
            m = re.search(r'best: same=(\d+)/(\d+) ret_mismatch=(\d+) pkt_mismatch=(\d+) maps_same=(\d)', d)
            det = 'orig_deterministic=1' in d
            if not m:
                c['best not loaded / ref only'] += 1
            elif m.group(3) != '0' or m.group(4) != '0' or m.group(1) != m.group(2):
                c['MISMATCH'] += 1
            elif m.group(5) == '1':
                c['identical (retval, packet, maps)'] += 1
            else:
                c['identical retval+packet, maps differ' + ('' if det else ' (original itself not deterministic)')] += 1
        elif d.startswith('skipped'): c['not run (program type without side-effect-free test run, or slow)'] += 1
        else: c[d[:30]] += 1
    return c
for n in sys.argv[1:] or ['bcf100u', 'bcf100', 'ref100', 'cxu', 'cx', 'fl_cxu', 'fl_bcf100u', 'fl_ref100', 'combo_cxu', 'combo_bcf100u', 'combo_ref100', 'ref100sp', 'fl_ref100sp', 'ref100np', 'cxspu', 'fl_cxspu']:
    rs = [r for r in rows(n) if r['status'] != 'not-run']
    if not rs: continue
    st = collections.Counter(r['status'] for r in rs)
    imp = [r for r in rs if r['status'].startswith('improved')]
    rat = [float(r['ratio_vs_base']) for r in imp if r['ratio_vs_base']]
    allrat = [float(r['ratio_vs_base']) for r in rs if r['ratio_vs_base']]
    print(f'== {n}: {len(rs)} rows; status {dict(st)}')
    if allrat: print(f'   ratio vs baseline (rows with a ratio) min {min(allrat):.2f} median {med(allrat):.2f} max {max(allrat):.2f}')
    ev = [r for r in rs if r['status'] in ('no-gain', 'improved>=10x', 'improved2-10x', 'improved1.1-2x', 'improved<1.1x')]
    if ev:
        b = collections.Counter()
        for r in ev:
            x = float(r['ratio_vs_base']) if r['ratio_vs_base'] else 1.0
            b['>=10x' if x >= 10 and r['status'].startswith('improved') else '2-10x' if x >= 2 and r['status'].startswith('improved') else '1.1-2x' if x >= 1.1 and r['status'].startswith('improved') else '2%-1.1x' if r['status'].startswith('improved') else 'no gain'] += 1
        print(f'   evaluable {len(ev)}: {dict(b)}')
    k = [r for r in rs if r['kept_sites'] not in ('', '0')]
    if k:
        print(f'   sites kept median {med([int(r["kept_sites"]) for r in k])} insns added median {med([int(r["insns_added"]) for r in k if r["insns_added"] != ""])} max {max(int(r["insns_added"]) for r in k if r["insns_added"] != "")} loads median {med([int(r["loads"]) for r in k])} wall s median {med([int(r["search_wall_ms"])/1000 for r in k]):.1f} max {max(int(r["search_wall_ms"])/1000 for r in k):.1f}')
    tr = [float(r['time_ratio']) for r in k if r['time_ratio'] not in ('', None)]
    if tr: print(f'   run-time ratio tuned/baseline (n={len(tr)}) min {min(tr):.3f} median {med(tr):.3f} max {max(tr):.3f}')
    vt = [(float(r['best_vtime_us']) / float(r['base_vtime_us'])) for r in k if r['best_vtime_us'] not in ('', '-') and r['base_vtime_us'] not in ('', '-') and float(r['base_vtime_us']) > 0]
    if vt: print(f'   verifier wall time tuned/baseline median {med(vt):.3f}')
    d = diffs(k)
    if d: print('   differential test-run on programs with kept sites/flips:', dict(d))
    co = collections.Counter(r['complexity_outcome'] for r in rs if r['complexity_outcome'])
    if co: print('   complexity outcome:', dict(co))
