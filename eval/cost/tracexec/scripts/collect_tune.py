#!/usr/bin/env python3
"""collect_tune.py <tune-dir> <out.csv> : parse epass-tune outputs (<label>__<prog>.txt) into a CSV"""
import sys, os, glob, csv
rows = []
for f in sorted(glob.glob(os.path.join(sys.argv[1], '*__*.txt'))):
    base = os.path.basename(f)[:-4]
    label, prog = base.split('__')
    d = {'label': label, 'prog': prog, 'popt': '', 'sites': 0}
    kept = []
    for line in open(f, errors='replace'):
        p = line.rstrip('\n').split('\t')
        if p[0] == 'SUMMARY' and len(p) > 3:
            if p[2] == 'ERROR' or p[1] == 'ERROR': d['error'] = ' '.join(p[2:])
            for kv in p[3:]:
                if '=' in kv:
                    k, v = kv.split('=', 1); d[k] = v
        elif p[0] == 'BESTPOPT':
            d['popt'] = p[1]; d['gopt'] = p[2][5:] if len(p) > 2 else ''
        elif p[0] == 'KEPT':
            kept.append(' '.join(p[2:5]))
        elif p[0] == 'KEPTFLIP':
            d['flips_kept'] = d.get('flips_kept', '') + p[1] + ' '
    d['kept'] = ';'.join(kept)
    rows.append(d)
keys = ['label','prog','orig_ok','orig_processed','base_ok','base_processed','best_ok','best_processed','orig_insns','base_insns','best_insns','best_sites','best_flips','best_place','stack_full','cands','probed','loads','search_wall_ms','compile_ms','load_ms','stopped','popt','gopt','kept','baseline_error']
with open(sys.argv[2], 'w', newline='') as o:
    w = csv.DictWriter(o, fieldnames=keys, extrasaction='ignore', delimiter='\t')
    w.writeheader()
    for r in rows: w.writerow(r)
print(len(rows), 'rows')
