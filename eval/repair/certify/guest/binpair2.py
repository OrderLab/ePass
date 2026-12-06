#!/usr/bin/env python3
"""guest side: python3 binpair2.py LIST OUT.jsonl TOOL...   LIST lines: obj<TAB>prog<TAB>popt<TAB>gopt
For every repair and every TOOL (epass-load binaries) the benign and the poisoned (--poison) program bytes (the single-shot --apply mode writes -o also when the kernel rejects the program) and the APPLY line."""
import json, subprocess, sys, os
lst, out = sys.argv[1:3]; tools = sys.argv[3:]
with open(out, 'w') as o:
    for line in open(lst):
        f = (line.rstrip('\n').split('\t') + ['', '', ''])[:4]
        path, prog, popt, gopt = f
        if not popt: continue
        rec = {'path': path, 'prog': prog, 'popt': popt, 'gopt': gopt}
        for t in tools:
            for nm, extra in (('benign', []), ('poison', ['--poison'])):
                try: os.remove('b.bin')
                except FileNotFoundError: pass
                a = ['./' + t, '-p', prog, '--apply', popt] + (['-g', gopt] if gopt else []) + ['-o', 'b.bin'] + extra + [path]
                p = subprocess.run(a, capture_output=True, text=True, errors='replace', timeout=600)
                ap = next((l for l in p.stdout.splitlines() if l.startswith('APPLY')), '')
                rec[f'{t}.{nm}'] = {'bytes': open('b.bin', 'rb').read().hex() if os.path.exists('b.bin') else None, 'apply': ap}
        o.write(json.dumps(rec) + '\n'); o.flush()
print('done')
