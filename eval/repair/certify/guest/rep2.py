#!/usr/bin/env python3
"""guest side (old kernel): python3 rep2.py LIST OUT.jsonl : repair loop with oracle ranges; LIST lines 'obj<TAB>prog<TAB>idx'; ranges in ranges/<idx>.txt"""
import json, subprocess, sys
lst, out = sys.argv[1:3]
INP = open('inputs.txt').read().strip()
with open(out, 'w') as o:
    for line in open(lst):
        f = line.rstrip('\n').split('\t')
        if len(f) < 3: continue
        path, prog, idx = f[:3]
        cmd = ['nice', '-n', '10', './epass-load', '-p', prog, '-v', '--tsv', '--log', 'last.log', '-o', 'out.bin', '--ranges', f'ranges/{idx}.txt', '--run', INP, path]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, errors='replace', timeout=900)
            so, se, rc = p.stdout, p.stderr, p.returncode
        except subprocess.TimeoutExpired:
            so, se, rc = '', 'TIMEOUT', -9
        o.write(json.dumps({'path': path, 'prog': prog, 'rc': rc, 'out': so.splitlines(), 'err': se.splitlines()[:20]}) + '\n'); o.flush()
print('done')
