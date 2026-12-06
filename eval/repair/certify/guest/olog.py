#!/usr/bin/env python3
"""guest side (oracle): python3 olog.py LIST OUTDIR : level-2 log of the original program (raw load) for each line 'obj<TAB>prog<TAB>idx'"""
import subprocess, sys, os
lst, outdir = sys.argv[1:3]
os.makedirs(outdir, exist_ok=True)
for line in open(lst):
    f = line.rstrip('\n').split('\t')
    if len(f) < 3: continue
    path, prog, idx = f[:3]
    p = subprocess.run(['./epass-load', '-p', prog, '--raw', '--level', '2', '--full-log', f'{outdir}/{idx}.log', path], capture_output=True, text=True, errors='replace', timeout=900)
    open(f'{outdir}/{idx}.apply', 'w').write(p.stdout)
print('done')
