#!/usr/bin/env python3
"""guest side: python3 rep.py LISTFILE OUT.jsonl [extra epass-load args...]
LISTFILE lines: objpath<TAB>prog.  Runs ./epass-load (repair loop, -v --tsv) on each program; records stdout/stderr."""
import json, subprocess, sys, os
lst, out = sys.argv[1], sys.argv[2]
extra = sys.argv[3:]
n = 0
with open(out, 'w') as o:
    for line in open(lst):
        line = line.rstrip('\n')
        if not line: continue
        path, prog = line.split('\t')[:2]
        cmd = ['nice', '-n', '10', './epass-load', '-p', prog, '-v', '--tsv', '--log', 'last.log', '-o', 'out.bin'] + extra + [path]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, errors='replace', timeout=900)
            so, se, rc = p.stdout, p.stderr, p.returncode
        except subprocess.TimeoutExpired:
            so, se, rc = '', 'TIMEOUT', -9
        o.write(json.dumps({'path': path, 'prog': prog, 'rc': rc, 'out': so.splitlines(), 'err': se.splitlines()[:20]}) + '\n')
        n += 1
        if n % 20 == 0: o.flush()
print('done', n)
