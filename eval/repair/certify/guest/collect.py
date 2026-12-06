#!/usr/bin/env python3
"""guest side: python3 collect.py LISTFILE OUT.jsonl [LEVEL]
LISTFILE lines: objpath<TAB>prog.  For each one run ./vload -l LEVEL (stock libbpf, no ePass) and record the RESULT line,
the libbpf warning lines (stderr) and the last 60 lines of the verifier log."""
import json, subprocess, sys, os
lst, out = sys.argv[1], sys.argv[2]
level = sys.argv[3] if len(sys.argv) > 3 else '2'
env = dict(os.environ, VLOAD_LIBBPF_WARN='1')
n = 0
with open(out, 'w') as o:
    for line in open(lst):
        line = line.rstrip('\n')
        if not line: continue
        path, prog = line.split('\t')
        try:
            p = subprocess.run(['nice', '-n', '10', './vload', '-l', level, path, prog], capture_output=True, text=True, errors='replace', env=env, timeout=600)
            so, se, rc = p.stdout, p.stderr, p.returncode
        except subprocess.TimeoutExpired as e:
            so, se, rc = '', 'TIMEOUT', -9
        res = [l for l in so.splitlines() if l.startswith('RESULT ')]
        log = []
        if 'BEGIN LOG' in so:
            log = so.split('BEGIN LOG\n', 1)[1].rsplit('END LOG', 1)[0].splitlines()
        o.write(json.dumps({'path': path, 'prog': prog, 'rc': rc, 'result': res[0] if res else '', 'warn': se.splitlines()[:30], 'log': log}) + '\n')
        n += 1
        if n % 100 == 0: o.flush()
print('done', n)
