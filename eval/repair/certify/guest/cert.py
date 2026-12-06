#!/usr/bin/env python3
"""guest side: python3 cert.py ROLE LIST OUT.jsonl
LIST lines: objpath<TAB>prog<TAB>popt<TAB>gopt
ROLE oracle: raw original, benign repaired, poisoned repaired, controls (i) all guards forced reachable, (ii) bound tightened by K, K = slack+1
ROLE old   : raw original, benign repaired (+ test runs), poisoned repaired"""
import json, subprocess, sys
role, lst, out = sys.argv[1:4]
INP = open('inputs.txt').read().strip()
def run(args, timeout=600):
    p = subprocess.run(['./epass-load'] + args, capture_output=True, text=True, errors='replace', timeout=timeout)
    d = {'rc': p.returncode, 'out': [l for l in p.stdout.splitlines()]}
    return d
def apply(path, prog, popt, gopt, extra=(), runs=False):
    a = ['-p', prog, '--apply', popt]
    if gopt: a += ['-g', gopt]
    a += list(extra)
    if runs: a += ['--run', INP]
    return run(a + [path])
def loaded(d):
    return any(l.startswith('APPLY') and 'loaded=1' in l for l in d['out'])
with open(out, 'w') as o:
    for line in open(lst):
        line = line.rstrip('\n')
        if not line: continue
        path, prog, popt, gopt = (line.split('\t') + ['', ''])[:4]
        rec = {'path': path, 'prog': prog, 'popt': popt, 'gopt': gopt, 'role': role}
        rec['raw'] = run(['-p', prog, '--raw', '--run', INP, path])
        for nm in ('raw2', 'raw3', 'raw4'):
            rec[nm] = run(['-p', prog, '--raw', '--run', INP, path])
        rec['benign'] = apply(path, prog, popt, gopt, runs=True)
        rec['poison'] = apply(path, prog, popt, gopt, ['--poison'])
        if role == 'oracle':
            rec['ctl_i'] = apply(path, prog, popt, gopt, ['--poison', '--tighten', '1000000000'])
            # largest tightening K that is still certified (bound slack), then K+1 must be rejected
            if loaded(rec['poison']):
                lo, hi = 0, 1
                while hi < (1 << 20) and loaded(apply(path, prog, popt, gopt, ['--poison', '--tighten', str(hi)])):
                    lo, hi = hi, hi * 2
                while hi - lo > 1:
                    mid = (lo + hi) // 2
                    if loaded(apply(path, prog, popt, gopt, ['--poison', '--tighten', str(mid)])): lo = mid
                    else: hi = mid
                rec['slack'] = lo
                rec['ctl_ii'] = apply(path, prog, popt, gopt, ['--poison', '--tighten', str(lo + 1)])
                rec['ctl_ii_benign'] = apply(path, prog, popt, gopt, ['--tighten', str(lo + 1)])
        o.write(json.dumps(rec) + '\n'); o.flush()
print('done')
