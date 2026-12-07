#!/usr/bin/env python3
"""List programs PREVAIL sees in each object of the Linux-accepted set.
usage: enum_progs.py <objdir> <known_good.txt> <out.csv> [--only-v3-ok matrix_wide.csv col]
Writes one row per (obj, prog) of the accepted list: whether prevail -l lists that function, its section, load status.
"""
import sys, subprocess, csv, collections, concurrent.futures as cf, re
import os, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
# PREVAIL_WORK: scratch for the PREVAIL build and the raw runs; PREVAIL_RESULTS: where runs write and summaries read
PREVAIL_WORK = os.environ.get('PREVAIL_WORK') or os.path.join(env('EVAL_WORK'), 'prevail')
PREVAIL_RESULTS = (os.environ.get('PREVAIL_RESULTS') or os.path.join(PREVAIL_WORK, 'results')) + '/'
PREVAIL = os.environ.get('EVAL_PREVAIL') or os.path.join(env('EVAL_TOOLS'), 'bin', 'prevail')
PVCHECK = os.environ.get('EVAL_PVCHECK') or os.path.join(env('EVAL_TOOLS'), 'bin', 'pvcheck')

def list_obj(path):
    try:
        p = subprocess.run([PREVAIL, '-l', path], capture_output=True, text=True, timeout=30)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, '', 'timeout'

def main():
    objdir, kg, out = sys.argv[1:4]
    progs = [l.strip() for l in open(kg) if l.strip()]
    byobj = collections.OrderedDict()
    for l in progs:
        o, f = l.split('/', 1)
        byobj.setdefault(o, []).append(f)
    res = {}
    with cf.ThreadPoolExecutor(4) as ex:
        futs = {ex.submit(list_obj, os.path.join(objdir, o)): o for o in byobj}
        for fu in cf.as_completed(futs):
            res[futs[fu]] = fu.result()
    rows = []
    for o, fs in byobj.items():
        rc, so, se = res[o]
        listed = {}
        for line in so.splitlines():
            m = re.match(r'section=(.*?) function=(\S*)(?: \[reject_load: (.*)\])?$', line)
            if m:
                listed.setdefault(m.group(2), []).append((m.group(1), m.group(3) or ''))
        err = se.strip().replace('\n', ' | ')[:300]
        for f in fs:
            ents = listed.get(f, [])
            rows.append(dict(obj=o, prog=f, list_rc=rc, listed=len(ents), section=ents[0][0] if ents else '',
                             nsec=len(ents), reject_load=ents[0][1] if ents else '', list_err=err))
    with open(out, 'w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(len(rows), 'rows', sum(r['listed'] > 0 for r in rows), 'listed')

main()
