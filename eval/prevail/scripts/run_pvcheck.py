#!/usr/bin/env python3
"""Run bin/pvcheck (own driver over libprevail) on every program of an enum csv.
usage: run_pvcheck.py <objdir> <enum.csv> <out.jsonl> <timeout_s> [pvcheck args...]
Resumable. Output: one JSON line per program (pvcheck's JSON plus rc/timeout/stderr)."""
import json, subprocess, time, csv, resource, concurrent.futures as cf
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
PV = PVCHECK
def lim():
    resource.setrlimit(resource.RLIMIT_AS, (8 << 30, 8 << 30))
def run_one(objdir, row, tmo, extra):
    cmd = [PV] + extra + [os.path.join(objdir, row['obj']), row['section'], row['prog']]
    t0 = time.time()
    base = dict(obj=row['obj'], prog=row['prog'], section=row['section'])
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo, preexec_fn=lim)
        try:
            d = json.loads(p.stdout.strip().splitlines()[-1])
            d['obj'] = row['obj']; d['prog'] = row['prog']
        except Exception:
            d = dict(base, status='CRASH', phase='?', type='?', errors=[], nerrors=0, ninsn=-1, note=(p.stderr or p.stdout)[:300])
        d['rc'] = p.returncode; d['timeout'] = False; d['wall'] = round(time.time() - t0, 3)
        d['stderr'] = p.stderr[:300]
    except subprocess.TimeoutExpired:
        d = dict(base, status='TIMEOUT', phase='analyze', type='?', errors=[], nerrors=0, ninsn=-1, note='', rc=None, timeout=True, wall=round(time.time() - t0, 3), stderr='')
    return d
def main():
    objdir, enum, out, tmo = sys.argv[1:5]; tmo = float(tmo); extra = sys.argv[5:]
    rows = [r for r in csv.DictReader(open(enum)) if r['listed'] != '0']
    done = set()
    if os.path.exists(out):
        for l in open(out):
            try: d = json.loads(l); done.add((d['obj'], d['prog']))
            except Exception: pass
    todo = [r for r in rows if (r['obj'], r['prog']) not in done]
    print(len(rows), 'programs;', len(todo), 'to run', flush=True)
    with open(out, 'a') as fh, cf.ThreadPoolExecutor(4) as ex:
        futs = [ex.submit(run_one, objdir, r, tmo, extra) for r in todo]
        n = 0
        for fu in cf.as_completed(futs):
            fh.write(json.dumps(fu.result()) + '\n'); fh.flush(); n += 1
            if n % 500 == 0: print(n, 'done', flush=True)
main()
