#!/usr/bin/env python3
"""Run the PREVAIL CLI on every listed program.
usage: run_prevail.py <objdir> <enum.csv> <out.jsonl> [timeout_s] [extra prevail args...]
One JSON line per program: obj, prog, section, rc, secs, timeout, stdout (trimmed), stderr (trimmed).
Resumable: programs already in out.jsonl are skipped.
"""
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

def lim():
    resource.setrlimit(resource.RLIMIT_AS, (8 << 30, 8 << 30))

def run_one(objdir, row, tmo, extra):
    path = os.path.join(objdir, row['obj'])
    cmd = [PREVAIL] + extra + [path, row['section'], row['prog']]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo, preexec_fn=lim)
        rc, so, se, to = p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired as e:
        rc, so, se, to = None, '', '', True
    return dict(obj=row['obj'], prog=row['prog'], section=row['section'], rc=rc,
                secs=round(time.time() - t0, 3), timeout=to, stdout=so[:4000], stderr=se[:2000])

def main():
    objdir, enum, out = sys.argv[1:4]
    tmo = float(sys.argv[4]) if len(sys.argv) > 4 else 60
    extra = sys.argv[5:]
    rows = [r for r in csv.DictReader(open(enum)) if r['listed'] != '0']
    done = set()
    if os.path.exists(out):
        for l in open(out):
            try:
                d = json.loads(l); done.add((d['obj'], d['prog']))
            except Exception:
                pass
    todo = [r for r in rows if (r['obj'], r['prog']) not in done]
    print(len(rows), 'programs;', len(todo), 'to run', flush=True)
    with open(out, 'a') as fh, cf.ThreadPoolExecutor(4) as ex:
        futs = [ex.submit(run_one, objdir, r, tmo, extra) for r in todo]
        n = 0
        for fu in cf.as_completed(futs):
            fh.write(json.dumps(fu.result()) + '\n'); fh.flush()
            n += 1
            if n % 200 == 0:
                print(n, 'done', flush=True)

main()
