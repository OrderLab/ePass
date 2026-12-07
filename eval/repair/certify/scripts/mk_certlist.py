#!/usr/bin/env python3
"""mk_certlist.py: the certificate lists, one per kernel: every loaded repair of the loop runs, with or without a check.
python3 -I certify/scripts/mk_certlist.py
Reads in $CERTIFY_WORK/results/raw: rep, rep2, t, x   (guest/rep.py and rep2.py output: version-induced corpus, proof transfer, original
          programs, syncookie test; <dir>/rep_<ver>.jsonl, rep2_<ver>.jsonl, trep_<ver>.jsonl, xrep_<ver>.jsonl)
and, when $CERTIFY_LOOP_RUN is set, the outputs of loop/scripts/run_jobs.sh in $EVAL_RAW/repair/loop/raw/$CERTIFY_LOOP_RUN (6.12.120: compiler matrix
R__, BPFix B__, original programs O__) and $CERTIFY_LOOP_RUN66 (6.6.163, original programs), with the job list $EVAL_RAW/repair/loop/stage/jobs.txt.
Writes $CERTIFY_WORK/results/certlist_<ver>.tsv   (object path <TAB> program <TAB> directive <TAB>), certmeta_<ver>.json ({"path|prog|popt":
{sets: [...], narrowed: bool}}: the sets a repair belongs to, and whether the driver reports it as narrowing) and certobjs.tsv (host path <TAB>
object path below the guest directory, for the objects of the loop jobs; ship.sh puts them there)."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


RAW = env("EVAL_RAW")
W = env("CERTIFY_WORK", _os.path.join(RAW, "repair", "certify"))
LOOP = _os.path.join(RAW, "repair", "loop")
SCRIPTS = _os.path.dirname(_os.path.abspath(__file__))
import json, glob, collections
_sys.path.insert(0, SCRIPTS)
from parse_rep import load


def tsvline(path):
    try: lines = open(path).read().splitlines()
    except FileNotFoundError: return None
    t = next((l.split('\t') for l in lines if l.startswith('TSV\t')), None)
    return dict(status=t[2], rounds=int(t[3]), narrowed=t[10] == 'true', popt=t[11]) if t else None


meta = {v: collections.OrderedDict() for v in ('6.12', '6.6')}
def add(ver, path, prog, popt, narrowed, setname):
    m = meta[ver].setdefault((path, prog, popt), dict(sets=[], narrowed=narrowed))
    if setname not in m['sets']: m['sets'].append(setname)
files = {}
runs = [(ver, name) for ver, name in (('6.12', env("CERTIFY_LOOP_RUN", "")), ('6.6', _os.environ.get("CERTIFY_LOOP_RUN66", ""))) if name]
if runs:
    jobs = {l.split()[0]: l.split() for l in open(f'{LOOP}/stage/jobs.txt')}
    for h, r in (l.rstrip('\n').split('\t') for l in open(f'{LOOP}/stage/files.txt')): files[r] = h
for ver, name in runs:
    for f in sorted(glob.glob(f'{LOOP}/raw/{name}/*.out')):
        jid = _os.path.basename(f)[:-4]; j = jobs.get(jid)
        kind = jid.split('__')[0]
        if not j or kind not in ('R', 'B', 'O') or (kind == 'B' and ver == '6.6'): continue
        t = tsvline(f)
        if not t or t['status'] != 'LOADED' or t['rounds'] == 0: continue
        add(ver, j[1], j[2], t['popt'], t['narrowed'], {'R': 'matrix', 'B': 'bpfix', 'O': 'orig'}[kind])
for ver in ('6.12', '6.6'):
    for d, fn, sn in (('rep', f'rep_{ver}.jsonl', 'V'), ('rep2', f'rep2_{ver}.jsonl', 'V-transfer'), ('t', f'trep_{ver}.jsonl', 'T'), ('x', f'xrep_{ver}.jsonl', 'syncookie')):
        p = f'{W}/results/raw/{d}/{fn}'
        if not _os.path.exists(p): continue
        for (path, prog), r in load(p).items():
            if r['loaded'] and r['rung'] != 'original':
                add(ver, path, prog, r['tsv']['popt'], r['tsv']['narrowed'] == 'true', sn)
need = set()
for ver in ('6.12', '6.6'):
    with open(f'{W}/results/certlist_{ver}.tsv', 'w') as o:
        for (path, prog, popt) in meta[ver]:
            o.write(f'{path}\t{prog}\t{popt}\t\n')
            if path in files: need.add(path)
    json.dump({'|'.join(k): v for k, v in meta[ver].items()}, open(f'{W}/results/certmeta_{ver}.json', 'w'), indent=1)
    c = collections.Counter(s for v in meta[ver].values() for s in v['sets'])
    print(ver, len(meta[ver]), 'repairs', dict(sorted(c.items())))
with open(f'{W}/results/certobjs.tsv', 'w') as o:
    for r in sorted(need): o.write(f'{files[r]}\t{r}\n')
