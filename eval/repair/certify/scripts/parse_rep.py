#!/usr/bin/env python3
"""parse epass-load output records (guest/rep.py jsonl) -> dict per (path,prog)"""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the certificate runs (raw output in results/raw, generated lists and tables in results/)
W = env("CERTIFY_WORK", _os.path.join(env("EVAL_RAW"), "repair", "certify"))
SCRIPTS = _os.path.dirname(_os.path.abspath(__file__))

import json, re
def parse(d):
    r = {'path': d['path'], 'prog': d['prog'], 'rc': d['rc']}
    rounds = []; runs = []; ptype = None
    for l in d['out']:
        if l.startswith('INFO'):
            ptype = int(l.split('ptype=')[1])
        m = re.match(r'round\s+(\d+): (LOADED|rejected)\s+insns=(\d+)\s+verifier_us=(\S+)\s+compile_us=(\d+)\s+(.*)$', l)
        if m:
            rounds.append({'n': int(m.group(1)), 'loaded': m.group(2) == 'LOADED', 'insns': int(m.group(3)), 'action': m.group(6)})
        m = re.match(r'\s+errno=(\d+) insn (\S+) \(original (\S+)\) `(.*)` -- (.*)$', l)
        if m and rounds:
            rounds[-1].update(errno=int(m.group(1)), insn=m.group(2), origin=m.group(3), text=m.group(4), msg=m.group(5))
        if l.startswith('RUN\t'):
            f = l.split('\t'); runs.append(f[1:])
        if l.startswith('TSV\t'):
            f = l.split('\t')
            r['tsv'] = dict(status=f[2], repair_rounds=int(f[3]), orig_insns=int(f[4]), baseline_insns=f[5], final_insns=f[6], popt=f[11] if len(f) > 11 else '', gave_up=f[12] if len(f) > 12 else '', narrowed=f[10] if len(f) > 10 else '')
    r['rounds'] = rounds; r['runs'] = runs; r['ptype'] = ptype
    t = r.get('tsv')
    r['loaded'] = bool(t and t['status'] == 'LOADED')
    if r['loaded']:
        fin = rounds[-1]['action'] if rounds else ''
        r['final_action'] = fin
        if len(rounds) == 1: r['rung'] = 'original'
        elif fin == 'default pipeline': r['rung'] = 'pipeline'
        else:
            popt = t['popt']
            kinds = []
            if 'clamp(' in popt:
                for it in re.findall(r'clamp\(([^)]*)\)', popt)[0].split(';'):
                    kinds.append('clamp-' + it.split(':')[0])
            if 'remat(' in popt: kinds.append('remat')
            if 'loop_counter' in popt: kinds.append('loop_counter')
            r['rung'] = '+'.join(sorted(set(kinds))) or 'other'
        r['guards'] = [k for k in (r['rung'].split('+')) if k.startswith('clamp') or k == 'loop_counter']
    else:
        r['gave_up'] = (t or {}).get('gave_up', '')
        r['rung'] = 'none'
        r['last_msg'] = rounds[0].get('msg', '') if rounds else ''
    return r
def load(f):
    out = {}
    for l in open(f):
        d = json.loads(l); r = parse(d); out[(d['path'], d['prog'])] = r
    return out
if __name__ == '__main__':
    import sys, collections
    ver = sys.argv[1]
    R = load(_os.path.join(W, f'results/raw/rep/rep_{ver}.jsonl'))
    c = collections.Counter(r['rung'] for r in R.values())
    print(ver, dict(c))
