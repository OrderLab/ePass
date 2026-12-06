#!/usr/bin/env python3
"""Parse raw/<set>/<id>.txt files from epass-tune into a list of dicts."""
import glob, os, re, sys
def parse(path):
    d = {'trials': [], 'kept': [], 'diff': [], 'time': None, 'wall_s': None}
    try:
        lines = open(path, errors='replace').read().splitlines()
    except FileNotFoundError:
        return None
    for ln in lines:
        f = ln.split('\t')
        if f[0] == 'SUMMARY':
            d['obj'] = f[1]
            if len(f) > 2 and f[2] == 'ERROR':
                d['error'] = f[3] if len(f) > 3 else ''
            else:
                d['sec'] = f[2]
                for kv in f[3:]:
                    if '=' in kv:
                        k, v = kv.split('=', 1)
                        d[k] = v
        elif f[0] == 'TRIAL' and f[1] != 'n':
            d['trials'].append(f[1:])
        elif f[0] == 'KEPT':
            d['kept'].append(f[1:])
        elif f[0] == 'DIFF':
            d['diff'].append(f[1:])
        elif f[0] == 'TIME':
            d['time'] = f[1:]
        elif f[0].startswith('WALL_S'):
            m = re.match(r'WALL_S (\S+)', ln)
            if m:
                d['wall_s'] = float(m.group(1))
    return d
def num(d, k):
    v = d.get(k, '-')
    return int(v) if v not in ('-', '', None) and re.fullmatch(r'\d+', v) else None
if __name__ == '__main__':
    for p in sorted(glob.glob(sys.argv[1] + '/*.txt')):
        d = parse(p)
        print(os.path.basename(p), d.get('error') or d.get('orig_processed'), d.get('base_processed'))
