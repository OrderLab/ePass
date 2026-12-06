import json, re
def ap(d):
    for l in d.get('out', []):
        if l.startswith('APPLY'):
            return dict(x.split('=', 1) for x in l.split('\t')[1:] if '=' in x)
    return {}
def fail(d):
    for l in d.get('out', []):
        if l.startswith('FAIL'):
            return l
    return ''
def runs(d):
    return [l.split('\t')[1:] for l in d.get('out', []) if l.startswith('RUN\t')]
def loadj(f):
    out = {}
    for l in open(f):
        r = json.loads(l); out[(r['path'], r['prog'], r['popt'])] = r
    return out
def cmp_runs(a, b):
    """a,b: lists of [hex, rv, len, outhash, ctxhash]; returns (n_comparable, n_equal, n_mismatch)"""
    ok = eq = bad = 0
    for x, y in zip(a, b):
        if int(x[1]) < 0 or int(y[1]) < 0:   # test_run error (not testable)
            continue
        ok += 1
        if x[1:] == y[1:]: eq += 1
        else: bad += 1
    return ok, eq, bad
