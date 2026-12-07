#!/usr/bin/env python3
"""python3 -I mk_old_repair.py <series> : what the repair driver does with the valid programs that the old kernel rejects.

For every "<object> <program>" of inputs/valid_rejected.lst (the original evaluation programs that are valid and that the
6.12 / 6.6 verifier rejects): stock verdict, pipeline alone, pipeline + repair loop. Reads the run directory written by
guest/repair-old.sh: $EVAL_RAW/bpfix/old/<series>/rep/<case>.<prog>.{stock,pipe,loop}.out, series = 6.12 or 6.6.
Where the stock and pipeline outputs are missing, their columns are taken from rounds 0 and 1 of the loop output (the same loads; a
program that ePass cannot compile has no round 1 and the hook loader loads the original, so its pipeline column is the stock verdict).
Prints a Markdown table and the counts per outcome; with an output path as 2nd argument also writes it there.
Outcomes: exact(remat) = repaired without any added check; guard / narrowing = a check was inserted (a narrowing rejects inputs the
source accepted); pipeline = repaired by the default pipeline; 'artefact (round 0)' = the driver loaded the program at round 0
although the stock loader rejects it (a driver artefact: no function info), or the stock loader accepts it; not loaded."""
import re, os, sys, collections
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
series = sys.argv[1]
RUN = os.path.join(env('EVAL_RAW'), 'bpfix', 'old', series, 'rep')
LST = os.path.join(env('EVAL_ROOT'), 'corpus/bpfix/inputs/valid_rejected.lst')
def tsv(path):
    try: lines = open(path).read().splitlines()
    except FileNotFoundError: return None
    t = next((l.split('\t') for l in lines if l.startswith('TSV\t')), None)
    if t is None: return None
    return dict(status=t[2], rounds=int(t[3]), orig=int(t[4]), base=t[5], final=t[6], narrowed=t[10], popt=t[11], gave=t[12] if len(t) > 12 else '')
def res(path):
    try: s = open(path).read()
    except FileNotFoundError: return None
    m = re.search(r'^RESULT \S+ \S+ (OK|FAIL) errno=(\d+)', s, re.M)
    return (m.group(1), m.group(2)) if m else None
def rounds_of(path):
    """(verdict of round 0, verdict of round 1) from the round lines of a repair-driver output, as ('OK'|'FAIL', errno) or None:
    round 0 is the unmodified program (stock), round 1 the default pipeline. Used when no separate stock / pipeline outputs exist."""
    try: s = open(path).read()
    except FileNotFoundError: return None, None
    r = re.findall(r'^round\s+(\d+): (LOADED|rejected)', s, re.M)
    v = lambda n: (('OK' if r[n][1] == 'LOADED' else 'FAIL'), '') if len(r) > n else None
    return v(0), v(1)
def kind(t):
    if t is None: return 'n/a'
    if t['status'] == 'LOADED':
        if t['rounds'] == 0: return 'artefact (round 0)'
        return ('narrowing' if t['narrowed'] == 'true' else 'guard' if ('clamp' in t['popt'] or 'loop_counter' in t['popt']) else 'exact(remat)' if 'remat' in t['popt'] else 'pipeline') + ' ' + t['popt']
    return 'not loaded'
rows = []; sm = collections.Counter()
for l in open(LST):
    if not l.strip(): continue
    o, p = l.split()
    c = os.path.basename(o)[:-2]
    st = res(f'{RUN}/{c}.{p}.stock.out'); pi = res(f'{RUN}/{c}.{p}.pipe.out')
    r0, r1 = rounds_of(f'{RUN}/{c}.{p}.loop.out')
    # no default-pipeline round = ePass produced no program (or the same one) and the hook loader loads the original: stock verdict
    st = st or r0; pi = pi or (r1 if r1 else r0)
    k = kind(tsv(f'{RUN}/{c}.{p}.loop.out'))
    rows.append((c, p, st, pi, k)); sm[k.split()[0]] += 1
out = [f'| object (build) | stock {series} | pipeline alone | repair loop |', '|---|---|---|---|']
for c, p, st, pi, k in rows:
    out.append(f'| {c} {p} | {st[0] if st else "n/a"} | {pi[0] if pi else "n/a"} | {k} |')
out += ['', 'counts: ' + ', '.join(f'{a}: {b}' for a, b in sorted(sm.items()))]
print('\n'.join(out))
if len(sys.argv) > 2: open(sys.argv[2], 'w').write('\n'.join(out) + '\n')
