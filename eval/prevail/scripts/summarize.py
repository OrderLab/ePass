#!/usr/bin/env python3
"""Generate results/tables.txt (+ csv) from results/classification.csv and raw runs."""
import csv, json, collections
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
R = PREVAIL_RESULTS
rows = list(csv.DictReader(open(R + 'classification.csv')))
out = []
def P(*a): out.append(' '.join(str(x) for x in a))
fams = [('ALL', lambda r: True), ('selftests (st)', lambda r: r['family'] == 'selftest'), ('applications (bcc, xdp-tools, xdp-tutorial, libbpf-bootstrap, ePass tests, scx)', lambda r: r['family'] == 'application')]
P('TABLE 1. Funnel on the 2949 programs Linux 7.2.8 accepts (-mcpu=v4 reference build)')
P('%-40s %8s %8s %8s' % ('', 'ALL', 'selftest', 'app'))
def cnt(f, pred): return sum(1 for r in rows if f(r) and pred(r))
for label, pred in [('Linux-accepted programs', lambda r: True),
                    ('stock CLI: not attempted (error before analysis)', lambda r: r['cli'] == 'not-attempted'),
                    ('stock CLI: analysed', lambda r: r['cli'] in ('PASS', 'FAIL')),
                    ('stock CLI:   PASS', lambda r: r['cli'] == 'PASS'),
                    ('stock CLI:   FAIL', lambda r: r['cli'] == 'FAIL'),
                    ('fair config: not attempted', lambda r: r['fair'] == 'NOT-ATTEMPTED'),
                    ('fair config: analysed', lambda r: r['fair'] in ('PASS', 'FAIL')),
                    ('fair config:   PASS', lambda r: r['fair'] == 'PASS'),
                    ('fair config:   FAIL', lambda r: r['fair'] == 'FAIL')]:
    P('%-52s %6d %8d %8d' % (label, cnt(fams[0][1], pred), cnt(fams[1][1], pred), cnt(fams[2][1], pred)))
P()
P('TABLE 2. Why a program could not be analysed at all (fair config)')
c = collections.Counter(); ca = collections.Counter()
for r in rows:
    if r['fair'] == 'NOT-ATTEMPTED':
        c[r['reason']] += 1
        if r['family'] == 'application': ca[r['reason']] += 1
for k, v in c.most_common(): P('%5d (app %d)  %s' % (v, ca[k], k))
P()
P('TABLE 3. Rejections (FAIL, fair config) by class; first PREVAIL error + mechanical rules (scripts/classify.py)')
for label, pred in fams:
    fr = [r for r in rows if r['fair'] == 'FAIL' and pred(r)]
    P('--', label, len(fr), 'rejections')
    for k, v in collections.Counter(r['class'] for r in fr).most_common(): P('   %-10s %4d' % (k, v))
P()
P('TABLE 4. Rejection mechanisms')
for cl in ['platform', 'platform?', 'policy', 'domain', 'precision']:
    fr = [r for r in rows if r['fair'] == 'FAIL' and r['class'] == cl]
    P('==', cl, len(fr))
    for k, v in collections.Counter(r['mech'][:100] for r in fr).most_common(): P('   %4d  %s' % (v, k))
P()
P('TABLE 5. Per corpus (fair config)')
for corp in sorted(set(r['corpus'] for r in rows)):
    rs = [r for r in rows if r['corpus'] == corp]
    P('%-9s n=%4d NA=%4d PASS=%4d FAIL=%4d  | FAIL classes %s' % (corp, len(rs), sum(r['fair'] == 'NOT-ATTEMPTED' for r in rs), sum(r['fair'] == 'PASS' for r in rs), sum(r['fair'] == 'FAIL' for r in rs), dict(collections.Counter(r['class'] for r in rs if r['fair'] == 'FAIL'))))
P()
P('TABLE 6. Program type as assigned by PREVAIL: stock CLI vs normalised aliases')
raw = {(d['obj'], d['prog']): d for d in map(json.loads, open(R + 'raw/ref.pv_raw.jsonl'))}
fair = {(d['obj'], d['prog']): d for d in map(json.loads, open(R + 'raw/ref.pv_fair.jsonl'))}
P('programs typed "unknown" by the stock section table:', sum(1 for d in raw.values() if d['type'] == 'unknown'), '; after alias normalisation:', sum(1 for d in fair.values() if d['type'] == 'unknown'))
chg = collections.Counter()
for k in raw:
    a = raw[k]['status'] if raw[k]['phase'] == 'analyze' else 'NA'
    b = fair[k]['status'] if fair[k]['phase'] == 'analyze' else 'NA'
    chg[(a, b)] += 1
P('verdict transitions stock-table -> normalised (+groups) (own driver):', dict(chg))
P()
P('TABLE 7. Probe self-check and path-sensitivity')
pr = [json.loads(l) for l in open(R + 'raw/ref.pv_fair_probe.jsonl')]
ac = [d for d in pr if d.get('probe', {}).get('acyclic')]
P('FAIL programs probed:', len(pr), '; acyclic CFG:', len(ac), '; all-joined run reproduces PREVAIL error-label set:', sum(1 for d in ac if d['probe'].get('selfcheck')))
P('path enumeration verdict (all FAIL):', dict(collections.Counter(d['probe']['pe']['verdict'] for d in pr if 'pe' in d.get('probe', {}))))
cli = [json.loads(l) for l in open(R + 'raw/ref.jsonl')]
t = sorted(d['secs'] for d in cli)
P('stock CLI wall time per program: median %.3f s, p99 %.3f s, max %.3f s (timeout 60 s, hit by %d)' % (t[len(t) // 2], t[int(len(t) * .99)], t[-1], sum(d['timeout'] for d in cli)))
open(R + 'tables.txt', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
