#!/usr/bin/env python3
"""results/reverse_table.txt: Linux 7.2.8 verdicts (hints/results/reference-7.2.8/stock-*.txt) vs PREVAIL (stock CLI) on the synthetic
programs of hints/progs (compiled by `make -C eval/hints`; objects in $HINTS_WORK/progs/out). Linux 6.12 verdicts are added afterwards by
add_linux612_column.py."""
import re, subprocess, time, resource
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
C = (os.environ.get('HINTS_REF728') or os.path.join(env('EVAL_ROOT'), 'hints', 'results', 'reference-7.2.8')) + '/'
D = (os.environ.get('HINTS_OBJS') or os.path.join(os.environ.get('HINTS_WORK') or os.path.join(env('EVAL_WORK'), 'hints'), 'progs', 'out')) + '/'
PV = PREVAIL
lin = {}
for f in ['l1', 'p1', 'p2', 'p2n']:
    for l in open(C + 'stock-%s.txt' % f):
        m = re.match(r'RESULT prog=(\S+) verdict=(\S+) .*insns=(\d+)', l)
        if m: lin[m.group(1)] = (m.group(2), int(m.group(3)), re.search(r'msg="([^"]*)"', l).group(1) if 'msg=' in l else '')
def run(obj, sec, prog, extra=()):
    t = time.time()
    p = subprocess.run([PV, *extra, D + obj, sec, prog], capture_output=True, text=True, timeout=300)
    first = p.stdout.strip().splitlines()
    return ('PASS' if first and first[0].startswith('PASS') else 'FAIL' if first and first[0].startswith('FAIL') else 'ERR:' + (p.stderr.strip() or p.stdout.strip()).splitlines()[0][:50]), time.time() - t, (first[1][:70] if first and first[0].startswith('FAIL') and len(first) > 1 else '')
out = ['%-16s %-34s %-48s %-28s' % ('program', 'Linux 7.2.8 (earlier run)', 'PREVAIL stock CLI, default options', 'PREVAIL with --max-call-stack-frames 16 --max-inlined-calls 1000000')]
rows = [('l1.o', 'l1_%s' % n) for n in ['100', '1000', '10000', '100000', '150000', '200000', '250000', '1000000']] + \
       [('p1.o', 'p1x_%s' % k) for k in ['4', '8', '12', '16', '17', '18', '20', '24']] + \
       [('p2.o', 'p2_idx_static'), ('p2.o', 'p2_idx_global'), ('p2.o', 'p2_idx_global_chk')] + \
       [('p2n.o', 'p2n_%s_%s' % (t, k)) for t in 'sg' for k in ['12', '8', '6', '4', '1']]
for obj, prog in rows:
    l = lin.get(prog)
    ls = '%s (%d insns%s)' % (l[0], l[1], '; ' + l[2][:40] if l[2] else '') if l else '?'
    v, t, msg = run(obj, 'xdp', prog)
    extra = ''
    if prog.startswith('p2n'):
        v2, t2, m2 = run(obj, 'xdp', prog, ['--max-call-stack-frames', '16', '--max-inlined-calls', '1000000'])
        extra = '%s %.2fs' % (v2, t2)
    out.append('%-16s %-48s %-52s %s' % (prog, ls, '%s %.3fs %s' % (v, t, msg), extra))
os.makedirs(PREVAIL_RESULTS, exist_ok=True)
open(PREVAIL_RESULTS + 'reverse_table.txt', 'w').write('\n'.join(out) + '\n')
print('\n'.join(out))
