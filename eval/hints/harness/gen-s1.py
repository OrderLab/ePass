#!/usr/bin/env python3
"""Hint files + command list for the S1 (CONTRACT) tests."""
import os, sys
def env(name):
    v = os.environ.get(name)
    if not v: sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HINTS_WORK = os.environ.get('HINTS_WORK') or os.path.join(env('EVAL_WORK'), 'hints')
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from insn import parse
H = HINTS_WORK + '/gen/hints'
os.makedirs(H, exist_ok=True)
os.makedirs(HINTS_WORK + '/gen/cmds', exist_ok=True)
out = []
def mainlen(dis, f):
    rows = parse(f'{HINTS_WORK}/progs/out/{dis}.dis', f)
    return rows[-1][0] + 1
def hint(name, *lines):
    open(f'{H}/s1-{name}.hint', 'w').write('\n'.join(lines) + '\n')
def case(obj, prog, expect, hname=None, extra=''):
    h = f' -H hints/s1-{hname}.hint' if hname else ''
    out.append(f'# EXPECT {prog} {hname or "nohint"}: {expect}')
    out.append(f'-l 4{h} {extra} {obj} {prog}'.replace('  ', ' '))
a = mainlen('s1', 's1_pre_ok'); b = mainlen('s1', 's1_post_ok'); c = mainlen('s1', 's1_both')
d = mainlen('s1', 's1_pre_bad_site')
hint('pre63', f'pre {a} r1 0 63')
hint('pre63-bad', f'pre {d} r1 0 63')
hint('pre255', f'pre {a} r1 0 255')
hint('post63', f'post {b} r0 0 63')
hint('post31', f'post {b} r0 0 31')
hint('both', f'pre {c} r1 0 63', f'post {c} r0 0 63')
hint('both-postbad', f'pre {c} r1 0 63', f'post {c} r0 0 7')
case('s1.o', 's1_pre_ok', 'REJECT (callee sees an unknown argument)')
case('s1.o', 's1_pre_ok', 'ACCEPT (PRE [0,63] checked at 2 sites, assumed in callee)', 'pre63')
case('s1.o', 's1_pre_ok', 'REJECT (PRE [0,255] is satisfied by the callers but too wide for tab)', 'pre255')
case('s1.o', 's1_pre_bad_site', 'REJECT')
case('s1.o', 's1_pre_bad_site', 'REJECT at the call site that passes an unbounded value', 'pre63-bad')
case('s1.o', 's1_post_ok', 'REJECT (global result is an unknown scalar)')
case('s1.o', 's1_post_ok', 'ACCEPT (POST [0,63] checked at the exit, assumed after the call)', 'post63')
case('s1.o', 's1_post_ok', 'REJECT (POST [0,31] violated at the exit of the callee)', 'post31')
case('s1.o', 's1_post_bad', 'REJECT')
case('s1.o', 's1_post_bad', 'REJECT (callee returns up to 255)', 'post63')
case('s1.o', 's1_both', 'REJECT')
case('s1.o', 's1_both', 'ACCEPT (PRE+POST)', 'both')
case('s1.o', 's1_both', 'REJECT (POST [0,7] violated)', 'both-postbad')
e = mainlen('s1', 's1_pre_prune')
hint('pre63-prune', f'pre {e} r1 0 63')
for fl in ('', '--state-freq'):
    case('s1.o', 's1_pre_prune', 'REJECT', None, fl)
    case('s1.o', 's1_pre_prune', 'REJECT: contract violated on the 500 path, not pruned', 'pre63-prune', fl)
# P2: global callee, argument range lost at the boundary
p2 = mainlen('p2', 'p2_idx_global')
hint('p2-pre', f'pre {p2} r1 0 63')
case('p2.o', 'p2_idx_global', 'REJECT (stock: argument range lost at the global boundary)')
case('p2.o', 'p2_idx_global', 'ACCEPT with PRE [0,63]', 'p2-pre')
# malformed contracts
hint('bad-static', 'pre 5 r1 0 63')              # insn 5 is not a global subprog start
hint('bad-reg', f'pre {a} r6 0 63')               # r6 is not an argument register
hint('bad-reg0', f'pre {a} r0 0 63')
hint('bad-post-loc', f'post {b} r1 0 63')
hint('bad-stack', f'raw {a} 2 1 65528 0 63 0 63')  # CONTRACT on a stack slot
case('s1.o', 's1_pre_ok', 'load fails (-EINVAL): not a subprogram start', 'bad-static')
case('s1.o', 's1_pre_ok', 'load fails: PRE on r6', 'bad-reg')
case('s1.o', 's1_pre_ok', 'load fails: PRE on r0', 'bad-reg0')
case('s1.o', 's1_post_ok', 'load fails: POST on r1', 'bad-post-loc')
case('s1.o', 's1_pre_ok', 'load fails: CONTRACT on stack', 'bad-stack')
# a static callee (n_sub_static_ok in neg.o: callee at insn 5) cannot carry a contract
hint('static-callee', 'pre 5 r1 0 63')
case('neg.o', 'n_sub_static_ok', 'load fails: contract on a static subprogram', 'static-callee')
open(HINTS_WORK + '/gen/cmds/cmds-s1.txt', 'w').write('\n'.join(out) + '\n')
print(a, b, c, p2, len(out))
