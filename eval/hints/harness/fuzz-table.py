#!/usr/bin/env python3
import re, os, sys
def env(name):
    v = os.environ.get(name)
    if not v: sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HINTS_WORK = os.environ.get('HINTS_WORK') or os.path.join(env('EVAL_WORK'), 'hints')
# raw run output; to rebuild the tables from the committed data use HINTS_RESULTS=<eval>/hints/results/raw
R = (os.environ.get('HINTS_RESULTS') or os.path.join(HINTS_WORK, 'results')) + '/'
def summ(f):
    if not os.path.exists(R+f): return None
    tot=acc=app=viol=0; vp={}
    for l in open(R+f,errors='replace'):
        if l.startswith('FUZZ'):
            d=dict(re.findall(r'(\w+)=(\S+)',l))
            tot+=int(d['iters']); acc+=int(d['accepted']); app+=int(d['runs_with_applied_hint']); viol+=int(d['violations'])
            if int(d['violations']): vp[d['prog']]=vp.get(d['prog'],0)+int(d['violations'])
    return tot,acc,app,viol,vp
rows=[
 ('shipped v2, `BPF_F_TEST_STATE_FREQ` (checkpoint at every prune point): core fuzz','vm-fuzzsf-v2.log'),
 ('shipped v2, state-freq: S1 contract fuzz','vm-s1fsf-v2.log'),
 ('shipped v2, state-freq: adversarial contract fuzz `s1h_*`','vm-s1hfsf-v2.log'),
 ('shipped v2, state-freq: `s1_pre_prune` x3 + precision programs (n_prec_a/b/stack/stack2) x 6000','vm-s1sf-v2.log'),
 ('**sensitivity** m4 (no containment check), core fuzz','vm-fuzz-m4-narrow.log'),
 ('**sensitivity** holes-v1 (earlier contract code), adversarial contract fuzz','vm-s1hf-holes-v1.log'),
 ('**sensitivity** v1 (no read mark in the contract check), S1 fuzz WITHOUT state-freq','vm-s1f-v1.log'),
 ('**sensitivity** v1, `s1sf` set (state-freq)','vm-s1sf-v1.log'),
 ('**sensitivity** m3 (generalization is a write), `s1sf` set','vm-s1sf-m3-liveness.log'),
 ('**sensitivity** m1 (precision stops at the hint), `s1sf` set','vm-s1sf-m1-backtrack.log'),
]
print('| run | loads | with an applied hint | accepted | violations | where |')
print('|---|---|---|---|---|---|')
for name,f in rows:
    r=summ(f)
    if r is None:
        print(f'| {name} | (not run) | | | | |'); continue
    tot,acc,app,viol,vp=r
    where=', '.join(f'{k}:{v}' for k,v in sorted(vp.items()))
    print(f'| {name} (`{f[:-4]}`) | {tot:,} | {app:,} | {acc:,} | **{viol}** | {where} |')
