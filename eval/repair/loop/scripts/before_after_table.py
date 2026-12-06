#!/usr/bin/env python3
"""before_after_table.py: the per-program table of results/directive_scope_before_after.md from work/all.jsonl, the certificate and
the differential-test outputs."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


EVAL_ROOT = env("EVAL_ROOT")
LOOP_WORK = _os.path.join(env("EVAL_RAW"), "repair", "loop")
_os.makedirs(LOOP_WORK, exist_ok=True)
_os.chdir(LOOP_WORK)       # the scripts use the relative directories stage/ raw/ work/ results/ below this directory
OBJROOT = env("EVAL_OBJS")

import json, re, collections
R = {json.loads(l)['id']: json.loads(l) for l in open('work/all.jsonl')}
cert = {}
for l in open('results/cert_multi_table.md'):
    if l.startswith('| ') and ':' in l and 'object' not in l:
        c = [x.strip() for x in l.strip().strip('|').split('|')]
        cert[c[0]] = c
dt = {}
for l in open('results/dt_nooracle.md'):
    if l.startswith('| cand'):
        c = [x.strip() for x in l.strip().strip('|').split('|')]
        dt[c[0]] = c
def cls(popt, narrowed):
    if not popt: return 'zero cost (pipeline)'
    if narrowed == 'true' or 'loop_counter' in popt or re.search(r'narrow:', popt) or re.search(r'size:\d+:\d+:\d+:[1-9]', popt): return 'narrowing'
    if 'clamp(' in popt: return 'guard'
    return 'zero cost (remat)'
rows = []
for i, j in sorted(R.items()):
    if (j.get('nfuncs') or 0) < 2: continue
    b, a = j['before'], j['after']
    if 'LOADED' not in (b['status'], a['status']): continue
    if not (b['popt'] or a['popt']) and b['status'] == a['status'] == 'LOADED':
        rows.append((i, j['nfuncs'], '(none: pipeline)', '(none)', 0, 'LOADED', 'LOADED', 'zero cost (pipeline)', 'no directive: unaffected', 'byte-identical' if j.get('final_identical') else 'differ'))
        continue
    pl = j.get('place', {})
    its_b = pl.get('before', {}).get('items_after', [])
    outside = sum(x.get('outside', 0) for x in its_b) if b['status'] == 'LOADED' else '-'
    missed = sum(1 for x in its_b if x['item'].startswith('clamp') and x.get('guards_added', [0] * 99)[x['intended']] == 0)
    name = i.split('__', 1)[1]
    cfg, rest = (name.split('__', 1) + [''])[:2]
    obj, prog = ('__'.join(rest.split('__')[:-1]), rest.split('__')[-1]) if i.startswith('R__') else ('st__test_tcp_custom_syncookie.bpf.o', 'tcp_custom_syncookie')
    if i.startswith('S__'): cfg = 'D d-c21-Oz'
    key_c = next((k for k in cert if k.endswith(f'{obj} : {prog}') and k.startswith(cfg + ' ')), None)
    c = cert.get(key_c)
    d = dt.get(f'cand__{name}') if i.startswith('R__') else None
    if c and c[5].strip('*') == 'yes':
        ev = f'**certified** by 7.2.8 (K = {c[6]}, controls (i)/(ii) rejected)'
    elif d:
        ev = f'no oracle (7.2.8 rejects the original); equal to the reference build on {d[2]} of {d[1]} inputs, reaching {d[3]}'
    elif 'softirq_exit_btf' in i:
        ev = 'no oracle; tp_btf has no test run; bytes of main and subprogram identical to `softirq_exit` (raw_tp), which is equal on 19 of 19'
    elif 'setget' in i:
        ev = 'no oracle; sock_ops has no BPF_PROG_TEST_RUN (-524): not testable'
    else:
        ev = '?'
    bd = b['popt'] if b['status'] == 'LOADED' else f"REJECTED ({b.get('gave_up','')[:40]})"
    rows.append((i, j['nfuncs'], bd, a['popt'], outside if b['status'] == 'LOADED' else f'- (all {missed} items applied nowhere)', b['status'], a['status'], cls(a['popt'], a.get('narrowed')), ev, ''))
print('| job (config, object, program) | functions | directive before the fix (loop of the unmodified tree) | directive after the fix | guards outside the intended function in the lowered program before the fix | before | after | class | evidence after the fix (6.12.120 / 7.2.8) |')
print('|---|---|---|---|---|---|---|---|---|')
for r in rows:
    print(f'| {r[0]} | {r[1]} | `{r[2]}` | `{r[3]}` | {r[4]} | {r[5]} | {r[6]} | {r[7]} | {r[8]}{(" (" + r[9] + ")") if r[9] else ""} |')
