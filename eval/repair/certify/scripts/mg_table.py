#!/usr/bin/env python3
import json, re, collections, os as _os
P = _os.environ['CERTIFY_WORK'] if _os.environ.get('CERTIFY_WORK') else _os.path.join(_os.environ['EVAL_RAW'], 'repair', 'certify')
def A(x): return dict(t.split('=', 1) for t in x['apply'].split('\t')[1:] if '=' in t)
R = {}
for k in ('oracle', 'old612'):
    for l in open(f'{P}/results/mg/mg_{k}.jsonl'):
        r = json.loads(l); R[(k, r['path'], r['prog'])] = r
# test-run results
tr = {}; cur = None
for l in open(f'{P}/results/mg/testrun_9.txt'):
    l = l.rstrip('\n')
    if l.startswith('########'): w = l.split()[1]
    elif l.startswith('## '): cur = (w,) + tuple(l[3:].split()); tr[cur] = {'ret': []}
    elif l.startswith('LOAD'): tr[cur]['load'] = l
    elif l.startswith('RUN'): tr[cur]['ret'].append(re.search(r'retval=(\d+)', l).group(1))
progs = [('D/st__verifier_may_goto_1.bpf.o', 'may_goto_simple'), ('D/st__verifier_may_goto_1.bpf.o', 'may_goto_batch_0'), ('D/st__verifier_may_goto_1.bpf.o', 'may_goto_batch_1'),
         ('D/st__verifier_may_goto_1.bpf.o', 'may_goto_batch_2'), ('D/st__verifier_may_goto_2.bpf.o', 'may_goto_c_code'),
         ('D/st__verifier_bpf_fastcall.bpf.o', 'may_goto_interaction_x86_64'), ('D/st__verifier_bpf_fastcall.bpf.o', 'may_goto_interaction_arm64'), ('Q/st__verifier_bpf_fastcall.bpf.o', 'may_goto_interaction'),
         ('D/st__verifier_stack_ptr.bpf.o', 'stack_check_size_512_with_may_goto'), ('D/st__verifier_stack_ptr.bpf.o', 'stack_check_size_512_with_may_goto_jit')]
def v(x):
    a = A(x)
    if a.get('loaded') == '1': return f"loads, {a.get('processed')} insns"
    m = x['fail'].split('msg=')[-1][:40] if x['fail'] else a.get('errno', '?')
    return f"REJECTED ({m}), {a.get('processed', '-')} insns"
out = ['| program (object) | may_goto offsets: stock -> merged | 7.2.8 stock | 7.2.8 merged | 6.12.120 stock | 6.12.120 merged | test-run retval 7.2.8 stock / merged | test-run retval 6.12 stock / merged |', '|---|---|---|---|---|---|---|---|']
for o, p in progs:
    path = 'mgobjs/' + o
    ro = R[('oracle', path, p)]; rg = R[('old612', path, p)]
    offs = lambda x: ','.join('+%d' % f[1] if f[1] >= 0 else '%d' % f[1] for f in x.get('mg', [])) or 'none'
    t = lambda w, m: '/'.join(tr.get((w, p, m), {}).get('ret', [])[:1]) or 'n/a'
    out.append(f"| {p} ({o.split('/')[0]}: {o.split('/')[1].replace('st__','').replace('.bpf.o','')}) | {offs(ro['raw'])} -> {offs(ro['pipe'])} | {v(ro['raw'])} | {v(ro['pipe'])} | {v(rg['raw'])} | {v(rg['pipe'])} | {t('oracle','raw')} / {t('oracle','pipe')} | {t('old612','raw')} / {t('old612','pipe')} |")
print('\n'.join(out))
open(f'{P}/results/mg_table.md', 'w').write('\n'.join(out) + '\n')
