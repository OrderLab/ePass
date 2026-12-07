#!/usr/bin/env python3
"""python3 -I mk_lists.py : candidate lists for the two old kernels.

Candidates = the programs of the reference-set configuration that the newer kernel accepts and the old kernel rejects
(inputs/ref_failures_<ver>.tsv: obj, prog, "prog FAIL errno=N", first failure message) plus the real-tool candidates of all 16
compiler configurations (results/real_candidates.csv, from real_compare.py).

Writes   results/cands_<ver>.tsv   cfg, obj, prog, sha256, set, ref_msg
         results/list_<ver>.txt    one "stage_c/<cfg>/<obj><TAB><prog>" line per candidate: the input of guest/collect.py
Copies   the candidates' objects to $EVAL_RAW/version-induced/stage_c/<cfg>/ (from $EVAL_OBJS/kernel-7.2/<cfg>/)
Env      EVAL_ROOT, EVAL_RAW, EVAL_OBJS (kernel-7.2/ holds the compiler matrix built against the 7.2.8 selftests: MATRIX_RUN=7.2 in corpus/matrix)
"""
import csv, os, hashlib, collections, shutil, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
HERE = os.path.join(env('EVAL_ROOT'), 'corpus/version-induced')
RES = f'{HERE}/results'
OBJS = os.path.join(env('EVAL_OBJS'), 'kernel-7.2')
STAGE = os.path.join(env('EVAL_RAW'), 'version-induced')
sha = {}
def objsha(cfg, o):
    k = f'{cfg}/{o}'
    if k not in sha:
        sha[k] = hashlib.sha256(open(f'{OBJS}/{cfg}/{o}', 'rb').read()).hexdigest()
    return sha[k]
for ver in ('6.12', '6.6'):
    cands = collections.OrderedDict()   # (cfg,obj,prog) -> msg
    for l in open(f'{HERE}/inputs/ref_failures_{ver}.tsv'):
        f = l.rstrip('\n').split('\t')
        cands[('ref', f[0], f[1])] = {'set': 'ref-set', 'msg': f[3] if len(f) > 3 else ''}
    for r in csv.DictReader(open(f'{RES}/real_candidates.csv')):
        if r['ver'] != ver: continue
        k = (r['cfg'], r['file'], r['prog'])
        cands.setdefault(k, {'set': 'real-tool', 'msg': ''})
    with open(f'{RES}/cands_{ver}.tsv', 'w') as o, open(f'{RES}/list_{ver}.txt', 'w') as lst:
        o.write('cfg\tobj\tprog\tsha256\tset\tref_msg\n')
        for (cfg, obj, prog), v in cands.items():
            o.write(f'{cfg}\t{obj}\t{prog}\t{objsha(cfg, obj)}\t{v["set"]}\t{v["msg"]}\n')
            lst.write(f'stage_c/{cfg}/{obj}\t{prog}\n')
    print(ver, len(cands), 'candidates', len({(c[0], c[1]) for c in cands}), 'objects')
# staging dir for the guests: the objects of every candidate, under stage_c/<cfg>/<obj>
need = set()
for ver in ('6.12', '6.6'):
    for l in list(open(f'{RES}/cands_{ver}.tsv'))[1:]:
        f = l.split('\t'); need.add((f[0], f[1]))
for cfg, obj in sorted(need):
    os.makedirs(f'{STAGE}/stage_c/{cfg}', exist_ok=True)
    dst = f'{STAGE}/stage_c/{cfg}/{obj}'
    if not os.path.exists(dst): shutil.copy(f'{OBJS}/{cfg}/{obj}', dst)
print(len(need), 'objects staged in', f'{STAGE}/stage_c')
