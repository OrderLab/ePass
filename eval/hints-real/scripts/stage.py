#!/usr/bin/env python3
"""stage.py SETFILE NAME N [ID...]: the programs of SETFILE (tsv: set id obj prog), grouped by object, split into N
stages $HINTS_REAL_WORK/stage-NAME-k/ for vm/guest-pipeline.sh: the search driver, both loaders, the objects and
jobs.txt. All programs of one object stay together (their records share the object's section). Objects: obj
`tx/LABEL/...` is $EVAL_OBJS/tracexec/LABEL/..., `progs/...` is under $HINTS_REAL_WORK (tools/build.sh), an absolute path is used as is, anything else is under
$EVAL_COST_OBJS. Env BUDGET, SECS, MODE (search | all) are passed to the guest."""
import csv, os, shutil, sys

W = os.environ['HINTS_REAL_WORK']
here = os.path.dirname(os.path.abspath(__file__))


def objpath(o):
    if o.startswith('/'):
        return o
    if o.startswith('tx/'):
        return os.path.join(os.environ['EVAL_OBJS'], 'tracexec', o[3:])
    if o.startswith('progs/'):
        return os.path.join(W, o)
    return os.path.join(os.environ['EVAL_COST_OBJS'], o)


def main():
    setfile, name, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
    only = set(sys.argv[4:])
    rows = [r for r in csv.DictReader(open(setfile), delimiter='\t') if not only or r['id'] in only]
    byobj = {}
    for r in rows:
        byobj.setdefault(r['obj'], []).append(r)
    loads, stages = [0] * n, [[] for _ in range(n)]
    for obj, rs in sorted(byobj.items(), key=lambda kv: -len(kv[1])):
        k = loads.index(min(loads))
        stages[k].append((obj, rs))
        loads[k] += len(rs)
    for k in range(n):
        st = '%s/stage-%s-%d' % (W, name, k)
        shutil.rmtree(st, ignore_errors=True)
        os.makedirs(st + '/o')
        shutil.copy(os.environ['EPASS_TUNE'], st + '/epass-tune')
        for b in ('hpload', 'hpload-stock'):
            shutil.copy(os.path.join(W, 'bin', b), st)
        shutil.copy(os.path.join(here, '..', 'vm', 'guest-pipeline.sh'), st)
        open(st + '/dynbins', 'w').write('epass-tune\n')
        lines = []
        for obj, rs in stages[k]:
            key = obj.lstrip('/').replace('/', '__').replace('.bpf.o', '').replace('.o', '')
            shutil.copy(objpath(obj), '%s/o/%s.o' % (st, key))
            lines.append('%s|o/%s.o|%s' % (key, key, ' '.join('%s__%s:%s' % (r['set'], r['id'], r['prog']) for r in rs)))
        open(st + '/jobs.txt', 'w').write('\n'.join(lines) + '\n')
        env = ' '.join('%s=%s' % (v, os.environ[v]) for v in ('BUDGET', 'SECS', 'MODE') if v in os.environ)
        open(st + '/guest.sh', 'w').write('#!/bin/sh\n%ssh ./guest-pipeline.sh\n' % (('env ' + env + ' ') if env else ''))
        print(st, len(stages[k]), 'objects', loads[k], 'programs')


main()
