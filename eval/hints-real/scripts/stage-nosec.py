#!/usr/bin/env python3
"""stage-nosec.py LIST OBJROOT NAME N: "obj.o/prog" lines of LIST (objects under OBJROOT), grouped by object, split into
N stages $HINTS_REAL_WORK/stage-NAME-k/ for vm/guest-nosec.sh (both loaders, no search). Env LOPT: loader options
(e.g. -E)."""
import os, shutil, sys
W = os.environ['HINTS_REAL_WORK']
here = os.path.dirname(os.path.abspath(__file__))
lst, root, name, n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
byobj = {}
for l in (x.strip() for x in open(lst)):
    if l:
        byobj.setdefault(l.split('/', 1)[0], []).append(l)
stages, cnt = [[] for _ in range(n)], [0] * n
for o, ls in sorted(byobj.items(), key=lambda kv: -len(kv[1])):
    k = cnt.index(min(cnt))
    stages[k].append((o, ls))
    cnt[k] += len(ls)
for k in range(n):
    st = '%s/stage-%s-%d' % (W, name, k)
    shutil.rmtree(st, ignore_errors=True)
    os.makedirs(st + '/o')
    for b in ('hpload', 'hpload-stock'):
        shutil.copy(os.path.join(W, 'bin', b), st)
    shutil.copy(os.path.join(here, '..', 'vm', 'guest-nosec.sh'), st)
    with open(st + '/progs.txt', 'w') as f:
        for o, ls in stages[k]:
            shutil.copy(os.path.join(root, o), st + '/o/' + o)
            f.write('\n'.join(ls) + '\n')
    env = ('LOPT="%s" ' % os.environ['LOPT']) if os.environ.get('LOPT') else ''
    open(st + '/guest.sh', 'w').write('#!/bin/sh\n%ssh ./guest-nosec.sh\n' % env)
    print(st, len(stages[k]), 'objects', cnt[k], 'programs')
