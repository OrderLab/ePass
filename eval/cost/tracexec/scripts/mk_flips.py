#!/usr/bin/env python3
import os, glob, sys
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
Y = os.path.normpath(os.path.join(HERE, '..')) + '/'    # cost/tracexec: results/ and scripts/ live here
X = (os.environ.get('EVAL_COST_WORK') or os.path.join(os.environ.get('EVAL_RAW') or sys.exit('EVAL_RAW is not set; run: . eval/env.sh'), 'cost')) + '/tracexec/'   # raw inputs (large, not committed)

G=[('g6666','6.6.66'),('g66b','6.6.163'),('g612d','6.12.120')]
out=['# Second lever: branch polarity (`flip`), alone and with `forget` (sys_execve of selected release objects, `epass-tune --flips 150`)\n',
     'Search driver as in `table_repair.md` (budget 300 loads, 240 s). flips only = `--no-forget --flips 150`; forget + flips = `--flips 150` (flips searched on top of the best forget set). processed = verifier instructions of the best accepted program; "-" = nothing accepted.\n',
     '| kernel | object | mode | original | baseline (!phi) | best accepted | forget sites | flips kept | flip candidates | loads | search s |','|---|---|---|---|---|---|---|---|---|---|---|']
for g,k in G:
    for f in sorted(glob.glob(X+'results/flips/%s/*__*.txt'%g)):
        base=os.path.basename(f)[:-4]; lab,mode=base.split('__')
        d={}
        for line in open(f,errors='replace'):
            p=line.rstrip('\n').split('\t')
            if p[0]=='SUMMARY':
                for kv in p[3:]:
                    if '=' in kv:
                        a,b=kv.split('=',1); d[a]=b
        wall=round(int(d.get('search_wall_ms','0'))/1000,1)
        out.append('| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |'%(k,lab,mode.replace('flipsonly','flips only').replace('forget_flips','forget + flips'),d.get('orig_processed','-'),d.get('base_processed','-') if d.get('base_ok')=='1' else 'rejected (%s)'%d.get('base_processed','-'),d.get('best_processed','-') if d.get('best_ok')=='1' else '-',d.get('best_sites','-'),d.get('best_flips','-'),d.get('flip_cands','-'),d.get('loads','-'),wall))
open(Y+'results/flips.md','w').write('\n'.join(out)+'\n')
print('\n'.join(out))

# PROVENANCE_HOOK
import re as _re
for _f in ('results/table_repro.md','results/table_repair.md','results/headroom.md','results/behaviour.md','results/flips.md'):
    _p = Y + _f
    try: _t = open(_p).read()
    except OSError: continue
    if 'Provenance (applies' in _t: continue
    _a, _b = _t.split('\n', 1)
    open(_p, 'w').write(_a + '\n\n' + open(Y + 'scripts/provenance.md').read() + '\n' + _b.lstrip('\n'))
