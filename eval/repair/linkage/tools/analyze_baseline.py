#!/usr/bin/env python3
"""results/baseline_612.csv from results/raw/baseline.6.12.jsonl (+inventory)"""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the linkage runs: work/ (variant objects, job lists, batches) and results/ (inventory, raw verdicts, summaries)
Z = _os.path.join(env("EVAL_RAW"), "repair", "linkage")
EVAL_OBJS = env("EVAL_OBJS")

import sys,json,csv,collections,os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import zclass

kv=sys.argv[1] if len(sys.argv)>1 else '6.12'
R=[json.loads(l) for l in open(Z+'/results/raw/baseline.%s.jsonl'%kv)]
M={r['job']:r for r in csv.DictReader(open(Z+'/work/batches/baseline/jobs_meta.csv'))}
P={(r['set'],r['obj'],r['prog']):r for r in csv.DictReader(open(Z+'/results/inventory_programs.csv'))}
out=csv.writer(open(Z+'/results/baseline_%s.csv'%kv.replace('.',''),'w',newline=''))
out.writerow(['job','set','obj','prog','cls','loc','insns','msg','n_sub','n_static','n_global','static_calls','global_calls','static_refs','n_static_proto_ok','static_names','global_names','btf_err'])
c=collections.Counter()
for r in R:
    m=M[r['job']]; cls,msg,loc=zclass.classify(r)
    p=P[(m['set'],m['obj'],m['prog'])]
    out.writerow([r['job'],m['set'],m['obj'],m['prog'],cls,loc,r.get('insns',''),msg[:200],p['n_sub'],p['n_static'],p['n_global'],p['static_calls'],p['global_calls'],p['static_refs'],p['n_static_proto_ok'],p['static_names'],p['global_names'],int(bool(r.get('btf_err')))])
    c[(m['set'],cls,loc)]+=1
for k,v in sorted(c.items()): print(k,v)
