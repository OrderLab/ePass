#!/usr/bin/env python3
# python3 -I real_compare.py : compare the newer kernel's verdicts ($EVAL_RAW/version-induced/7.2/<cfg>.csv) with the 6.12 / 6.6 guest runs
# of the real-tool objects ($EVAL_RAW/version-induced/<ver>/<cfg>.csv, from guest-real.sh). Writes results/real_candidates.csv.
# real_objects.sha256 (sha256sum of $EVAL_RAW/version-induced/stage/<cfg>/<obj>, as 'hash  cfg/obj') is written by stage-real-objects.sh.
import csv, collections, hashlib, os, sys
import os, sys
def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
RAW=os.path.join(env('EVAL_RAW'),'version-induced'); HERE=os.path.join(env('EVAL_ROOT'),'corpus/version-induced')
cfgs='ref c17-O2 c18-O2 c19-O2 c20-O2 c21-O0 c21-O1 c21-O3 c21-Os c21-Oz c21-v1 c21-v2 c21-v3 gcc-O1 gcc-O2 gcc-Os'.split()
sha={}
for l in open(f'{RAW}/real_objects.sha256'):
    h,p=l.split(); c,o=p.split('/'); sha[(c,o)]=h
out=csv.writer(open(f'{HERE}/results/real_candidates.csv','w',newline=''))
out.writerow(['ver','cfg','file','prog','sha256','v728','vold'])
summ=[]
for ver in ('6.12','6.6'):
    for c in cfgs:
        base={}
        for r in csv.DictReader(open(f'{RAW}/7.2/{c}.csv')):
            if r['file_name'].startswith('st__'): continue
            base[(r['file_name'],r['prog_name'])]=r['verdict']
        new={}
        for r in csv.DictReader(open(f'{RAW}/{ver}/{c}.csv')):
            new[(r['file_name'],r['prog_name'])]=r['verdict']
        common=set(base)&set(new)
        acc=[k for k in common if base[k]=='success']
        bad=[k for k in acc if new[k]!='success']
        for k in sorted(bad):
            out.writerow([ver,c,k[0],k[1],sha.get((c,k[0]),''),base[k],new[k]])
        summ.append((ver,c,len(base),len(new),len(common),len(acc),len(bad)))
print('ver cfg n728 nold common acc728 acc728_rejected_old')
for s in summ: print(*s)
for ver in ('6.12','6.6'):
    print(ver,'total candidates',sum(s[6] for s in summ if s[0]==ver),'of',sum(s[5] for s in summ if s[0]==ver))
