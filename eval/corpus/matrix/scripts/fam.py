"""fam.py <message substring> [programs] [log lines] [disasm lines before] [cfg]: examples of one family of rejections."""
import os, sys, csv, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D
import parse_runs as P
from show import around
pat=sys.argv[1]; n=int(sys.argv[2]) if len(sys.argv)>2 else 1; nlog=int(sys.argv[3]) if len(sys.argv)>3 else 10; before=int(sys.argv[4]) if len(sys.argv)>4 else 8
cfgf=sys.argv[5] if len(sys.argv)>5 else None
rows=[r for r in csv.DictReader(open(f'{D}/results/rejected.csv')) if r['status']=='reject' and pat in r['msg'] and (not cfgf or r['cfg']==cfgf)]
seen=[]; 
for r in rows:
    k=(r['obj'],r['prog'])
    if k in seen: continue
    seen.append(k)
print(f"## '{pat}': {len(rows)} rows, {len(seen)} programs; cfgs={dict(collections.Counter(r['cfg'] for r in rows))}")
done=set()
for r in rows:
    k=(r['obj'],r['prog'])
    if k in done: continue
    done.add(k)
    if len(done)>n: break
    run=P.load_run(r['cfg'],'stock'); v=run[k]
    print(f"### {r['cfg']} {k[0]} {k[1]} insns={v['insns']}")
    lg=[l for l in v["log"] if not P.STAT_RE.match(l) or l.startswith("R")]
    print("\n".join(l[:210] for l in lg[-nlog:]))
    fi=v['fail_insn']
    try:
        idx=int(fi.split(':')[0]); print('--- disasm'); print(around(r['cfg'],k[0],k[1],idx,before,1))
    except Exception as e: print('(no idx)',fi)
