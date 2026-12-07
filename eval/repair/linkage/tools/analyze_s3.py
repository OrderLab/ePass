#!/usr/bin/env python3
"""Step 3 analysis: results/s3_programs.csv (one row per program) and results/s3_variants.csv (one row per variant)."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the linkage runs: work/ (variant objects, job lists, batches) and results/ (inventory, raw verdicts, summaries)
Z = _os.path.join(env("EVAL_RAW"), "repair", "linkage")
EVAL_OBJS = env("EVAL_OBJS")

import json, csv, sys, os, collections, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zclass

M = {m["job"]: m for m in csv.DictReader(open(Z + "/work/batches/s3/jobs_meta.csv"))}
base = {(r["set"], r["obj"], r["prog"]): r for r in csv.DictReader(open(Z + "/results/baseline_612.csv"))}
braw = {}
for l in open(Z + "/results/raw/baseline.6.12.jsonl"):
    r = json.loads(l)
    braw[r["job"]] = r
V = []
for l in open(Z + "/results/raw/s3.6.12.jsonl"):
    r = json.loads(l)
    m = M[r["job"]]
    b = base[(m["set"], m["obj"], m["prog"])]
    cls, msg, loc = zclass.classify(r)
    V.append(dict(set=m["set"], obj=m["obj"], prog=m["prog"], mode=m["mode"], funcs=m["funcs"], verdict=r["verdict"], insns=r.get("insns", "") if r["verdict"] == "success" else "",
                  after_loc=loc, after_msg=msg[:120], btf_err=b["btf_err"], base_msg=b["msg"][:120], base_loc=b["loc"]))
with open(Z + "/results/s3_variants.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(V[0]))
    w.writeheader()
    w.writerows(V)
by = collections.defaultdict(list)
for v in V:
    by[(v["set"], v["obj"], v["prog"])].append(v)
P = []
for k, vs in by.items():
    b = base[k]
    inv = [v for v in vs if v["mode"] == "involved"]
    al = [v for v in vs if v["mode"] == "all"]
    sg = [v for v in vs if v["mode"] == "single"]
    def res(v):
        if v is None:
            return ""
        return ("LOADS %s" % v["insns"]) if v["verdict"] == "success" else ("rej: " + v["after_msg"])
    P.append(dict(set=k[0], obj=k[1], prog=k[2], btf_err=b["btf_err"], base_loc=b["loc"], base_msg=b["msg"][:100], n_global=b["n_global"],
                  involved_funcs=inv[0]["funcs"] if inv else "", involved=res(inv[0] if inv else None),
                  all=res(al[0] if al else None), n_singles=len(sg), singles_loading=sum(1 for v in sg if v["verdict"] == "success"),
                  any_loads=int(any(v["verdict"] == "success" for v in vs))))
with open(Z + "/results/s3_programs.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(P[0]))
    w.writeheader()
    w.writerows(P)
c = collections.Counter((p["set"], p["any_loads"]) for p in P)
print(len(P), "programs;", sorted(c.items()))
