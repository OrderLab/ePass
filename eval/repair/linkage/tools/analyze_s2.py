#!/usr/bin/env python3
"""Step 2 analysis: results/s2_functions.csv, s2_programs.csv, and markdown tables.
usage: analyze_s2.py <tag> <single_batch>[,<single_batch>...] [<all_batch>[,..]]   (batch names under work/batches, jsonl in results/raw)"""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the linkage runs: work/ (variant objects, job lists, batches) and results/ (inventory, raw verdicts, summaries)
Z = _os.path.join(env("EVAL_RAW"), "repair", "linkage")
EVAL_OBJS = env("EVAL_OBJS")

import sys, os, json, csv, collections, statistics
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zclass

kv = os.environ.get("KV", "6.12")


def load(batch):
    meta = {m["job"]: m for m in csv.DictReader(open("%s/work/batches/%s/jobs_meta.csv" % (Z, batch)))}
    recs = {}
    for l in open("%s/results/raw/%s.%s.jsonl" % (Z, batch, kv)):
        r = json.loads(l)
        recs[r["job"]] = r
    return meta, recs


def main():
    tag = sys.argv[1]
    singles = sys.argv[2].split(",")
    alls = sys.argv[3].split(",") if len(sys.argv) > 3 and sys.argv[3] else []
    base = {(r["set"], r["obj"], r["prog"]): r for r in csv.DictReader(open(Z + "/results/baseline_612.csv"))}
    inv = {(r["set"], r["obj"], r["func"]): r for r in csv.DictReader(open(Z + "/results/inventory_functions.csv"))}
    rows = []
    for b in singles:
        meta, recs = load(b)
        for j, m in meta.items():
            r = recs[j]
            key = (m["set"], m["obj"], m["prog"])
            bi = int(base[key]["insns"])
            reason = zclass.s2_reason(r)
            ins = int(r["insns"]) if reason == "loads" else None
            f = inv.get((m["set"], m["obj"], m["funcs"]), {})
            val = (1 if m["funcs"] in r.get("validated", []) else 0) if reason == "loads" and "validated" in r else ""
            rows.append(dict(set=m["set"], obj=m["obj"], prog=m["prog"], func=m["funcs"], base=bi, after=ins, reason=reason, validated=val,
                             msg=zclass.last_msg(r)[:100] if reason != "loads" else "", calls=f.get("calls", ""), refs=f.get("refs", ""),
                             nfunc_insns=f.get("insns", ""), proto_ok=f.get("proto_ok", ""), proto_why=f.get("proto_why", "")))
    with open("%s/results/s2_functions_%s.csv" % (Z, tag), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    allrows = {}
    for b in alls:
        meta, recs = load(b)
        for j, m in meta.items():
            r = recs[j]
            reason = zclass.s2_reason(r)
            allrows[(m["set"], m["obj"], m["prog"])] = (m["funcs"], int(r["insns"]) if reason == "loads" else None, reason)
    # per program
    byprog = collections.defaultdict(list)
    for r in rows:
        byprog[(r["set"], r["obj"], r["prog"])].append(r)
    prow = []
    for key, rs in byprog.items():
        bi = rs[0]["base"]
        ok = [r for r in rs if r["reason"] == "loads"]
        best = min((r["after"] for r in ok), default=None)
        allf = allrows.get(key)
        ao = allf[1] if allf else None
        # all_ok: when only a single function loaded and no all-job exists, all_ok = best (same flip)
        if allf is None and len(ok) == 1:
            ao = ok[0]["after"]
        prow.append(dict(set=key[0], obj=key[1], prog=key[2], btf_err=base[key]["btf_err"], base=bi, n_static=len(rs), n_loads=len(ok), best_single=best,
                         best_func=min(ok, key=lambda r: r["after"])["func"] if ok else "", all_ok=ao,
                         all_funcs=allf[0] if allf else (ok[0]["func"] if len(ok) == 1 else ""), all_reason=allf[2] if allf else ""))
    prow.sort(key=lambda r: -r["base"])
    with open("%s/results/s2_programs_%s.csv" % (Z, tag), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(prow[0]))
        w.writeheader()
        w.writerows(prow)
    print("programs", len(prow), "function-flips", len(rows), collections.Counter(r["reason"] for r in rows))


main()
