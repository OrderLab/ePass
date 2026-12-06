#!/usr/bin/env python3
"""Cluster summary for 6.12 next to the 7.2.8 numbers. -> $WORK/results/cluster_summary.md, genuine_stats.txt
Needs $MATRIX_REF728_RESULTS (rootcause.csv of the 7.2.8 run)."""
import csv, collections, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D as _W, env  # noqa: E402
Q = f"{_W}/results"
D = env("MATRIX_REF728_RESULTS")
NONGEN = {"K01", "K02", "K15", "K17"}
def load(p):
    rows = [r for r in csv.DictReader(open(p)) if r["status"] == "reject"]
    for r in rows: r["cl"] = r["cause"].split()[0]
    return rows
q, d = load(f"{Q}/rootcause.csv"), load(f"{D}/rootcause.csv")
def stats(rows):
    c = collections.defaultdict(lambda: dict(inst=0, progs=set(), objs=set(), cfgs=collections.Counter()))
    for r in rows:
        x = c[r["cl"]]; x["inst"] += 1; x["progs"].add((r["obj"], r["prog"])); x["objs"].add(r["obj"]); x["cfgs"][r["cfg"]] += 1
    return c
qs, ds = stats(q), stats(d)
names = {}
for r in q + d:
    names.setdefault(r["cl"], r["cause"])
out = ["| cluster | cause (6.12 name) | genuine | 6.12 instances | 6.12 distinct programs | 6.12 objects | 7.2.8 instances | 7.2.8 distinct programs |", "|---|---|---|---|---|---|---|---|"]
for k in sorted(set(qs) | set(ds)):
    a, b = qs.get(k), ds.get(k)
    out.append(f"| {k} | {names[k][4:].replace("|", "/")} | {'no' if k in NONGEN else 'yes'} | {a['inst'] if a else 0} | {len(a['progs']) if a else 0} | {len(a['objs']) if a else 0} | {b['inst'] if b else 0} | {len(b['progs']) if b else 0} |")
def gstats(rows, label):
    g = [r for r in rows if r["cl"] not in NONGEN]
    go = [r for r in g if r["cfg"] != "c21-O0"]
    allp = {(r["obj"], r["prog"]) for r in rows}
    return (f"{label}: rejections {len(rows)}, distinct programs rejected in >=1 config {len(allp)}; genuine instances {len(g)}, genuine distinct programs "
            f"{len({(r['obj'], r['prog']) for r in g})} (in {len({r['obj'] for r in g})} objects); genuine distinct programs outside -O0 "
            f"{len({(r['obj'], r['prog']) for r in go})}; genuine instances outside -O0 {len(go)}")
txt = gstats(q, "6.12.120") + "\n" + gstats(d, "7.2.8")
open(f"{Q}/cluster_summary.md", "w").write("\n".join(out) + "\n")
open(f"{Q}/genuine_stats.txt", "w").write(txt + "\n")
print("\n".join(out)); print(); print(txt)
