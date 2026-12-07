#!/usr/bin/env python3
"""results/matrix_wide.csv: one row per known-good program, one column per config:
ok | REJ:<cause code> | LOADERR | OBJERR | NOCOMPILE | MISSING   (+ ref_insns, corpus, prog_type)"""
import csv, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D, MAIN_ORDER
R = f"{D}/results"
rc = {(r["cfg"], r["obj"], r["prog"]): r for r in csv.DictReader(open(f"{R}/rootcause.csv"))}
rows = {}
for r in csv.DictReader(open(f"{R}/matrix.csv")):
    k = (r["obj"], r["prog"])
    d = rows.setdefault(k, dict(obj=r["obj"], prog=r["prog"], corpus=r["corpus"], prog_type=r["prog_type"], ref_insns=r["ref_insns"]))
    s = r["status"]
    if s == "ok":
        v = "ok" if r["cfg"] == "ref" or r["changed"] == "1" else "ok(same bytecode)"
    elif s == "reject":
        v = "REJ:" + rc[(r["cfg"], r["obj"], r["prog"])]["cause"].split()[0]
    else:
        v = {"loaderr": "LOADERR", "objerr": "OBJERR", "compile_fail": "NOCOMPILE", "missing": "MISSING"}[s]
    d[r["cfg"]] = v
with open(f"{R}/matrix_wide.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["obj", "prog", "corpus", "prog_type", "ref_insns"] + MAIN_ORDER)
    w.writeheader()
    w.writerows(rows.values())
print(len(rows), "rows")
