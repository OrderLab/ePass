#!/usr/bin/env python3
"""results/table_matrix_vs_7.2.8.md: per configuration, 6.12.120 next to 7.2.8, both from matrix_summary.csv / rootcause.csv.
Needs $MATRIX_REF728_RESULTS."""
import csv, collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D as _W, env  # noqa: E402
Q = f"{_W}/results"; D = env("MATRIX_REF728_RESULTS")
EXCL = {"K01", "K02", "K15", "K17"}
def load(R):
    s = {r["cfg"]: r for r in csv.DictReader(open(f"{R}/matrix_summary.csv"))}
    g = collections.Counter(); a = collections.Counter()
    for r in csv.DictReader(open(f"{R}/rootcause.csv")):
        if r["status"] == "reject":
            a[r["cfg"]] += 1
            if r["cause"].split()[0] not in EXCL: g[r["cfg"]] += 1
    return s, g
qs, qg = load(Q); ds, dg = load(D)
order = ["c21-O0", "c21-O1", "c21-Os", "c21-O3", "c21-Oz", "c21-v1", "c21-v2", "c21-v3", "c17-O2", "c18-O2", "c19-O2", "c20-O2", "gcc-O1", "gcc-O2", "gcc-Os"]
L = ["| config | 6.12.120: evaluated | 6.12: verifier-rejected | 6.12: genuine | 6.12: rejected / changed | 7.2.8: evaluated | 7.2.8: verifier-rejected | 7.2.8: genuine | 7.2.8: rejected / changed |", "|---|---|---|---|---|---|---|---|---|"]
tq = [0, 0]; td = [0, 0]
for c in order:
    a, b = qs[c], ds[c]
    L.append(f"| {c} | {a['evaluated']} | {a['reject']} | {qg[c]} | {a['reject_pct_of_changed']}% | {b['evaluated']} | {b['reject']} | {dg[c]} | {b['reject_pct_of_changed']}% |")
    tq[0] += int(a["reject"]); tq[1] += qg[c]; td[0] += int(b["reject"]); td[1] += dg[c]
L.append(f"| **total** | | **{tq[0]}** | **{tq[1]}** | | | **{td[0]}** | **{td[1]}** | |")
L.append(f"\nKnown-good programs: 6.12.120 = {qs['ref']['known_good']}, 7.2.8 = {ds['ref']['known_good']} (different sets, see known_good_compare.md).")
open(f"{Q}/table_matrix_vs_7.2.8.md", "w").write("\n".join(L) + "\n"); print("\n".join(L))
