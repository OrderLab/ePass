#!/usr/bin/env python3
"""results/rejected.csv (+ results/filters/rej_<cfg>.txt) from results/rootcause.csv.
Columns = rootcause.csv columns + cluster (K code) + genuine (1/0).
genuine = status==reject and cluster not in NONGENUINE (invalid -O0 CO-RE code, BTF the kernel refuses,
compiler without the feature, loader errors; K25, the 6.6 header artefact, in the 6.6 run)."""
import csv, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D, MAIN_ORDER, RUN
R = f"{D}/results"
NONGENUINE = {"K01", "K02", "K15", "K17"} | ({"K25"} if RUN == "6.6" else set())
rows = list(csv.DictReader(open(f"{R}/rootcause.csv")))
for r in rows:
    r["cluster"] = r["cause"].split()[0]
    r["genuine"] = 1 if (r["status"] == "reject" and r["cluster"] not in NONGENUINE) else 0
cols = list(rows[0].keys())
with open(f"{R}/rejected.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=cols)
    w.writeheader()
    w.writerows(rows)
os.makedirs(f"{R}/filters", exist_ok=True)
by = collections.defaultdict(list)
for r in rows:
    if r["status"] == "reject":
        by[r["cfg"]].append(f"{r['obj']}/{r['prog']}")
for cfg, l in by.items():
    open(f"{R}/filters/rej_{cfg}.txt", "w").write("\n".join(l) + "\n")
print(len(rows), "rows;", sum(r["genuine"] for r in rows), "genuine instances;",
      len({(r['obj'], r['prog']) for r in rows if r["genuine"]}), "genuine distinct programs")
