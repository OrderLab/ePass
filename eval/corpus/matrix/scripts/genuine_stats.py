#!/usr/bin/env python3
"""Headline counts of one run from $WORK/results/rootcause.csv: rejections, distinct programs, genuine instances and programs.

usage: python3 -I genuine_stats.py [--exclude-config CFG]...
  (6.12)  one line, the format of cluster_stats.py;
  (--exclude-config) the 6.6 headline: two lines, one without the excluded configuration(s) -- the c21-O0 row of the 6.6 run is
  built with headers that make clang emit `callx`; c21-O0h is its comparable replacement -- and one over all rows.
Genuine = verifier rejection whose cluster is not K01, K02, K15, K17 (and not K25 in the 6.6 run). "Outside -O0" leaves out c21-O0 and c21-O0h.
"""
import argparse, csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D, RUN, KVER  # noqa: E402

NONGEN = {"K01", "K02", "K15", "K17"} | ({"K25"} if RUN == "6.6" else set())
ap = argparse.ArgumentParser()
ap.add_argument("--exclude-config", action="append", default=[])
a = ap.parse_args()
rows = [r for r in csv.DictReader(open(f"{D}/results/rootcause.csv")) if r["status"] == "reject"]
for r in rows:
    r["cl"] = r["cause"].split()[0]


def stats(rs):
    g = [r for r in rs if r["cl"] not in NONGEN]
    go = [r for r in g if r["cfg"] not in ("c21-O0", "c21-O0h")]
    return dict(rejections=len(rs), distinct=len({(r["obj"], r["prog"]) for r in rs}), genuine=len(g),
                genuine_progs=len({(r["obj"], r["prog"]) for r in g}), genuine_objs=len({r["obj"] for r in g}),
                genuine_progs_outsideO0=len({(r["obj"], r["prog"]) for r in go}))


def line(label, s):
    return (f"{label}: rejections {s['rejections']}, distinct programs {s['distinct']}; genuine instances {s['genuine']}, "
            f"genuine distinct programs {s['genuine_progs']} (in {s['genuine_objs']} objects); "
            f"genuine distinct programs outside -O0 {s['genuine_progs_outsideO0']}")


if a.exclude_config:
    kept = [r for r in rows if r["cfg"] not in a.exclude_config]
    print(line(f"{KVER} without configuration(s) {', '.join(a.exclude_config)}", stats(kept)))
    print(line(f"{KVER} all configurations", stats(rows)))
else:
    s = stats(rows)
    g = [r for r in rows if r["cl"] not in NONGEN]
    go = [r for r in g if r["cfg"] != "c21-O0"]
    print(f"{KVER}: rejections {s['rejections']}, distinct programs rejected in >=1 config {s['distinct']}; genuine instances {s['genuine']}, "
          f"genuine distinct programs {s['genuine_progs']} (in {s['genuine_objs']} objects); genuine distinct programs outside -O0 "
          f"{len({(r['obj'], r['prog']) for r in go})}; genuine instances outside -O0 {len(go)}")
