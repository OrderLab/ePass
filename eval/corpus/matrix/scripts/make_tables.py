#!/usr/bin/env python3
"""results/table_matrix.md from matrix_summary.csv + rootcause.csv (per-configuration counts).
usage: make_tables.py [results_dir]   (default: $WORK/results of the selected run)"""
import csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D, RUN  # noqa: E402
R = sys.argv[1] if len(sys.argv) > 1 else f"{D}/results"
EXCL = ("K01", "K02", "K15", "K17") + (("K25",) if RUN == "6.6" else ())
summ = list(csv.DictReader(open(f"{R}/matrix_summary.csv")))
rc = list(csv.DictReader(open(f"{R}/rootcause.csv")))
genuine = {}
for r in rc:
    if r["status"] == "reject" and r["cause"].split()[0] not in EXCL:
        genuine[r["cfg"]] = genuine.get(r["cfg"], 0) + 1
out = ["| config | compile fail | no such program | object unopenable | programs evaluated | changed vs ref | accepted | **verifier-rejected** | rejected objects | loader error | rejected / changed | rejections not in K01,K02,K15,K17 |",
       "|---|---|---|---|---|---|---|---|---|---|---|---|"]
for s in summ:
    c = s["cfg"]
    pct = (s["reject_pct_of_changed"] + "%") if s["reject_pct_of_changed"] else "-"
    out.append(f"| {c} | {s['compile_fail']} | {s['missing']} | {s['objerr']} | {s['evaluated']} | {s['changed'] or '-'} | {s['ok']} | {'**'+s['reject']+'**' if c != 'ref' else s['reject']} | {s['reject_objs']} | {s['loaderr']} | {pct} | {genuine.get(c, 0) if c != 'ref' else '-'} |")
print("\n".join(out))
