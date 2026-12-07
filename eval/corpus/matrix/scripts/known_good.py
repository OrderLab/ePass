#!/usr/bin/env python3
"""Known-good set: every program of the reference build that the kernel accepts.

usage: python3 -I known_good.py        (reads $WORK/results/raw/ref.stock.all.csv, the unfiltered stock-veristat run of
                                         the `ref` objects; writes $WORK/results/known_good.txt, one "obj.bpf.o/prog" per line)

The reference run is made with:  scripts/run_guest.sh ref stock.all "" --no-pass2
"""
import csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D  # noqa: E402

src = f"{D}/results/raw/ref.stock.all.csv"
rows = list(csv.DictReader(open(src)))
good = [f"{r['file_name']}/{r['prog_name']}" for r in rows if r["verdict"] == "success"]
with open(f"{D}/results/known_good.txt", "w") as f:
    f.write("\n".join(good) + "\n")
print(f"{len(rows)} programs in the reference run, {len(good)} accepted -> results/known_good.txt")
