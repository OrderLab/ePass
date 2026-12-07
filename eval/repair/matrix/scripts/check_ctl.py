#!/usr/bin/env python3
"""Confirm the rejections with the control loader (same binary, ePass off) and list repairs whose control verdict is not failure.
usage: check_ctl.py <label>   (results/eval_<label>.csv, raw/ctl_<cfg>.base.csv)"""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


EVAL_ROOT = env("EVAL_ROOT")
OUT_MATRIX = _os.path.join(env("EVAL_RAW"), "repair", "matrix")      # everything this script writes (results/, results/raw/)
MATRIX_DIR = env("EVAL_MATRIX_DIR", _os.path.join(EVAL_ROOT, "corpus", "matrix"))    # known-good list, rejection table
MATRIX66_DIR = env("EVAL_MATRIX66_DIR", _os.path.join(MATRIX_DIR, "results-6.6"))

import csv, sys, collections
J = OUT_MATRIX
label = sys.argv[1]
rows = list(csv.DictReader(open(f"{J}/results/eval_{label}.csv")))
ctl = {}
for cfg in {r["cfg"] for r in rows}:
    try:
        for r in csv.DictReader(open(f"{J}/results/raw/ctl_{cfg}.base.csv")):
            ctl[(cfg, r["file_name"], r["prog_name"])] = r["verdict"]
    except FileNotFoundError:
        pass
c = collections.Counter(ctl.get((r["cfg"], r["obj"], r["prog"]), "missing") for r in rows)
print("control verdicts of the", len(rows), "rejected programs (ePass off, libbpf 1.6 loader):", dict(c))
bad = [r for r in rows if r["verdict"] == "success" and ctl.get((r["cfg"], r["obj"], r["prog"])) != "failure"]
print("repairs not confirmed by a failing control:", len(bad))
for r in bad: print("  ", r["cfg"], r["obj"], r["prog"], ctl.get((r["cfg"], r["obj"], r["prog"])))
