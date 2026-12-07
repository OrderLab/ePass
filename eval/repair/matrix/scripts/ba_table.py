#!/usr/bin/env python3
"""ba_table.py <label>...: one column per cmp_<label>.csv (control-accepted programs only)."""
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

import csv, sys, collections, re
M = OUT_MATRIX + "/results"
def norm(r):
    r = re.sub(r"\s*\(at \d+\)", "", r)
    r = re.sub(r"^(no stack space|unsupported|invalid input): ", "", r)
    return r.split(" (")[0]
cols = {}
for lab in sys.argv[1:]:
    rows = list(csv.DictReader(open(f"{M}/cmp_{lab}.csv")))
    ok = [r for r in rows if r["base_verdict"] == "success"]
    c = dict(programs=len(rows), control=len(ok),
             compiled=sum(r["epass_outcome"] == "compiled" for r in ok),
             fallback=sum(r["epass_outcome"] == "fallback" for r in ok),
             none=sum(r["epass_outcome"] not in ("compiled", "fallback") for r in ok),
             regress=sum(r["flip"] == "regress" for r in rows),
             fixes=sum(r["flip"] == "fix" for r in rows),
             reasons=collections.Counter(norm(r["reason"]) for r in ok if r["epass_outcome"] == "fallback"))
    cols[lab] = c
print("| | " + " | ".join(cols) + " |")
print("|---|" + "---|" * len(cols))
for k, name in [("programs", "programs in the list"), ("control", "accepted with ePass off"), ("compiled", "compiled (of those)"),
                ("fallback", "fallback (of those)"), ("none", "no ePass outcome logged"), ("regress", "**regressions**"), ("fixes", "control rejects, ePass output accepted")]:
    print(f"| {name} | " + " | ".join(str(c[k]) for c in cols.values()) + " |")
allr = sorted(set(k for c in cols.values() for k in c["reasons"]), key=lambda k: -sum(c["reasons"][k] for c in cols.values()))
for r in allr:
    print(f"| fallback: {r} | " + " | ".join(str(c["reasons"].get(r, 0)) for c in cols.values()) + " |")
