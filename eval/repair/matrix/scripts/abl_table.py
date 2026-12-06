#!/usr/bin/env python3
"""Per-pass ablation: one default-on pass off at a time, over the 1171 rejections of the compiler matrix. usage: abl_table.py <base label>"""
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
R = OUT_MATRIX
base = sys.argv[1]
key = lambda r: (r["cfg"], r["obj"], r["prog"])
b = {key(r): r for r in csv.DictReader(open(f"{R}/results/eval_{base}.csv"))}
nb = sum(r["verdict"] == "success" for r in b.values())
out = ["| pass disabled | repaired (of 1171) | lost | clusters of the lost |", "|---|---|---|---|", f"| none (default pipeline) | {nb} | 0 | |"]
for p in ["stack_promote", "zext_args", "frame_align", "ptr_bool", "edge_eq", "ext_cse", "ctx_cse", "undef_init"]:
    a = {key(r): r for r in csv.DictReader(open(f"{R}/results/eval_abl_{p}.csv"))}
    lost = [k for k in b if b[k]["verdict"] == "success" and a[k]["verdict"] != "success"]
    gained = [k for k in b if b[k]["verdict"] != "success" and a[k]["verdict"] == "success"]
    na = sum(r["verdict"] == "success" for r in a.values())
    cl = collections.Counter(b[k]["cause"] for k in lost)
    out.append(f"| {p} | {na} | {len(lost)}{' (+%d gained)' % len(gained) if gained else ''} | {' '.join(f'{c}:{n}' for c, n in sorted(cl.items()))} |")
open(f"{R}/results/table_ablation_612.md", "w").write("\n".join(out) + "\n")
print("\n".join(out))
