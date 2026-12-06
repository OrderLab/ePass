#!/usr/bin/env python3
"""What remains per cluster.  usage: remaining.py <tag> -> results/remaining_<tag>.md"""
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

import csv, re, sys, collections
J = OUT_MATRIX
tag = sys.argv[1]
rows = [r for r in csv.DictReader(open(f"{J}/results/eval_{tag}.csv")) if r["genuine"] == "1"]
msg = {}
cfg = None; t = open(f"{J}/results/left_{tag}.txt").read().split("\n"); i = 0
while i < len(t):
    l = t[i]
    if l.startswith("=== "): cfg = l[4:]; i += 1; continue
    if l and not l.startswith(" "):
        msg[(cfg, l)] = (t[i + 1].strip(), t[i + 2].strip()); i += 3; continue
    i += 1
def norm(m):
    m = re.sub(r"R\d+", "R?", m); m = re.sub(r"0x[0-9a-f]+", "X", m); m = re.sub(r"-?\d+", "N", m)
    return m.split(" | ")[0][:90]
by = collections.defaultdict(lambda: dict(n=0, fixed=0, cov=0, left=collections.Counter(), ex={}))
for r in rows:
    c = by[r["cause"]]
    c["n"] += 1
    if r["verdict"] == "success": c["fixed"] += 1; continue
    if r["outcome"] != "compiled": c["cov"] += 1; continue
    m = msg.get((r["cfg"], f"{r['obj']}/{r['prog']}"), ("", "no log"))
    k = norm(m[1]); c["left"][k] += 1; c["ex"].setdefault(k, f"{r['cfg']} {r['obj']}/{r['prog']}" + (f" at `{m[0][:40]}`" if m[0] else ""))
out = ["| cluster | genuine instances | repaired | not compiled (coverage) | compiled, still rejected | why (kernel message), example |", "|---|---|---|---|---|---|"]
for cl in sorted(by):
    c = by[cl]
    left = sum(c["left"].values())
    why = "; ".join(f"{n}x {k} (e.g. {c['ex'][k]})" for k, n in c["left"].most_common(3))
    out.append(f"| {cl} | {c['n']} | {c['fixed']} | {c['cov']} | {left} | {why} |")
open(f"{J}/results/remaining_{tag}.md", "w").write("\n".join(out) + "\n")
print("\n".join(out))
