#!/usr/bin/env python3
"""Cost of the repaired programs (Linux 6.12.120). usage: cost_table.py <pipeline label> <divmod label> -> results/table_cost_612.md
ein = instructions of the rejected build as libbpf hands it to ePass, eout = instructions after ePass, ref_size = instructions of the
reference build (clang-21 -O2 -mcpu=v4) of the same program, insns_proc / ref_insns = verifier instructions processed (6.12) of the
repaired program / of the reference build. compile time: host, median of 15 runs (lift + default pipeline + codegen), `compile_time_repaired.csv`."""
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

import csv, sys, statistics
R = OUT_MATRIX
pl, dl = sys.argv[1], sys.argv[2]
key = lambda r: (r["cfg"], r["obj"], r["prog"])
a = [r for r in csv.DictReader(open(f"{R}/results/eval_{pl}.csv")) if r["verdict"] == "success"]
b = {key(r): r for r in csv.DictReader(open(f"{R}/results/eval_{dl}.csv"))}
ct = {}
for ln in open(f"{R}/results/compile_time_repaired.csv"):
    t = ln.strip().split(",")
    if len(t) >= 5 and t[3]:
        ct[t[0]] = (float(t[3]), float(t[4]))
q = lambda v, p: sorted(v)[min(len(v) - 1, int(p * len(v)))]
def stat(name, v, fmt="{:.2f}"):
    return f"| {name} | {fmt.format(statistics.median(v))} | {fmt.format(q(v, .1))} | {fmt.format(q(v, .9))} | {fmt.format(max(v))} | {len(v)} |"
def ratios(rows, num, den):
    return [int(r[num]) / int(r[den]) for r in rows if r[num] and r[den] and int(r[den]) > 0]
out = ["# Cost of the repaired programs, Linux 6.12.120\n",
       f"Class 1 = repaired by the default pipeline ({len(a)} instances, `eval_{pl}.csv`). Distribution over instances.\n",
       "| ratio | median | p10 | p90 | max | n |", "|---|---|---|---|---|---|"]
out.append(stat("instructions after ePass / rejected build", ratios(a, "eout", "ein")))
out.append(stat("instructions after ePass / reference build", ratios(a, "eout", "ref_size")))
vr = [int(r["insns_proc"]) / int(r["ref_insns"]) for r in a if r["insns_proc"] and r["ref_insns"] and int(r["ref_insns"]) > 0]
out.append(stat("verifier instructions processed, repaired / reference build", vr))
t = [ct[f"{r['cfg']}__{r['obj']}__{r['prog']}"] for r in a if f"{r['cfg']}__{r['obj']}__{r['prog']}" in ct]
if t:
    out.append(stat("compile time, microseconds (host, default pipeline)", [x[0] for x in t], "{:.0f}"))
    out.append(stat("compile time without the eight compiler-fix passes, microseconds", [x[1] for x in t], "{:.0f}"))
tot_in = sum(int(r["ein"]) for r in a if r["ein"]); tot_out = sum(int(r["eout"]) for r in a if r["eout"])
out.append(f"\nTotal instructions: {tot_in} before, {tot_out} after ePass ({100 * (tot_out - tot_in) / tot_in:+.1f}%); reference builds {sum(int(r['ref_size']) for r in a if r['ref_size'])}.\n")
# class 2
k = [r for r in b.values() if r["cause"] == "K19" and r["verdict"] == "success"]
out += ["## Class 2: `divmod_range` (the K19 instances it repairs)\n",
        f"{len(k)} instances. The guard is three emitted instructions (compare, `r = 0`, jump back), one executed per `%` or `/`.\n",
        "| ratio | median | p10 | p90 | max | n |", "|---|---|---|---|---|---|"]
base = {key(r): r for r in csv.DictReader(open(f"{R}/results/eval_{pl}.csv"))}
added = [int(r["eout"]) - int(base[key(r)]["eout"]) for r in k if base[key(r)]["eout"]]
out.append(stat("instructions with the guard / reference build", ratios(k, "eout", "ref_size")))
out.append(stat("verifier instructions processed, repaired / reference build", [int(r["insns_proc"]) / int(r["ref_insns"]) for r in k if r["ref_insns"] and int(r["ref_insns"]) > 0]))
out.append(stat("instructions added by the guards (absolute)", [float(x) for x in added], "{:.0f}"))
open(f"{R}/results/table_cost_612.md", "w").write("\n".join(out) + "\n")
print("\n".join(out))
