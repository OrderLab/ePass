#!/usr/bin/env python3
"""table_matrix_66_vs_612.md: per configuration the 6.6.163 counts next to the 6.12.120 counts (counts only, no root-cause write-up).
Reads the results directories of both runs ($EVAL_RAW/matrix/6.6/results and .../6.12/results) and writes into the 6.6 one."""
import csv, collections, os, sys
def _env(n):
    v = os.environ.get(n)
    if not v:
        sys.exit(f"{n} is not set; run: . eval/env.sh")
    return v
M6 = f"{_env('EVAL_RAW')}/matrix/6.6/results"; M12 = f"{_env('EVAL_RAW')}/matrix/6.12/results"
EXCL6 = {"K01", "K02", "K15", "K17", "K25"}; EXCL12 = {"K01", "K02", "K15", "K17"}
def load(R, EXCL):
    s = {r["cfg"]: r for r in csv.DictReader(open(f"{R}/matrix_summary.csv"))}
    g = collections.Counter()
    for r in csv.DictReader(open(f"{R}/rootcause.csv")):
        if r["status"] == "reject" and r["cause"].split()[0] not in EXCL: g[r["cfg"]] += 1
    return s, g
s6, g6 = load(M6, EXCL6); s12, g12 = load(M12, EXCL12)
order = ["c21-O0", "c21-O0h", "c21-O1", "c21-Os", "c21-O3", "c21-Oz", "c21-v1", "c21-v2", "c21-v3", "c17-O2", "c18-O2", "c19-O2", "c20-O2", "gcc-O1", "gcc-O2", "gcc-Os"]
L = ["| config | 6.6.163: evaluated | 6.6: verifier-rejected | 6.6: genuine | 6.12.120: evaluated | 6.12: verifier-rejected | 6.12: genuine |", "|---|---|---|---|---|---|---|"]
for c in order:
    a = s6[c]
    b = s12.get(c)
    L.append(f"| {c} | {a['evaluated']} | {a['reject']} | {g6[c]} | " + (f"{b['evaluated']} | {b['reject']} | {g12[c]} |" if b else "- | - | - |"))
L.append(f"\nKnown-good programs: 6.6.163 = {s6['ref']['known_good']}, 6.12.120 = {s12['ref']['known_good']}. `c21-O0` on 6.6 uses the 6.6 tree's own libbpf headers, whose helper pointers are not `const`: clang -O0 then emits `callx` for every helper call (814 of the 970 rejections, cluster K25, excluded from `genuine`); `c21-O0h` is the same -O0 build with the `const` helper declarations (6.12's `bpf_helper_defs.h`, identical helper ids) and is the comparable -O0 row.")
open(f"{M6}/table_matrix_66_vs_612.md", "w").write("\n".join(L) + "\n"); print("\n".join(L))
