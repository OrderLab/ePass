#!/usr/bin/env python3
"""BCF programs the 6.12 control rejects: by original error class, how many load after the merged default pipeline and how many only because
an undefined register is defined as 0 (ablation run with gopt noundefzero + popt !undef_init; that gopt existed only in the measured build).
usage: bcf_rejected_table612.py <cmp label> <ablation label or ->"""
import csv, sys, collections, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import parse_runs as P
import os, sys
def env(name, default=None):
    v = os.environ.get(name, default)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
RES = os.environ.get("EVAL_BCF_OUT") or env("EVAL_ROOT") + "/corpus/bcf/results"
lab, abl = sys.argv[1], sys.argv[2]
rows = list(csv.DictReader(open(f"{RES}/cmp_{lab}.csv")))
bp = {(r["obj"], r["prog"]): r for r in csv.DictReader(open(f"{RES}/bcf_programs_6.12.csv"))}
ab = P.load_run(abl, "epass", P.MYRAW) if abl != "-" else None
def klass(b):
    if b["kind"] != "verifier":
        return "load error before verification (cilium tail-call programs: prog type unspec)"
    return b["fail_kind"].split(":")[0] + ": " + b["msg_norm"].split(" | ")[0][:70]
T = collections.defaultdict(collections.Counter); tot = collections.Counter()
for r in rows:
    if r["base_verdict"] == "success": continue
    k = klass(bp[(r["obj"], r["prog"])])
    for c in (T[k], tot):
        c["n"] += 1
        c[{"compiled": "compiled", "fallback": "fallback"}.get(r["epass_outcome"], "none")] += 1
        if r["epass_verdict"] == "success":
            c["loads"] += 1
            a = ab.get((r["obj"], r["prog"])) if ab else None
            if ab is None: c["unk"] += 1
            elif a and a["verdict"] == "success": c["other"] += 1
            else: c["undef"] += 1
hd = "| original error class (6.12 stock) | programs | ePass compiled | ePass fell back | no ePass outcome (libbpf failed first) | **load after the default pipeline** | only because an undefined register is defined as 0 | other cause |"
out = [hd, "|---|---|---|---|---|---|---|---|"]
for k, c in sorted(T.items(), key=lambda x: -x[1]["n"]):
    out.append(f"| {k} | {c['n']} | {c['compiled']} | {c['fallback']} | {c['none']} | **{c['loads']}** | {c['undef']} | {c['other']} |")
c = tot
out.append(f"| **total** | {c['n']} | {c['compiled']} | {c['fallback']} | {c['none']} | **{c['loads']}** | {c['undef']} | {c['other']} |")
open(f"{RES}/table_bcf_rejected_6.12.md", "w").write("\n".join(out) + "\n")
print("\n".join(out))
