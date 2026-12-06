#!/usr/bin/env python3
"""Markdown table: BCF stock verdicts on 6.12.120 next to the run on the newer kernel (table_bcf_stock_6.12.md).
Inputs (written by bcf_stats.py): $EVAL_BCF_OUT/bcf_programs_6.12.csv and bcf_programs_7.2.csv."""
import csv, collections, re
import os, sys
def env(name, default=None):
    v = os.environ.get(name, default)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
RES = os.environ.get("EVAL_BCF_OUT") or env("EVAL_ROOT") + "/corpus/bcf/results"
old = {(r["obj"], r["prog"]): r for r in csv.DictReader(open(os.environ.get("EVAL_BCF_NEWER") or f"{RES}/bcf_programs_7.2.csv"))}
cur = {(r["obj"], r["prog"]): r for r in csv.DictReader(open(f"{RES}/bcf_programs_6.12.csv"))}
def st(r): return "accepted" if r["verdict"] == "success" else ("rejected" if r["kind"] == "verifier" else "not loadable")
def cl(r):
    s = st(r)
    if s == "accepted": return "accepted"
    if s == "not loadable": return "not loadable before verification (libbpf: prog type unspec / cgroup type; see text)"
    m = r["msg_norm"].split(" | ")[0]
    k = r["fail_kind"].split(":")[0]
    m = m.replace("BPF program is too large. Processed N insn", "BPF program is too large (1M limit)")
    return f"{k}: {m}"[:84]
L = []
L += ["# BCF dataset: stock verifier verdicts, Linux 6.12.120 vs Linux 7.2.8 (the newer kernel)", "",
      "Loader: the static `veristat-stock` (libbpf 1.8, unmodified veristat), root, one process per chunk of 25 objects, `nice`. 1588 objects, 10,358 programs, same objects and same loader on both kernels.",
      "6.12 raw: `$EVAL_RAW/bcf/bcf.stock.all.csv` (verdicts), `bcf.stock.faillog` (verifier log tails of the failures), `bcf_programs_6.12.csv` (per program). Newer kernel: `bcf_programs_7.2.csv`.", "",
      "## Verdicts", "", "| | 7.2.8 | 6.12.120 |", "|---|---:|---:|"]
for s in ["accepted", "rejected", "not loadable"]:
    L.append(f"| {s} | {sum(st(r)==s for r in old.values()):,} | {sum(st(r)==s for r in cur.values()):,} |")
L.append(f"| total | {len(old):,} | {len(cur):,} |")
L += ["", "## Error classes (verifier rejections and load errors)", "", "| class (first line of the verifier message, kind of the failing instruction) | 7.2.8 | 6.12 |", "|---|---:|---:|"]
co = collections.Counter(cl(r) for r in old.values() if r["verdict"] != "success")
cc = collections.Counter(cl(r) for r in cur.values() if r["verdict"] != "success")
for k in sorted(set(co) | set(cc), key=lambda k: -(max(co[k], cc[k]))):
    L.append(f"| {k} | {co[k]} | {cc[k]} |")
L += ["", "## Transitions 7.2.8 -> 6.12 (programs)", "", "| 7.2.8 | 6.12 | programs |", "|---|---|---:|"]
tr = collections.Counter((st(old[k]), st(cur[k])) for k in cur)
for (a, b), n in sorted(tr.items()):
    L.append(f"| {a} | {b} | {n} |")
L += ["", "### Accepted on 7.2.8, not accepted on 6.12 (by 6.12 error class)", "", "| 6.12 class | programs | program |", "|---|---:|---|"]
x = [k for k in cur if old[k]["verdict"] == "success" and cur[k]["verdict"] != "success"]
for k in x: L.append(f"| {cl(cur[k])} | 1 | {k[0]}:{k[1]} |")
L += ["", "### Not accepted on 7.2.8, accepted on 6.12 (by 7.2.8 error class)", "", "| 7.2.8 class | programs |", "|---|---:|"]
c = collections.Counter(cl(old[k]) for k in cur if old[k]["verdict"] != "success" and cur[k]["verdict"] == "success")
for k, n in c.most_common(): L.append(f"| {k} | {n} |")
L += ["", "### Not accepted on both: class unchanged for", ""]
both = [k for k in cur if old[k]["verdict"] != "success" and cur[k]["verdict"] != "success"]
same = sum(cl(old[k]) == cl(cur[k]) for k in both)
L.append(f"{same} of {len(both)} programs (same error class and failing instruction kind). Changed: " + "; ".join(
    f"{n} x [{a}] -> [{b}]" for (a, b), n in collections.Counter((cl(old[k]), cl(cur[k])) for k in both if cl(old[k]) != cl(cur[k])).most_common()))
open(f"{RES}/table_bcf_stock_6.12.md", "w").write("\n".join(L) + "\n")
print("\n".join(L))
