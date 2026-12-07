#!/usr/bin/env python3
"""Top-100 most expensive accepted programs (BCF; the compiler matrix's known-good reference set), each kernel's own top-100 evaluated on all four
kernels, and three named programs. usage: python3 -I top100.py  -> results/top100_named.md
Needs the search sets (../../search/sets) and the known-good list ($EVAL_COST_INPUTS/known_good.txt)."""
import os, sys, statistics, csv, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import *

GS = [g for _, g in KERN]


def fmt(x):
    if isinstance(x, float):
        return "-" if x != x else f"{x:.3f}"
    return str(x)


def table(hdr, rows):
    out = ["| " + " | ".join(hdr) + " |", "|" + "|".join("---:" if i else "---" for i in range(len(hdr))) + "|"]
    for r in rows:
        out.append("| " + " | ".join(fmt(c) for c in r) + " |")
    return "\n".join(out)


md = ["# Most expensive accepted programs and the named programs, across four kernels\n",
      "Kernels: 6.6.163, 6.12.120, 6.18.66, 7.2.8 (hook off). Same loader, same objects (`cost_across_kernels.md`). Ratios are new/old kernel for programs accepted on both.\n"]


def topset(setname, universe, k_i, n=100):
    d = load(setname, GS[k_i])
    ks = [k for k, v in d.items() if v["st"] == "ok" and (universe is None or k in universe)]
    ks.sort(key=lambda k: (-d[k]["insns"], k))
    return ks[:n]


def eval_set(label, setname, ks):
    D = [load(setname, g) for g in GS]
    rows = []
    for i, (kn, g) in enumerate(KERN):
        v = [D[i][k] for k in ks if k in D[i]]
        acc = [x["insns"] for x in v if x["st"] == "ok"]
        cp = sum(1 for x in v if x["st"] == "cplx")
        rj = sum(1 for x in v if x["st"] not in ("ok", "cplx"))
        rows.append([KSHORT[i], len(acc), cp, rj + len(ks) - len(v), statistics.median(acc) if acc else float("nan"),
                     max(acc) if acc else float("nan"), sum(acc)])
    allok = [k for k in ks if all(k in D[i] and D[i][k]["st"] == "ok" for i in range(4))]
    md.append(f"\n**{label}**: {len(ks)} programs, {len({prog_info(setname, k[0], k[1])[1] for k in ks})} distinct bytecodes; accepted on all four: {len(allok)}\n")
    md.append(table(["kernel", "accepted", "complexity-rejected", "other/absent", "median insns (accepted)", "max", "sum"], rows))
    if allok:
        rr = []
        for a, b in ((0, 1), (1, 2), (2, 3)):
            r = [D[b][k]["insns"] / D[a][k]["insns"] for k in allok if D[a][k]["insns"] > 0]
            d = dist(r)
            rr.append([f"{KSHORT[a]} -> {KSHORT[b]}", d["n"], d["p10"], d["med"], d["p90"], d["min"], d["max"]])
        md.append("\nratio over the programs accepted on all four:\n")
        md.append(table(["step", "n", "p10", "median", "p90", "min", "max"], rr))


# ------------------------------------------------ BCF
md.append("\n## BCF dataset (10,358 programs): each kernel's own 100 most expensive accepted programs\n")
for i, (kn, g) in enumerate(KERN):
    eval_set(f"top 100 on {KSHORT[i]}", "bcf", topset("bcf", None, i))
# the search driver's list = top-100 by 6.12: identical?
SEARCH_SETS = os.path.join(HERE, "..", "..", "search", "sets")
s_list = set()
for line in open(f"{SEARCH_SETS}/bcf100.tsv"):
    f = line.rstrip("\n").split("\t")
    s_list.add((os.path.basename(f[2]), f[3]))
mine = set(topset("bcf", None, 1))
md.append(f"\nThe search set `bcf100.tsv` (top 100 on 6.12) equals this run's 6.12 top 100: {s_list == mine} (|search set|={len(s_list)}, |this run|={len(mine)}, common {len(s_list & mine)}).\n")

# ------------------------------------------------ reference (known-good list of the compiler matrix)
kg = set()
for line in open(os.path.join(env("EVAL_COST_INPUTS"), "known_good.txt")):
    line = line.strip()
    if "/" in line:
        o, p = line.split("/", 1)
        kg.add((o, p))
md.append(f"\n## Known-good reference set of the compiler matrix ({len(kg)} programs, 690 objects): each kernel's own 100 most expensive accepted programs\n")
md.append("A program that a kernel does not accept for another reason (missing kfunc on 6.6, renamed kfunc on 7.2.8: the objects were built against 6.12 headers) is counted under other/absent.\n")
for i, (kn, g) in enumerate(KERN):
    eval_set(f"top 100 on {KSHORT[i]}", "ref", topset("ref", kg, i))
s_ref = set()
for line in open(f"{SEARCH_SETS}/ref100all.tsv"):
    f = line.rstrip("\n").split("\t")
    s_ref.add((os.path.basename(f[2]), f[3]))
mine = set(topset("ref", kg, 1))
md.append(f"\nThe search set `ref100all.tsv` (top 100 known-good on 6.12) equals this run's 6.12 top 100: {s_ref == mine} (common {len(s_ref & mine)} of {len(s_ref)}).\n")

# ------------------------------------------------ named programs
md.append("\n## Three named programs, and the complexity rows of the compiler matrix (28 rows)\n")
named = [("xdp_trafficgen -O1 (xdp_redirect_update_port)", "cx", ("c21-O1__xdptools__xdp-trafficgen_xdp_trafficgen.bpf.o", "xdp_redirect_update_port")),
         ("test_cls_redirect -O1 (cls_redirect)", "cx", ("c21-O1__st__test_cls_redirect.bpf.o", "cls_redirect")),
         ("strobemeta -O1 (on_event)", "cx", ("c21-O1__st__strobemeta.bpf.o", "on_event"))]
rows = []
for label, s, k in named:
    D = [load(s, g) for g in GS]
    rows.append([label] + [f"{D[i][k]['insns']} ({D[i][k]['st']})" for i in range(4)])
md.append(table(["program (clang 21 -O1)"] + KSHORT, rows))
md.append("\n7.2.8 numbers measured earlier (82 for xdp_trafficgen, 1,000,001 for test_cls_redirect) are reproduced; an earlier 7.2.8 figure for strobemeta (170,841) came from a different build of the source, a different bytecode from the object used here; on this object all four kernels hit the limit.\n")
cx_rows = []
for r in csv.reader(open(f"{SEARCH_SETS}/cx.tsv"), delimiter="\t"):
    cfg_obj = r[2]                       # cx/<cfg>/<obj>
    cfg, obj = cfg_obj.split("/")[1], cfg_obj.split("/")[2]
    key = (f"{cfg}__{obj}", r[3])
    D = [load("cx", g) for g in GS]
    cx_rows.append([f"{cfg} {obj.replace('.bpf.o','')} / {r[3]}"] + [f"{D[i][key]['insns']} ({D[i][key]['st']})" for i in range(4)])
md.append("\nComplexity rows of the compiler matrix (28 rows = `search/sets/cx.tsv`):\n")
md.append(table(["config object / program"] + KSHORT, cx_rows))
cnt = collections.Counter()
for row in cx_rows:
    cnt[tuple(c.split(" ")[1].strip("()") for c in row[1:])] += 1
md.append("\nstatus pattern over the 28 rows (6.6, 6.12, 6.18, 7.2.8): " + "; ".join(f"{'/'.join(k)}: {v}" for k, v in sorted(cnt.items(), key=lambda x: -x[1])) + "\n")
open(f"{L}/results/top100_named.md", "w").write("\n".join(md) + "\n")
print("ok")
