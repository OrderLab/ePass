#!/usr/bin/env python3
"""Pinning table: the same sets on the extra vanilla kernels 6.14.11, 6.15.11, 6.17.13 and on three 6.14.11 variants with one patch each.
usage: python3 -I extra_kernels_table.py -> results/pinning.md"""
import os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import *

K = [("6.6.163", "g66"), ("6.12.120", "g612a"), ("6.14.11", "k614"), ("6.15.11", "k615"), ("6.17.13", "k617"), ("6.18.66", "g618"), ("7.2.8", "g728")]
P = [("6.14.11 + no nullness elision", "k614ne"), ("6.14.11 + helper stack args as written (pre-37cce22dbd51)", "k614nr")]
md = ["# Where does the cost change? The same sets on extra kernels (pinning the step to a release and a commit)\n",
      "Vanilla extra kernels (same config method, built with `../../lib/build-extra-kernel.sh` and booted with `../../lib/vm-extra.sh`): 6.14.11, 6.15.11, 6.17.13. "
      "The two patched kernels are 6.14.11 with one source change each (`../patches/*.patch`, not upstream code). Loader and objects as in `cost_across_kernels.md`.\n"]


def have(s, g):
    return os.path.exists(f"{R}/{s}.{g}.csv") and (os.path.exists(f"{R}/{s}.{g}.faillog"))


def tab(hdr, rows):
    out = ["| " + " | ".join(hdr) + " |", "|" + "|".join("---:" if i else "---" for i in range(len(hdr))) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(c) for c in r) + " |")
    return "\n".join(out)


for s, title in (("bcf", "BCF dataset (10,358 programs)"), ("tracexec", "tracexec (30 objects x 10 programs = 300 programs)"), ("cx", "Complexity rows of the compiler matrix and the three named programs (81 programs)")):
    cols = [(n, g) for n, g in K + P if have(s, g)]
    D = {g: load(s, g) for n, g in cols}
    md.append(f"\n## {title}\n")
    rows = []
    for st in ("ok", "cplx", "rej"):
        rows.append([st] + [sum(1 for v in D[g].values() if v["st"] == st) for n, g in cols])
    md.append(tab(["status"] + [n for n, g in cols], rows))
    # ratios vs 6.12 over programs accepted on all columns
    base = D["g612a"]
    allk = [k for k in base if all(k in D[g] and D[g][k]["st"] == "ok" for n, g in cols)]
    md.append(f"\nratio of instructions processed to 6.12.120, over the {len(allk)} programs accepted on every kernel of this table:\n")
    rows = []
    for n, g in cols:
        r = [D[g][k]["insns"] / base[k]["insns"] for k in allk if base[k]["insns"] > 0]
        big = [D[g][k]["insns"] / base[k]["insns"] for k in allk if base[k]["insns"] >= 50000]
        d = dist(r)
        rows.append([n, d["n"], f"{d['p10']:.3f}", f"{d['med']:.3f}", f"{d['p90']:.3f}", f"{d['min']:.3f}", f"{d['max']:.3f}", d["same"], len(big), (f"{pct(big, .5):.2f}" if big else "-")])
    md.append(tab(["kernel", "n", "p10", "median", "p90", "min", "max", "ratio = 1", "programs >= 50k insns on 6.12", "their median ratio"], rows))

# named programs
cols = [(n, g) for n, g in K + P if have("cx", g)]
D = {g: load("cx", g) for n, g in cols}
named = [("xdp_trafficgen -O1 (xdp_redirect_update_port)", ("c21-O1__xdptools__xdp-trafficgen_xdp_trafficgen.bpf.o", "xdp_redirect_update_port")),
         ("test_cls_redirect -O1 (cls_redirect)", ("c21-O1__st__test_cls_redirect.bpf.o", "cls_redirect")),
         ("strobemeta -O1 (on_event)", ("c21-O1__st__strobemeta.bpf.o", "on_event")),
         ("test_cls_redirect_subprogs -O0 (cls_redirect)", ("c21-O0__st__test_cls_redirect_subprogs.bpf.o", "cls_redirect"))]
md.append("\n## Named programs on every kernel\n")
md.append(tab(["program"] + [n for n, g in cols], [[lab] + [f"{D[g][k]['insns']} ({D[g][k]['st']})" for n, g in cols] for lab, k in named]))

# one Calico bytecode
cols = [(n, g) for n, g in K + P if have("bcf", g)]
D = {g: load("bcf", g) for n, g in cols}
ex = [("calico new_flow, small debug build (level-2 sample calS)", ("calico__clang-15_-O1_felix_bin_bpf_from_wep_debug.o", "calico_tc_skb_new_flow_entrypoint")),
      ("calico new_flow, largest 7.2.8 step", ("calico__clang-16_-O1_felix_bin_bpf_to_hep_fib_debug_co-re_v6.o", "calico_tc_skb_new_flow_entrypoint")),
      ("calico new_flow, clang 17 to_hep_fib debug co-re (rejected on 7.2.8)", ("calico__clang-17_-O1_felix_bin_bpf_to_hep_fib_debug_co-re.o", "calico_tc_skb_new_flow_entrypoint"))]
md.append("\n## Calico bytecodes on every kernel\n")
md.append(tab(["program"] + [n for n, g in cols], [[lab] + [f"{D[g][k]['insns']} ({D[g][k]['st']})" for n, g in cols] for lab, k in ex]))
open(f"{L}/results/pinning.md", "w").write("\n".join(md) + "\n")
print("ok")
