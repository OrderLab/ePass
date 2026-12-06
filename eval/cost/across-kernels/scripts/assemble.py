#!/usr/bin/env python3
"""Assemble results/cost_across_kernels.md and results/crossings.md from the generated parts plus the hand-written summaries (numbers quoted in the
summaries are copied from the generated tables; run cost_table.py, top100.py, extra_kernels.py first)."""
import os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import *
R_ = f"{L}/results"
part1 = open(f"{R_}/cost_across_kernels_part1.md").read()
top = open(f"{R_}/top100_named.md").read()
cr1 = open(f"{R_}/crossings_part1.md").read()

hdr = """# Verification cost of the same objects on 6.6.163, 6.12.120, 6.18.66 and 7.2.8

All tables name the kernels. Same stock static loader on all four (`$EVAL_VERISTAT`, libbpf 1.8), same driver (`lib/vrun.py`), same object files, same day. Extra kernels used to locate the changes (6.14.11, 6.15.11, 6.17.13 and patched 6.14.11) are in `pinning.md`.
7.2.8 = the project kernel tree with the ePass hook off. A diff of its verifier sources against upstream 7.2.8 showed four small additions (an include, an unused helper, a blank line, a call that runs after verification); the numbers were not re-measured on a vanilla 7.2.8 build.

Status of a program on a kernel: **ok** = accepted; **cplx** = rejected for complexity (`BPF program is too large`, `The sequence of 8193 jumps is too complex`; the stack-depth message `combined stack size ... Too large` is not counted); **loop** = `infinite loop detected`; **rej** = any other verifier rejection; **noload** = no verifier log (libbpf/pre-verifier failure); **absent** = the object has no row (it did not open). "insns" = the verifier's `processed N insns` (for a rejected program the count at the rejection; 1,000,001 = limit reached). A rejection class is read from the last lines of the verifier log of each failing program (`results/raw/<set>.<guest>.faillog`).
Sets: `bcf` = the BCF dataset's 1,588 objects / 10,358 programs; `ref` = the compiler matrix's reference objects (690 objects, 3,359 programs; its known-good list = 2,645 of them); `cx` = the 27 objects of the compiler matrix's complexity rows (28 rows) plus c21-O1 `test_cls_redirect`; `tracexec` = the 30 tracexec objects. The raw per-program rows are `results/raw/*.csv`; ratio data per program `results/tables/ratios_<set>.csv`.

## Summary

**Verdicts (complexity = `BPF program is too large` or `8193 jumps`).**

| set | programs | accepted 6.6 / 6.12 / 6.18 / 7.2.8 | complexity-rejected 6.6 / 6.12 / 6.18 / 7.2.8 |
|---|---:|---|---|
| BCF dataset (calico, cilium, ...) | 10,358 | 6,750 / 6,862 / 6,862 / 6,791 | 0 / 0 / 0 / 30 (8 distinct bytecodes) |
| Known-good reference set of the compiler matrix (all programs of its 690 objects) | 3,359 | 2,324 / 2,645 / 2,624 / 2,166 | 2 / 2 / 2 / 2 (the same two: `verifier_loops1:loop_after_a_conditional_jump` and `verifier_search_pruning:short_loop1`, selftests meant to be rejected) |
| Complexity rows of the compiler matrix + the 3 named programs | 81 | 34 / 40 / 41 / 42 | 22 / 26 / 24 / 23 |
| tracexec (the 30 tracexec objects x 10 programs) | 300 | 188 / 244 / 180 / 180 | 112 / 56 / 120 / 120 |

(The reference set differences between kernels, e.g. 2,645 -> 2,166 on 7.2.8, are not complexity: the objects were built for 6.12 headers; 29/22 programs of the 6.6/7.2.8 runs have no row because their object does not open.)

**Instructions processed, BCF set, programs accepted on all four kernels (6,678): median 6,888 (6.6) / 7,668 (6.12) / 11,066 (6.18) / 8,483 (7.2.8).**
The 100 most expensive accepted BCF programs of each kernel (each kernel's own top 100; 13 to 39 distinct bytecodes, mostly `calico_tc_skb_new_flow_entrypoint`): median
54,545 (6.6, max 268,575) / 50,699 (6.12, max 117,665) / 438,736 (6.18, max 635,490) / 548,884 (7.2.8, max 874,253). On the 6.18 top 100 the 6.12 median is 46,630 and the 6.18 median 438,736 (x9.6).

**Ratio of instructions processed between consecutive kernels, BCF, programs accepted on both (new/old):**

| step | n | p10 | median | p90 | max | acyclic CFG median (n) | CFG-cycle median (n) | old >= 50,000 insns: median (n) |
|---|---:|---:|---:|---:|---:|---|---|---|
| 6.6 -> 6.12 | 6,750 | 0.554 | 0.995 | 1.252 | 1.84 | 0.998 (2,105) | 0.879 (4,645) | 0.384 (54) |
| 6.12 -> 6.18 | 6,862 | 1.009 | **1.560** | 4.852 | 17.05 | 1.329 (2,106) | 1.582 (4,756) | **8.06 (57)** |
| 6.18 -> 7.2.8 | 6,790 | 0.571 | 0.970 | 1.189 | 3.63 | 0.915 (2,064) | 0.986 (4,726) | 1.05 (1,158) |

Known-good reference programs: the same ratios are 1.000 at p10, median and p90 for all three steps (n = 2,314 / 2,616 / 2,162); the extremes (0.004 .. 2.75) are single programs.

**Programs that cross the limit** (full lists in `crossings.md`):
6.6 -> 6.12: tracexec 64 programs rejected -> accepted, 8 accepted -> rejected (the clang-21 release builds of de25344 and e50de2f, 995,966-997,865 insns on 6.6.163); complexity rows: test_cls_redirect -O1 rejected -> accepted.
**6.12 -> 6.18: BCF none; tracexec 64 accepted -> rejected (every tracexec program that used more than 500,000 instructions on 6.12: 774,765 to 959,035); test_cls_redirect -O1 accepted (834,548) -> rejected; xdp_trafficgen -O1 rejected -> accepted (1,000,001 -> 82).**
6.18 -> 7.2.8: BCF 30 programs (8 distinct bytecodes, all `calico_tc_skb_new_flow_entrypoint` of the to_hep_fib / to_nat_fib debug builds) accepted (452,656 to 635,490 on 6.18) -> rejected; nothing else.

**Not monotone.** Heavy BCF programs got cheaper from 6.6 to 6.12 (median 0.38 for programs >= 50,000 insns), 8x more expensive from 6.12 to 6.18, and (for the heaviest, the Calico new-flow programs) another 1.4x from 6.18 to 7.2.8, while some programs get cheaper (xdp_trafficgen -O1: 1,000,001 -> 82; the small Calico debug build `calS`: 39,297 on 7.2.8 vs 32,989 on 6.18, but `calI` 83,776 on 6.18 vs 25,664 on 7.2.8).

**Loop classification caveat.** the static back-edge rule (a jump with a negative offset in the program or in any `.text` function of the object) is not a loop test: 1,967 of the 6,862 BCF programs accepted on 6.12 have such a jump but an acyclic CFG. These tables use the CFG cycle test (`scripts/lib.py`, Tarjan) and give the static back-edge rule next to it. Consequence: the 6.12 -> 6.18 growth is not confined to loops (acyclic programs: median 1.33, p90 2.64, max 4.25) and the pinned cause of the 6.12 -> 6.14 part is loop independent (`cause.md`).

**What an LTS-to-LTS upgrade shows.** 6.6.163 -> 6.12.120: none of the 10,358 BCF programs changes class and the heavy ones get cheaper (programs of 50,000+ instructions: median 0.38 of the 6.6 count; the 100 most expensive on 6.6: median 54,545 -> 21,957); tracexec improves (64 programs rejected -> accepted), except that 8 clang-21 release programs that sit at 0.2-0.4 % headroom on 6.6.163 (995,966-997,865) go over the limit on 6.12.
6.12.120 -> 6.18.66: BCF stays at 6,862 accepted and 0 crossings, but the work grows: median x1.56 for all programs, x8.1 for the 57 programs of 50,000+ instructions, the 100 heaviest from a median 47k (max 118k, 12 % of the limit) to 439k (max 635k, 64 %). The programs that break are those that already used a large share of the limit on 6.12: tracexec 64 of 244 accepted programs (774,765 to 959,035 instructions on 6.12, 4-23 % headroom; every program above 500,000) and `test_cls_redirect` -O1 (834,548, 17 % headroom) fail with E2BIG on 6.18; one program goes the other way (`xdp_trafficgen` -O1, 1,000,001 -> 82). Rule of thumb from these sets: a program with less than about 25 % headroom on 6.12 is at risk on 6.18; the typical program is unaffected (reference set: ratio 1.000 at p10/median/p90).
The userspace search on 6.18 repairs 32 of the 64 tracexec programs (the 8 release builds x 4: more than 1,000,000 -> 2,984-5,199 instructions processed, 3 sites, ~40-46 s each, identical behaviour on 6.12 in 8 of 8 objects) and brings `test_cls_redirect` under the limit (663,361 / 638,369 with flips: 34-36 % headroom, thin); the 32 debug-build programs cannot be compiled by ePass and stay broken (`tuner_618.md`). 6.18.66 -> 7.2.8 would additionally reject 30 Calico programs (8 bytecodes) that 6.18 accepts at 45-64 % of the limit.

Programs are compared as the same ELF object; CO-RE relocation can change the loaded instructions per kernel: the loaded program length (`prog_size`) is the same on all four kernels for all 6,678 BCF programs accepted on all four and for the cx and tracexec programs quoted above (same length, not proof of identical bytes).

---
"""
open(f"{R_}/cost_across_kernels.md", "w").write(hdr + part1.split("\n", 6)[6] + "\n\n---\n\n" + top.split("\n", 3)[3] + "\n")

# ---------------------------------------------------------------- crossings.md
KK = [("6.6.163", "g66"), ("6.12.120", "g612a"), ("6.14.11", "k614"), ("6.15.11", "k615"), ("6.17.13", "k617"), ("6.18.66", "g618"), ("7.2.8", "g728")]
D = {g: load("bcf", g) for _, g in KK}
b12, b78 = D["g612a"], D["g728"]
groups = collections.defaultdict(list)
for k, v in b78.items():
    if v["st"] == "cplx":
        groups[prog_info("bcf", k[0], k[1])[1]].append(k)
rows = ["| bytecode (first object) | objects | " + " | ".join(n for n, g in KK) + " |", "|---|---:|" + "---:|" * len(KK)]
for h, ks in sorted(groups.items(), key=lambda x: -D["g618"][x[1][0]]["insns"]):
    k = ks[0]
    rows.append(f"| {k[0].replace('calico__','').replace('.o','')[:60]} | {len(ks)} | " + " | ".join(f"{D[g][k]['insns']:,}" + ("" if D[g][k]["st"] == "ok" else " (rejected)") for n, g in KK) + " |")
tx = {g: load("tracexec", g) for _, g in KK}
lost = [k for k, v in tx["g612a"].items() if v["st"] == "ok" and tx["g618"][k]["st"] == "cplx"]
hr = sorted(tx["g612a"][k]["insns"] for k in lost)
head = f"""# Programs that cross the complexity limit between kernels

Kernels in the main comparison: 6.6.163, 6.12.120, 6.18.66, 7.2.8 (upstream verifier, hook off). Complexity = `BPF program is too large (1,000,000 insns)` or `The sequence of 8193 jumps is too complex`.
Per set and step below (generated by `scripts/cost_table.py`, raw `results/tables/crossings_<set>.csv`), preceded by the programs that matter.

## Headline

* **BCF (10,358 programs): no program crosses the limit between 6.6, 6.12 and 6.18. Between 6.18 and 7.2.8, 30 programs (8 distinct bytecodes) do.** 6.18 is therefore not rejecting the BCF/Calico code, but the 8 bytecodes that 7.2.8 rejects use 45-64 % of the limit on 6.18 (6.12: 4.6-5.7 %).
* **6.12 -> 6.18 crossings, other real code:** tracexec: {len(lost)} programs accepted on 6.12 are rejected on 6.18 (16 objects x 4 programs; 6.12 counts {hr[0]:,} .. {hr[-1]:,}: every tracexec program that needed more than 500,000 instructions on 6.12); `test_cls_redirect` clang-21 -O1: 834,548 -> 1,000,001; the opposite direction `xdp_trafficgen` -O1: 1,000,001 -> 82.
* All four crossings of tracexec and `test_cls_redirect` happen **between 6.17.13 and 6.18.66** (extra kernels, `pinning.md`), while the 8x growth of the heavy BCF programs happens between 6.12.120 and 6.14.11.
* 6.6.163 -> 6.12.120: tracexec 64 rejected -> accepted (6.6.163 is the kernel with the stable backport of the precision-tracking changes that the tracexec study found; `test_cls_redirect` -O1 1,000,001 -> 834,548), 8 accepted -> rejected (clang-21 release builds of de25344 / e50de2f: 995,966-997,865 insns on 6.6.163 = 0.2-0.4 % headroom, 1,000,001 on 6.12).

## The 8 Calico bytecodes that 7.2.8 rejects (instructions processed per kernel; all 30 objects, 6 + 6 + 6 + 6 + 2 + 2 + 1 + 1)

{chr(10).join(rows)}

Share of the limit used: 6.6 3.5-3.8 %, 6.12 4.6-5.7 %, 6.14 / 6.15 / 6.17 42-51 % (7-11x the 6.12 count, identical on the three), 6.18 45-64 %, 7.2.8 above 100 % (rejected).

---

"""
open(f"{R_}/crossings.md", "w").write(head + cr1.split("\n", 4)[4] + "\n")
print("ok")
