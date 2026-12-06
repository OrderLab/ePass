#!/usr/bin/env python3
"""Cost table across four kernels. usage: python3 -I cost_table.py  -> results/cost_across_kernels.md, results/crossings.md, results/tables/*.csv"""
import csv, collections, os, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import *

OUT = f"{L}/results"
os.makedirs(f"{OUT}/tables", exist_ok=True)
SETS = [s for s in ("bcf", "ref", "cx", "tracexec", "o1") if all(os.path.exists(f"{R}/{s}.{g}.csv") for _, g in KERN)]
GS = [g for _, g in KERN]
STEPS = [(0, 1), (1, 2), (2, 3)]
STEPN = [f"{KSHORT[a]} -> {KSHORT[b]}" for a, b in STEPS]


def fmt(x, nd=3):
    if isinstance(x, float):
        if x != x:
            return "-"
        return f"{x:.{nd}f}"
    return str(x)


def table(hdr, rows):
    out = ["| " + " | ".join(hdr) + " |", "|" + "|".join("---:" if i else "---" for i in range(len(hdr))) + "|"]
    for r in rows:
        out.append("| " + " | ".join(fmt(c) for c in r) + " |")
    return "\n".join(out)


def merged(setname, keyfilter=None):
    """-> {key: [row per kernel or None]}"""
    data = [load(setname, g) for g in GS]
    keys = set()
    for d in data:
        keys |= set(d)
    if keyfilter:
        keys = {k for k in keys if keyfilter(k)}
    return {k: [d.get(k) for d in data] for k in keys}


def st(row):
    return row["st"] if row else "absent"


def dist_row(label, v):
    d = dist(v)
    if d["n"] == 0:
        return [label, 0, "-", "-", "-", "-", "-", "-", "-", "-"]
    return [label, d["n"], d["p10"], d["p25"], d["med"], d["p75"], d["p90"], d["min"], d["max"], d["same"]]


md = []   # cost_across_kernels.md
cr = []   # crossings.md
md.append("# Cost of the same bytecode across four kernels\n")
md.append("Kernels: **6.6.163** (guest g66), **6.12.120** (g612a), **6.18.66** (g618, built by `kernels/` scripts), **7.2.8** (project kernel tree with the ePass hook off; a diff of its verifier sources against upstream showed four small additions). "
          "All four were loaded by the same static stock loader (`$EVAL_VERISTAT`, libbpf 1.8, unmodified veristat) through the same driver (`scripts/vrun.py`, from S), "
          "root, `nice -n 19`, one process at a time, on the same day (2026-12-01), identical object files. Raw: `results/raw/<set>.<guest>.{csv,faillog}`.\n")
md.append("Status of a program on a kernel: **ok** = accepted; **cplx** = rejected for complexity (`BPF program is too large`, `The sequence of 8193 jumps is too complex`); **loop** = `infinite loop detected`; "
          "**rej** = any other verifier rejection; **noload** = no verifier log (libbpf/pre-verifier failure) or no row. \"insns\" = `processed N insns` of the verifier (for a rejected program, the count at the point of rejection; 1,000,001 = limit hit). "
          "A kernel's CO-RE relocations can change the loaded bytecode of a program between kernels; the `prog_size` column (loaded length) is compared where it matters.\n")

summary_rows = {}
for s in SETS:
    M = merged(s)
    n = len(M)
    md.append(f"\n## Set `{s}`: {n} programs\n")
    # --- A: status counts
    rows = []
    for s_ in ("ok", "cplx", "loop", "rej", "noload", "absent"):
        rows.append([s_] + [sum(1 for k, v in M.items() if st(v[i]) == s_) for i in range(4)])
    md.append("### Verdicts per kernel\n")
    md.append(table(["status"] + KSHORT, rows))
    # --- B: common accepted
    common = [k for k, v in M.items() if all(st(x) == "ok" for x in v)]
    md.append(f"\n### Programs accepted on all four kernels: {len(common)}\n")
    if common:
        rows = []
        for i in range(4):
            v = [M[k][i]["insns"] for k in common]
            rows.append([KSHORT[i], statistics.median(v), statistics.mean(v), pct(v, .9), max(v), sum(v)])
        md.append(table(["kernel", "median insns", "mean", "p90", "max", "sum"], rows))
    # --- B2: status transitions and headroom
    md.append("\n### Status transitions between consecutive kernels (rows: status on the older kernel; columns: status on the newer one)\n")
    for si, (a, b) in enumerate(STEPS):
        sts = ["ok", "cplx", "loop", "rej", "noload", "absent"]
        cnt = collections.Counter((st(v[a]), st(v[b])) for v in M.values())
        rows = [[x] + [cnt.get((x, y), 0) for y in sts] for x in sts if any(cnt.get((x, y), 0) for y in sts)]
        md.append(f"\n**{STEPN[si]}**\n")
        md.append(table(["old \\ new"] + sts, rows))
    md.append("\n### Headroom: accepted programs close to the one-million limit\n")
    rows = []
    for i in range(4):
        v = [x[i]["insns"] for x in M.values() if st(x[i]) == "ok"]
        rows.append([KSHORT[i], len(v), sum(1 for t in v if t >= 100000), sum(1 for t in v if t >= 500000), sum(1 for t in v if t >= 900000), max(v) if v else 0])
    md.append(table(["kernel", "accepted", ">= 100,000", ">= 500,000", ">= 900,000", "max insns"], rows))
    # --- C: ratios between consecutive kernels
    info = {}
    cyc = {}
    for k in M:
        info[k] = prog_info(s, k[0], k[1])
        cyc[k] = prog_loop(s, k[0], k[1])
    md.append("\n### Ratio of instructions processed between consecutive kernels (programs accepted on both; new / old)\n")
    md.append("Two static loop classifications (`scripts/lib.py`): **CFG cycle** = the control-flow graph of the program function (and, when it or a `.text` function contains a bpf-to-bpf call, of any `.text` function of the object) "
              "has a cycle (Tarjan SCC; exact for the function, over-approximate for callees); **back-edge** = the static back-edge rule from `ratio_by_loops.py`: a jump with a negative offset in the program or in any `.text` function of the object, called or not. "
              "A negative-offset jump is not a loop (clang lays blocks out in any order): e.g. 1,967 of the 6,862 BCF programs accepted on 6.12 have a back-edge by the static back-edge rule but an acyclic CFG. "
              "`n` = programs, `distinct` = distinct bytecodes (function + `.text` functions hashed). `=1` = ratio exactly 1.\n")
    ratio_csv = []
    for si, (a, b) in enumerate(STEPS):
        rows = []
        for label, flt in (("all", lambda k: True), ("acyclic CFG (no loop)", lambda k: cyc[k] is False), ("CFG cycle (loop)", lambda k: cyc[k] is True),
                           ("no back-edge (the static back-edge rule)", lambda k: info[k][0] is False), ("with back-edge (the static back-edge rule)", lambda k: info[k][0] is True),
                           ("acyclic CFG, old >= 10,000 insns", lambda k: cyc[k] is False and M[k][a]["insns"] >= 10000),
                           ("CFG cycle, old >= 10,000 insns", lambda k: cyc[k] is True and M[k][a]["insns"] >= 10000),
                           ("unknown (no ELF symbol)", lambda k: cyc[k] is None)):
            keys = [k for k, v in M.items() if st(v[a]) == "ok" and st(v[b]) == "ok" and v[a]["insns"] > 0 and flt(k)]
            ratios = [M[k][b]["insns"] / M[k][a]["insns"] for k in keys]
            dh = {info[k][1] for k in keys}
            r = dist_row(label, ratios)
            r.insert(2, len(dh))
            rows.append(r)
            if label in ("all",):
                for k in keys:
                    ratio_csv.append([STEPN[si], k[0], k[1], info[k][0], cyc[k], M[k][a]["insns"], M[k][b]["insns"]])
        # big programs
        for label, thr in (("old >= 10,000 insns", 10000), ("old >= 50,000 insns", 50000), ("old >= 200,000 insns", 200000)):
            keys = [k for k, v in M.items() if st(v[a]) == "ok" and st(v[b]) == "ok" and v[a]["insns"] >= thr]
            ratios = [M[k][b]["insns"] / M[k][a]["insns"] for k in keys]
            r = dist_row(label, ratios)
            r.insert(2, len({info[k][1] for k in keys}))
            rows.append(r)
        md.append(f"\n**{STEPN[si]}**\n")
        md.append(table(["subset", "n", "distinct", "p10", "p25", "median", "p75", "p90", "min", "max", "=1"], rows))
    with open(f"{OUT}/tables/ratios_{s}.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["step", "obj", "prog", "backedge_static_rule", "cfg_cycle", "insns_old", "insns_new"])
        w.writerows(ratio_csv)
    # --- D: crossings
    cr.append(f"\n## Set `{s}`\n")
    for si, (a, b) in enumerate(STEPS):
        up = sorted(k for k, v in M.items() if st(v[a]) == "ok" and st(v[b]) == "cplx")       # lost to complexity
        dn = sorted(k for k, v in M.items() if st(v[a]) == "cplx" and st(v[b]) == "ok")       # gained
        other = sorted(k for k, v in M.items() if {st(v[a]), st(v[b])} == {"cplx", "rej"} or {st(v[a]), st(v[b])} == {"cplx", "loop"}
                       or {st(v[a]), st(v[b])} == {"cplx", "noload"})
        cr.append(f"\n### {STEPN[si]}: accepted -> complexity-rejected {len(up)}, complexity-rejected -> accepted {len(dn)}, complexity vs other rejection {len(other)}\n")
        for label, ks, src, dst in (("accepted on %s, rejected for complexity on %s" % (KSHORT[a], KSHORT[b]), up, a, b),
                                    ("rejected for complexity on %s, accepted on %s" % (KSHORT[a], KSHORT[b]), dn, a, b),
                                    ("complexity on one side, other rejection / no load on the other", other, a, b)):
            if not ks:
                continue
            cr.append(f"\n{label}: {len(ks)} programs, {len({info[k][1] for k in ks})} distinct bytecodes\n")
            rows = []
            grp = collections.defaultdict(list)
            for k in ks:
                grp[k[0] if s == "tracexec" else info[k][1]].append(k)
            for h, kk in sorted(grp.items(), key=lambda x: (-len(x[1]), x[0])):
                k = kk[0]
                v = M[k]
                if s == "tracexec":
                    ia = [M[x][a]["insns"] for x in kk]; ib = [M[x][b]["insns"] for x in kk]
                    rows.append([f"{k[0]}: {len(kk)} programs ({', '.join(sorted(x[1] for x in kk))})",
                                 f"{min(ia)}..{max(ia)} ({v[a]['st']})", f"{min(ib)}..{max(ib)} ({v[b]['st']})", (v[b]['msg'] or v[a]['msg'])[:50]])
                    continue
                rows.append([f"{k[0]} / {k[1]}" + (f"  (+{len(kk)-1} more objects with this bytecode)" if len(kk) > 1 else ""),
                             f"{v[a]['insns']} ({v[a]['st']})", f"{v[b]['insns']} ({v[b]['st']})", (v[b]['msg'] or v[a]['msg'])[:60]])
            cr.append(table(["program", f"insns on {KSHORT[a]}", f"insns on {KSHORT[b]}", "message"], rows[:60]))
            if len(rows) > 60:
                cr.append(f"\n... {len(rows)-60} more bytecode groups in `results/tables/crossings_{s}.csv`")
        # csv
        with open(f"{OUT}/tables/crossings_{s}.csv", "a" if si else "w", newline="") as f:
            w = csv.writer(f)
            if not si:
                w.writerow(["step", "kind", "obj", "prog", "insns_old", "st_old", "insns_new", "st_new", "bytecode"])
            for kind, ks in (("lost", up), ("gained", dn), ("other", other)):
                for k in ks:
                    v = M[k]
                    w.writerow([STEPN[si], kind, k[0], k[1], v[a]["insns"], v[a]["st"], v[b]["insns"], v[b]["st"], info[k][1]])

open(f"{OUT}/cost_across_kernels_part1.md", "w").write("\n".join(md) + "\n")
open(f"{OUT}/crossings_part1.md", "w").write("# Programs that cross the one-million limit (or the 8193-jump limit) between consecutive kernels\n\nStatus words as in `cost_across_kernels.md`. Kernels: 6.6.163, 6.12.120, 6.18.66, 7.2.8 (hook off).\n" + "\n".join(cr) + "\n")
print("sets:", SETS)
