#!/usr/bin/env python3
"""Repair tables for Linux 6.12.120, optionally next to Linux 7.2.8 rows.
usage: repair_tables.py <pipeline label> <divmod label> [<loop csv>]  -> results/table_repair_612.md
  pipeline label : results/eval_<label>.csv, the default pipeline (no popt)
  divmod label   : the same run with popt divmod_range (class 2)
  loop csv       : results/loop_<..>.csv from loop_table.py (class 3), optional
Classes kept apart:
  1 zero-cost repairs by the default pipeline            (pipeline label)
  2 guards that are dead by construction (divmod_range)  (divmod label, instances not in class 1)
  3 log-driven loop: guards and narrowing                (loop csv, instances not in 1 or 2)
"""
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

import csv, os, sys, collections, statistics

R = OUT_MATRIX
Q = MATRIX_DIR
pl, dl = sys.argv[1], sys.argv[2]
loop = sys.argv[3] if len(sys.argv) > 3 else None


def load(p):
    return list(csv.DictReader(open(p)))


rows = load(f"{R}/results/eval_{pl}.csv")
drows = {(r["cfg"], r["obj"], r["prog"]): r for r in load(f"{R}/results/eval_{dl}.csv")}
# Optional 7.2.8 comparison rows: the eval CSV of a run of the same pipeline on the newer kernel (same format as eval_<label>.csv)
# and its known-good list. Without them only the 6.12.120 rows are written.
NEWER_EVAL = os.environ.get("EVAL_NEWER_REJ_EVAL")
NEWER_KG = os.environ.get("EVAL_NEWER_KG_LIST")
nrows = load(NEWER_EVAL) if NEWER_EVAL else []
lrows = {}
if loop:
    lrows = {(r["cfg"], r["obj"], r["prog"]): r for r in load(loop)}
dkg = {l.strip() for l in open(NEWER_KG) if l.strip()} if NEWER_KG else set()
qkg = {l.strip() for l in open(f"{Q}/results/known_good.txt") if l.strip()}
both = dkg & qkg


def key(r):
    return (r["cfg"], r["obj"], r["prog"])


def klass(r):
    """0 not repaired, 1 pipeline, 2 divmod_range, 3 loop exact/pipeline-after-loop, 4 loop guard, 5 loop narrowed"""
    if r["verdict"] == "success":
        return 1
    d = drows.get(key(r))
    if d and d["verdict"] == "success":
        return 2
    l = lrows.get(key(r))
    if l:
        return {"exact": 3, "guard": 4, "narrowed": 5}.get(l["how"], 0)
    return 0


def dist(sel, pred):
    d = collections.defaultdict(bool)
    for r in sel:
        k = (r["obj"], r["prog"])
        d[k] = d[k] or pred(r)
    return len(d), sum(d.values())


def groups(rs, genuine_flag="genuine"):
    g = [r for r in rs if r[genuine_flag] == "1"]
    return [("all rejections", rs), ("genuine", g), ("genuine outside -O0", [r for r in g if r["cfg"] != "c21-O0"]), ("genuine at -O0", [r for r in g if r["cfg"] == "c21-O0"])]


out = []
P = out.append
P("# Repair tables, Linux 6.12.120, ePass pipeline\n")
P("All verdicts are the verdicts of the stock 6.12.120 kernel for the output of the loader (libbpf 1.6 + ePass hook); the control (ePass off, same binary) rejects all 1171 (`check_ctl_*.txt`).\n")
P("Instances = (configuration, program) pairs; the 7.2.8 rows (when present) are a run of the same pipeline on the 7.2.8 kernel over that kernel's own matrix (916 / 417 / 237 / 129 rejections, instances, distinct programs, distinct outside -O0).\n")

# --------------------------------------------------------------- table 1
P("## 1. Headline: all three classes, by group\n")
hdr = "| group | kernel | instances | compiled | class 1: default pipeline (zero cost) | class 2: + divmod_range (dead guard) | class 3: + loop (guard / narrowed) | not repaired | distinct programs | distinct repaired (1 / 1+2 / 1+2+3) |"
P(hdr)
P("|---|---|---|---|---|---|---|---|---|---|")
for (name, sel), (_, nsel) in zip(groups(rows), groups(nrows)):
    c = collections.Counter(klass(r) for r in sel)
    comp = sum(r["outcome"] == "compiled" for r in sel)
    n1 = sum(r["verdict"] == "success" for r in nsel)
    nd, nf = dist(nsel, lambda r: r["verdict"] == "success")
    nd0, _ = dist(sel, lambda r: False)
    f1 = dist(sel, lambda r: klass(r) == 1)[1]
    f12 = dist(sel, lambda r: klass(r) in (1, 2))[1]
    f123 = dist(sel, lambda r: klass(r) != 0)[1]
    loopn = c[3] + c[4] + c[5]
    P(f"| {name} | **6.12.120** | {len(sel)} | {comp} | **{c[1]}** | {c[2]} | {loopn} (exact {c[3]}, guard {c[4]}, narrowed {c[5]}) | {c[0]} | {nd0} | {f1} / {f12} / {f123} |")
    if nrows:
        P(f"| | 7.2.8 | {len(nsel)} | {sum(r['outcome'] == 'compiled' for r in nsel)} | {n1} | n/a | n/a | {len(nsel) - n1} | {nd} | {nf} |")

# --------------------------------------------------------------- table 2: programs known-good in both
if nrows:
    P("\n## 2. Restricted to the programs that are known-good on both kernels (2,103 programs)\n")
    P("| group | kernel | instances | distinct programs | repaired by the default pipeline | repaired with divmod_range | with the loop | not repaired |")
    P("|---|---|---|---|---|---|---|---|")
    for (name, sel), (_, nsel) in zip(groups(rows), groups(nrows)):
        s = [r for r in sel if f"{r['obj']}/{r['prog']}" in both]
        ns = [r for r in nsel if f"{r['obj']}/{r['prog']}" in both]
        c = collections.Counter(klass(r) for r in s)
        nd, _ = dist(s, lambda r: False)
        ndn, _ = dist(ns, lambda r: False)
        n1 = sum(r["verdict"] == "success" for r in ns)
        P(f"| {name} | **6.12.120** | {len(s)} | {nd} | **{c[1]}** | {c[2]} | {c[3] + c[4] + c[5]} | {c[0]} |")
        if nrows:
            P(f"| | 7.2.8 | {len(ns)} | {ndn} | {n1} | n/a | n/a | {len(ns) - n1} |")

# --------------------------------------------------------------- table 3: by cluster
P("\n## 3. By cluster (genuine instances), Linux 6.12.120\n")
P("| cluster | instances | distinct programs | compiled | not compiled | class 1 (pipeline) | class 2 (divmod_range) | class 3 (loop) | not repaired | distinct programs repaired (1 / 1+2 / 1+2+3) | 7.2.8: instances / repaired |")
P("|---|---|---|---|---|---|---|---|---|---|---|")
g = [r for r in rows if r["genuine"] == "1"]
ng = [r for r in nrows if r["genuine"] == "1"]
by, nby = collections.defaultdict(list), collections.defaultdict(list)
for r in g:
    by[r["cause"]].append(r)
for r in ng:
    nby[r["cause"]].append(r)
tot = collections.Counter()
for cl in sorted(by):
    s = by[cl]
    c = collections.Counter(klass(r) for r in s)
    comp = sum(r["outcome"] == "compiled" for r in s)
    nd = dist(s, lambda r: False)[0]
    f1 = dist(s, lambda r: klass(r) == 1)[1]
    f12 = dist(s, lambda r: klass(r) in (1, 2))[1]
    f123 = dist(s, lambda r: klass(r) != 0)[1]
    n = nby.get(cl, [])
    nrep = sum(r["verdict"] == "success" for r in n)
    P(f"| {cl} | {len(s)} | {nd} | {comp} | {len(s) - comp} | {c[1]} | {c[2]} | {c[3] + c[4] + c[5]} | {c[0]} | {f1} / {f12} / {f123} | {(str(len(n)) + ' / ' + str(nrep)) if nrows else 'n/a'} |")
    tot.update({"n": len(s), "comp": comp, "c1": c[1], "c2": c[2], "c3": c[3] + c[4] + c[5], "c0": c[0]})
P(f"| **total** | {tot['n']} | {dist(g, lambda r: False)[0]} | {tot['comp']} | {tot['n'] - tot['comp']} | {tot['c1']} | {tot['c2']} | {tot['c3']} | {tot['c0']} | {dist(g, lambda r: klass(r) == 1)[1]} / {dist(g, lambda r: klass(r) in (1, 2))[1]} / {dist(g, lambda r: klass(r) != 0)[1]} | {(str(len(ng)) + ' / ' + str(sum(r['verdict'] == 'success' for r in ng))) if nrows else 'n/a'} |")

# --------------------------------------------------------------- table 4: by configuration
P("\n## 4. By configuration (genuine instances), Linux 6.12.120\n")
P("| configuration | rejections | genuine | compiled | class 1 | class 2 | class 3 |")
P("|---|---|---|---|---|---|---|")
for cfg in sorted({r["cfg"] for r in rows}):
    s = [r for r in rows if r["cfg"] == cfg]
    gs = [r for r in s if r["genuine"] == "1"]
    c = collections.Counter(klass(r) for r in gs)
    P(f"| {cfg} | {len(s)} | {len(gs)} | {sum(r['outcome'] == 'compiled' for r in gs)} | {c[1]} | {c[2]} | {c[3] + c[4] + c[5]} |")

open(f"{R}/results/table_repair_612.md", "w").write("\n".join(out) + "\n")
print("\n".join(out))

# --------------------------------------------------------------- table 5: the loop on the leftovers
if lrows:
    P("\n## 5. The log-driven repair loop on the genuine instances the default pipeline does not repair (class 3)\n")
    P("`epass-load` with the fixed 6.12 log parser, round budget 12, 240 s per instance. exact = `remat` (zero cost); guard = inserted compare that never fires on valid executions of the program as far as the log shows (not narrowing); narrowed = `loop_counter` or a size clamp with a lower bound (valid inputs outside the limit now throw); artefact = the driver loaded the original program (it sends no BTF func_info, so the verifier treats global functions as static: not a repair).\n")
    P("| cluster | instances left by the pipeline | loop: exact | guard | narrowed | artefact | not repaired | of which divmod_range repairs it (class 2) | guards/narrowing where 7.2.8 accepts the same bytecode |")
    P("|---|---|---|---|---|---|---|---|---|")
    ll = [r for r in lrows.values()]
    byc = collections.defaultdict(list)
    for r in ll:
        byc[r["cause"]].append(r)
    T = collections.Counter()
    for cl in sorted(byc):
        s = byc[cl]
        c = collections.Counter(r["how"] for r in s)
        dm = sum(1 for r in s if drows.get(key(r), {}).get("verdict") == "success")
        only612 = sum(1 for r in s if r["how"] in ("guard", "narrowed") and r.get("d_status") == "ok" and r.get("code_same") == "same")
        P(f"| {cl} | {len(s)} | {c['exact']} | {c['guard']} | {c['narrowed']} | {c['artefact']} | {c['none']} | {dm} | {only612} |")
        T.update(dict(n=len(s), exact=c["exact"], guard=c["guard"], narrowed=c["narrowed"], artefact=c["artefact"], none=c["none"], dm=dm, o=only612))
    P(f"| **total** | {T['n']} | {T['exact']} | {T['guard']} | {T['narrowed']} | {T['artefact']} | {T['none']} | {T['dm']} | {T['o']} |")

open(f"{R}/results/table_repair_612.md", "w").write("\n".join(out) + "\n")
