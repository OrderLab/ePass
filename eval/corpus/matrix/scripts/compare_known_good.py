#!/usr/bin/env python3
"""Known-good set on 6.12 against the 7.2.8 set, per suite.  -> $WORK/results/known_good_compare.csv (+ stdout tables)
Sources: this run's results/raw/ref.stock.all.csv, manifest.csv, compile_ref.csv; the 7.2.8 run's (MATRIX_REF728_RESULTS) raw/ref.stock.all.csv,
manifest.csv, compile_ref.csv, known_good.txt."""
import csv, collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D as _W, env  # noqa: E402
Q = f"{_W}/results"
D = env("MATRIX_REF728_RESULTS")
def ref(p): return {(r["file_name"], r["prog_name"]): r["verdict"] for r in csv.DictReader(open(p))}
qref, dref = ref(f"{Q}/raw/ref.stock.all.csv"), ref(f"{D}/raw/ref.stock.all.csv")
qgood = {k for k, v in qref.items() if v == "success"}
dgood = {tuple(l.strip().split("/", 1)) for l in open(f"{D}/known_good.txt") if l.strip()}
qman = {r["id"] + ".bpf.o" for r in csv.DictReader(open(f"{Q}/manifest.csv"))}
qcomp = {r["id"] + ".bpf.o": r["status"] for r in csv.DictReader(open(f"{Q}/compile_ref.csv"))}
dman = {r["id"] + ".bpf.o" for r in csv.DictReader(open(f"{D}/manifest.csv"))}
dcomp = {r["id"] + ".bpf.o": r["status"] for r in csv.DictReader(open(f"{D}/compile_ref.csv"))}
qobjs_run = {k[0] for k in qref}
dobjs_run = {k[0] for k in dref}
suite = lambda o: o.split("__")[0]
SUITES = ["st", "bcc", "xdptools", "xdptut", "lbb", "eptp", "epbt", "scx"]
out = []
tab = collections.defaultdict(collections.Counter)
for s in SUITES:
    dg = {k for k in dgood if suite(k[0]) == s}
    qg = {k for k in qgood if suite(k[0]) == s}
    tab[s]["7.2.8 known-good"] = len(dg)
    tab[s]["6.12 known-good"] = len(qg)
    tab[s]["in both"] = len(dg & qg)
    for k in dg - qg:
        o = k[0]
        if o not in qman: why = "7.2.8-only: source not in 6.12 tree"
        elif qcomp.get(o) != "ok": why = "7.2.8-only: ref does not compile (6.12 headers)"
        elif k in qref: why = "7.2.8-only: rejected / load error on 6.12"
        elif o in qobjs_run: why = "7.2.8-only: program absent from the 6.12 version of the source"
        else: why = "7.2.8-only: object not loadable in the 6.12 run (veristat crash / open error)"
        tab[s][why] += 1
        out.append((s, k[0], k[1], "7.2.8-only", why))
    for k in qg - dg:
        o = k[0]
        if k in dref: why = "6.12-only: failed on 7.2.8 run, accepted on 6.12"
        elif o not in dman: why = "6.12-only: source not in the 7.2.8 tree"
        elif dcomp.get(o) != "ok": why = "6.12-only: not compiled in the 7.2.8 run (7.2.8 headers)"
        elif o in dobjs_run: why = "6.12-only: program absent from the 7.2.8 version of the source"
        else: why = "6.12-only: object not loadable in the 7.2.8 run"
        tab[s][why] += 1
        out.append((s, k[0], k[1], "6.12-only", why))
with open(f"{Q}/known_good_compare.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["suite", "obj", "prog", "side", "reason"]); w.writerows(out)
cols = ["7.2.8 known-good", "6.12 known-good", "in both", "7.2.8-only: source not in 6.12 tree", "7.2.8-only: ref does not compile (6.12 headers)",
        "7.2.8-only: rejected / load error on 6.12", "7.2.8-only: program absent from the 6.12 version of the source",
        "7.2.8-only: object not loadable in the 6.12 run (veristat crash / open error)",
        "6.12-only: failed on 7.2.8 run, accepted on 6.12", "6.12-only: source not in the 7.2.8 tree", "6.12-only: not compiled in the 7.2.8 run (7.2.8 headers)",
        "6.12-only: program absent from the 7.2.8 version of the source", "6.12-only: object not loadable in the 7.2.8 run"]
print("| suite | " + " | ".join(cols) + " |"); print("|" + "---|" * (len(cols) + 1))
tot = collections.Counter()
for s in SUITES:
    print(f"| {s} | " + " | ".join(str(tab[s][c]) for c in cols) + " |")
    tot.update(tab[s])
print("| **total** | " + " | ".join(str(tot[c]) for c in cols) + " |")
