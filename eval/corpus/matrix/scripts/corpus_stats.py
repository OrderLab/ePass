#!/usr/bin/env python3
"""Corpus tables ($WORK/results/*): sources, compiled objects, known-good programs per corpus, and how many
programs are compiler-sensitive (bytecode differs from ref in >=1 config)."""
import csv, collections, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import D, MAIN_ORDER
R = f"{D}/results"
man = list(csv.DictReader(open(f"{R}/manifest.csv")))
cok = {r["id"] + ".bpf.o": r["status"] for r in csv.DictReader(open(f"{R}/compile_ref.csv"))}
src = collections.Counter(r["corpus"] for r in man)
refok = collections.Counter(r["corpus"] for r in man if cok.get(r["id"] + ".bpf.o") == "ok")
mat = list(csv.DictReader(open(f"{R}/matrix.csv")))
good = [r for r in mat if r["cfg"] == "ref"]
chg = collections.defaultdict(int)
anych = set()
for r in mat:
    if r["cfg"] != "ref" and r["changed"] == "1":
        anych.add((r["obj"], r["prog"]))
gp = collections.Counter(r["corpus"] for r in good)
go = collections.defaultdict(set)
for r in good:
    go[r["corpus"]].add(r["obj"])
sens = collections.Counter(r["corpus"] for r in good if (r["obj"], r["prog"]) in anych)
# unique ref bytecode among good programs
funcs = {}
for r in csv.DictReader(open(f"{R}/funcs.csv")):
    if r["cfg"] == "ref":
        funcs[(r["obj"], r["func"])] = r["sha1"]
uniq = collections.defaultdict(set)
for r in good:
    uniq[r["corpus"]].add(funcs.get((r["obj"], r["prog"])))
print("corpus      sources ref_compiled  objects_with_good  good_progs  unique_bytecode  compiler_sensitive")
tot = [0] * 6
for c in ["st", "bcc", "xdptools", "xdptut", "lbb", "eptp", "epbt", "scx"]:
    row = [src[c], refok[c], len(go[c]), gp[c], len(uniq[c]), sens[c]]
    tot = [a + b for a, b in zip(tot, row)]
    print(f"{c:10s} " + " ".join(f"{x:12d}" for x in row))
print(f"{'TOTAL':10s} " + " ".join(f"{x:12d}" for x in tot))
pt = collections.Counter(r["prog_type"] for r in good)
print("prog types:", pt.most_common(14))
# compile CSV summary: compile failures by config
print("\ncompile failures per config (of %d sources, ref compiles %d)" % (len(man), sum(refok.values())))
for cfg in MAIN_ORDER:
    c = collections.Counter(r["status"] for r in csv.DictReader(open(f"{R}/compile_{cfg}.csv")))
    print(f"  {cfg:8s} ok={c['ok']:5d} fail={c['compile_fail']:4d}")
