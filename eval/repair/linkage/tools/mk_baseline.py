#!/usr/bin/env python3
"""Baseline batch: every program (all four sets) that reaches at least one subprogram, loaded unmodified.
Creates work/batches/baseline/{var/,jobs.tsv,jobs_meta.csv}."""
import csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zlib_z as Zl

B = Zl.Z + "/work/batches/baseline"
os.makedirs(B + "/var", exist_ok=True)
q = {("%s~%s" % (r["cfg"], r["obj"]), r["prog"]) for r in csv.DictReader(open(Zl.Z + "/work/matrix_extra_rows.csv"))}
progs = [r for r in Zl.read_programs() if r["n_sub"] not in ("", "-1") and int(r["n_sub"]) > 0
         and (r["set"] != "matrix_extra" or (r["obj"], r["prog"]) in q)]
jobs, meta = [], []
for r in progs:
    v = Zl.make_variant(B + "/var", r["set"], r["obj"])
    jid = "b%05d" % len(jobs)
    jobs.append((v, r["prog"], jid))
    meta.append((jid, r["set"], r["obj"], r["prog"], v))
with open(B + "/jobs.tsv", "w") as f:
    for j in jobs:
        f.write("\t".join(j) + "\n")
with open(B + "/jobs_meta.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["job", "set", "obj", "prog", "variant"])
    w.writerows(meta)
print(len(jobs), "jobs,", len(set(j[0] for j in jobs)), "files")
