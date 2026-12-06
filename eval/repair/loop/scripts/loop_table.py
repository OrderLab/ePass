#!/usr/bin/env python3
"""Parse the epass-load outputs of one loop run (results/raw/loop_<name>/) and join them with the eval of the pipeline.
usage: loop_table.py <name> <eval label>  -> results/loop_<name>.csv (cfg,obj,prog,cause,status,how,rounds,popt,gave_up,...)
how: pipeline | exact | guard | narrowed | artefact (the driver loaded the original program) | none"""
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

import csv, os, re, sys, collections
R = OUT_MATRIX; Q = MATRIX_DIR
name, label = sys.argv[1], sys.argv[2]
d = f"{R}/results/raw/loop_{name}"
ev = {(r["cfg"], r["obj"], r["prog"]): r for r in csv.DictReader(open(f"{R}/results/eval_{label}.csv"))}
# Optional: per-instance comparison with the 7.2.8 kernel (columns d_status, code_same) from the compiler matrix
# (EVAL_NEWER_ROWS = path of that CSV). Without it the two columns stay empty.
NEWER_ROWS = os.environ.get("EVAL_NEWER_ROWS") or f"{Q}/results/vs_7.2.8_rows.csv"
vs = {(r["cfg"], r["obj"], r["prog"]): r for r in csv.DictReader(open(NEWER_ROWS))} if os.path.exists(NEWER_ROWS) else {}
rows = []
for k, e in ev.items():
    if e["genuine"] != "1" or e["verdict"] == "success":
        continue
    cfg, obj, prog = k
    ident = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{cfg}__{obj}__{prog}")
    f = f"{d}/{ident}.out"
    r = dict(cfg=cfg, obj=obj, prog=prog, cause=e["cause"], pipeline_outcome=e["outcome"])
    v = vs.get(k, {})
    r["d_status"] = v.get("d_status", "")
    r["code_same"] = v.get("code_same", "")
    if not os.path.exists(f):
        r.update(status="MISSING", how="none", rounds="", popt="", gave_up="no output"); rows.append(r); continue
    txt = open(f, errors="replace").read()
    err = open(f"{d}/{ident}.err", errors="replace").read() if os.path.exists(f"{d}/{ident}.err") else ""
    tsv = next((l.split("\t") for l in txt.splitlines() if l.startswith("TSV\t")), None)
    rounds = re.findall(r"^round\s+(\d+): (\S+)\s+insns=(\d+)\s+verifier_us=(\S+)\s+compile_us=(\d+)\s+(.*)$", txt, re.M)
    if tsv is None:
        last = (txt + "\n" + err).strip().splitlines()
        rc = next((l for l in reversed(txt.splitlines()) if l.startswith("rc=")), "")
        r.update(status="ERROR", how="none", rounds="", popt="", gave_up=(last[-2] if len(last) > 1 else (last[-1] if last else "no output"))[:160] + (f" [{rc}]" if rc == "rc=124" else ""))
        rows.append(r); continue
    st, nround, orig, base, final, narrowed, popt, gave = tsv[2], int(tsv[3]), tsv[4], tsv[5], tsv[6], tsv[10], tsv[11], tsv[12] if len(tsv) > 12 else ""
    r.update(status=st, rounds=nround, orig_insns=orig, baseline_insns=base, final_insns=final, popt=popt, gave_up=gave, narrowed=narrowed)
    errs = re.findall(r"^\s+errno=(\d+) insn (\S+) \(original (\S+)\) `(.*?)` -- (.*)$", txt, re.M)
    r["first_error"] = errs[0][4][:140] if errs else ""
    if st == "LOADED":
        if nround == 0:
            how = "artefact"
        elif narrowed == "true":
            how = "narrowed"
        elif "clamp" in popt or "loop_counter" in popt:
            how = "guard"
        elif "remat" in popt:
            how = "exact"
        elif popt == "":
            how = "pipeline"
        else:
            how = "?"
        r["insns_added"] = int(final) - int(orig)
    else:
        how = "none"
    r["how"] = how
    rows.append(r)
keys = ["cfg", "obj", "prog", "cause", "pipeline_outcome", "d_status", "code_same", "status", "how", "rounds", "popt", "narrowed", "orig_insns", "baseline_insns", "final_insns", "insns_added", "gave_up", "first_error"]
with open(f"{R}/results/loop_{name}.csv", "w", newline="") as fo:
    w = csv.DictWriter(fo, fieldnames=keys, extrasaction="ignore", restval=""); w.writeheader(); w.writerows(rows)
c = collections.Counter(r["how"] for r in rows)
print(len(rows), dict(c))
by = collections.defaultdict(collections.Counter)
for r in rows:
    by[r["cause"]][r["how"]] += 1
for cl in sorted(by):
    print(cl, dict(by[cl]))
