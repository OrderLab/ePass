#!/usr/bin/env python3
"""Compare differential-test outputs.  usage: dt_compare.py <evaltag>  -> results/dt_<evaltag>.csv + summary
Per program three groups of observables, each compared only if the reference build is deterministic for it:
  ret   = rc, errno, retval, data_out length+hash, ctx_out length+hash
  maps  = contents of the user-defined maps after each input
  glob  = contents of .bss/.data after each input (only when the total size agrees)
and a second comparison against the *unrepaired candidate loaded by the stock loader* when the kernel accepts it
(isolates the transformation from compiler differences)."""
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

import csv, sys, collections
J = OUT_MATRIX
tag = sys.argv[1]
recs = []; cur = None; sec = None
for line in open(f"{J}/results/raw/dt_{tag}.txt", errors="replace"):
    line = line.rstrip("\n")
    if line.startswith("@@T "):
        cur = dict(zip(("cfg", "obj", "prog", "type"), line.split()[1:])); cur["out"] = {}; recs.append(cur); continue
    if line.startswith("@@stderr"):
        cur.setdefault("err", {})[sec] = line[9:]; continue
    if line.startswith("@@"):
        sec = line[2:]; cur["out"][sec] = []; continue
    if cur is not None and sec:
        cur["out"][sec].append(line)

def parse(lines):
    rows = []
    for l in lines:
        if l.startswith("i "):
            t = l.split()
            d = dict(zip(t[2::2], t[3::2]))
            rows.append(d)
    return rows
def loaded(lines): return any(l.startswith("LOAD ok") for l in lines)
G = {"ret": ("rc", "errno", "retval", "dlen", "dhash", "clen", "chash"), "maps": ("maps",), "glob": ("glob",)}
def grp(rows, g): return [tuple(r.get(k) for k in G[g]) for r in rows]

out = []
for r in recs:
    o = r["out"]
    ref1, ref2, cand, stock = (o.get(k, []) for k in ("ref1", "ref2", "cand", "stock"))
    pr1, pr2, pc, ps = parse(ref1), parse(ref2), parse(cand), parse(stock)
    cold = o.get("candold")
    res = dict(cfg=r["cfg"], obj=r["obj"], prog=r["prog"], type=r["type"], inputs=len(pr1))
    if not loaded(ref1):
        res["status"] = "ref-load-fail"
    elif not loaded(cand):
        res["status"] = "cand-load-fail"
    else:
        det = {g: grp(pr1, g) == grp(pr2, g) for g in G}
        same_glob_layout = all(a.get("gsz") == b.get("gsz") for a, b in zip(pr1, pc))
        cmp = {}
        for g in G:
            if not det[g] or (g == "glob" and not same_glob_layout):
                cmp[g] = "n/a"
            else:
                cmp[g] = "ok" if grp(pr1, g) == grp(pc, g) else "DIFF"
        res.update({f"det_{g}": int(det[g]) for g in G}); res.update({f"cmp_{g}": cmp[g] for g in G})
        if not det["ret"]:
            res["status"] = "nondeterministic-ref"
        elif cmp["ret"] == "DIFF" or cmp["maps"] == "DIFF" or cmp["glob"] == "DIFF":
            res["status"] = "MISMATCH"
        else:
            res["status"] = "match"
        res["mismatching_inputs"] = sum(1 for a, b in zip(grp(pr1, "ret"), grp(pc, "ret")) if a != b)
        res["distinct_retvals"] = len({x.get("retval") for x in pr1})
        # informative = the program's observable behaviour varies: several return values, rewritten packet data,
        # or map contents that change during the run
        mod = any(x.get("dhash") != x.get("ihash") for x in pr1 if x.get("dlen") not in (None, "0"))
        mapchg = len({x.get("maps") for x in pr1}) > 1 or len({x.get("glob") for x in pr1}) > 1
        res["distinct_outputs"] = int(mod) + int(mapchg)
        res["modifies_packet"] = int(mod); res["changes_maps"] = int(mapchg)
        if loaded(stock):
            sdet = {g: grp(pc, g) == grp(ps, g) if det[g] or True else True for g in ("ret", "maps")}
            res["vs_unrepaired"] = "identical" if all(sdet.values()) else "DIFF"
        else:
            res["vs_unrepaired"] = "rejected-by-kernel"
    if cold is not None and res.get("status") in ("match", "MISMATCH"):
        pcold = parse(cold)
        res["baseline_pipeline"] = "match" if loaded(cold) and all(grp(pr1, g) == grp(pcold, g) for g in ("ret", "maps") if det[g]) else ("load-fail" if not loaded(cold) else "DIFF")
    res["note"] = ((r.get("err", {}).get("cand", "") or "")[:100])
    out.append(res)
keys = ["cfg", "obj", "prog", "type", "status", "inputs", "mismatching_inputs", "distinct_retvals", "modifies_packet", "changes_maps", "det_ret", "det_maps", "det_glob", "cmp_ret", "cmp_maps", "cmp_glob", "vs_unrepaired", "baseline_pipeline", "note"]
with open(f"{J}/results/dt_{tag}.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore", restval=""); w.writeheader(); w.writerows(out)
c = collections.Counter(r["status"] for r in out)
print("programs", len(out), dict(c))
good = [r for r in out if r["status"] == "match"]
print("matching; informative (several retvals | packet data modified | maps change):", sum(1 for r in good if r["distinct_retvals"] > 1 or r["distinct_outputs"] > 0),
      "| several retvals:", sum(1 for r in good if r["distinct_retvals"] > 1), "| packet modified:", sum(r.get("modifies_packet", 0) for r in good), "| maps change:", sum(r.get("changes_maps", 0) for r in good))
print("vs unrepaired candidate (stock loader):", dict(collections.Counter(r.get("vs_unrepaired", "") for r in out)))
if any("baseline_pipeline" in r for r in out):
    print("known-good run: new pipeline vs reference:", dict(c), "; pipeline without the new passes vs reference:", dict(collections.Counter(r.get("baseline_pipeline", "") for r in out)))
for r in out:
    if r["status"] not in ("match",):
        print(r["status"], r["cfg"], r["obj"], r["prog"], r["type"], f"ret:{r.get('cmp_ret')} maps:{r.get('cmp_maps')} glob:{r.get('cmp_glob')} vs_unrepaired:{r.get('vs_unrepaired')}", r["note"][:60])
