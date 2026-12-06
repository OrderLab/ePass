#!/usr/bin/env python3
"""Batch 'btffix': the -O0 objects whose BTF the kernel refuses. Repair the BTF in place (btf_flip --fix-nameless-args), then load (a) the repaired
object with static linkage, (b) the repaired object with every static function made global (and, one function at a time, for objects with <= 3 functions)."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the linkage runs: work/ (variant objects, job lists, batches) and results/ (inventory, raw verdicts, summaries)
Z = _os.path.join(env("EVAL_RAW"), "repair", "linkage")
EVAL_OBJS = env("EVAL_OBJS")

import os, sys, csv, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zlib_z as Zl, elfbtf as E, btf_flip

B = Zl.Z + "/work/batches/btffix"
os.makedirs(B + "/var", exist_ok=True)
src = [("c21-O0", "st__test_cls_redirect_subprogs.bpf.o", "cls_redirect"), ("c21-O0", "st__test_cls_redirect_dynptr.bpf.o", "cls_redirect"),
       ("c21-O0", "st__loop6.bpf.o", "trace_virtqueue_add_sgs")]
jobs, meta, skipped = [], [], []
for cfg, obj, prog in src:
    p = "%s/%s/%s" % (EVAL_OBJS, cfg, obj)
    fixed = "%s/matrix_btffix~%s~%s" % (B + "/var", cfg, obj)
    btf_flip.fix_nameless_args(p, fixed)
    o = E.parse(fixed)
    subs = [f.name for f in o.funclist if not f.is_entry]
    statics = [f.name for f in o.funclist if not f.is_entry and E.effective_linkage(f) == 0]
    variants = [("fixed_static", [])]
    if statics:
        variants.append(("fixed_all_global", statics))
    variants += [("fixed_single", [s]) for s in statics]
    legal = [f.name for f in o.funclist if f.name in statics and f.proto_ok and not f.nref]
    if legal and set(legal) != set(statics):
        variants.append(("fixed_all_proto_legal", legal))
    for mode, fl in variants:
        name = "matrix_btffix~%s~%s" % (cfg, obj) if not fl else "matrix_btffix~%s~%s.%s.o" % (cfg, obj[:-2], "_".join(fl)[:40])
        dst = "%s/%s" % (B + "/var", name)
        if fl:
            btf_flip.flip(fixed, dst, to_global=fl)
        n, wk = Zl.call_work(B + "/var", name, prog)
        if wk > Zl.WORK_LIMIT:
            skipped.append((name, n, wk))
            continue
        jid = "x%05d" % len(jobs)
        jobs.append((name, prog, jid))
        meta.append((jid, "matrix_btffix", cfg + "~" + obj, prog, mode, ";".join(fl), name, "", ""))
with open(B + "/jobs.tsv", "w") as f:
    for j in jobs:
        f.write("\t".join(j) + "\n")
with open(B + "/jobs_meta.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["job", "set", "obj", "prog", "mode", "funcs", "variant", "base_insns", "base_job"])
    w.writerows(meta)
print(len(jobs), "jobs", skipped)
