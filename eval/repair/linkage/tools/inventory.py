#!/usr/bin/env python3
"""Inventory of subprograms (static / global) over the corpora on disk.  

Reads objects directly (elfbtf.py), no kernel needed. Verdicts (kernel 6.12.120) are joined from earlier runs:
  ref   : the stock verdicts of the reference object set on 6.12.120   (stock veristat, 4883 programs)
  bcf   : the stock verdicts of the BCF dataset on 6.12.120            (stock veristat, 10358 programs)
  old   : own run of this evaluation (results/raw/base_*.csv) if present
  bpfix : the stock verdicts of the BPFix cases on 6.12.120
Writes results/inventory_functions.csv and results/inventory_programs.csv.
"""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


# work directory of the linkage runs: work/ (variant objects, job lists, batches) and results/ (inventory, raw verdicts, summaries)
Z = _os.path.join(env("EVAL_RAW"), "repair", "linkage")
EVAL_OBJS = env("EVAL_OBJS")

import csv, glob, hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import elfbtf as E

ORIG = env("EVAL_ORIGINAL_OBJ", EVAL_OBJS + "/original")
BPFIX = env("EVAL_BPFIX_OBJ", EVAL_OBJS + "/bpfix")
BCF = env("EVAL_BCF_OBJ", EVAL_OBJS + "/bcf")
SETS = {
    "ref": [EVAL_OBJS + "/ref"],
    "bcf": [BCF],
    "old": [ORIG + "/" + d for d in ("obj", "obj19", "obj_matrix", "obj_old", "prebuilt")],
    "bpfix": [BPFIX],
}
# supplementary set: objects of the compiler matrix (other compile configurations) whose 6.12 rejection is a complexity message (K11) or sits
# at/inside a global function (K16/K18/K24); name = "<cfg>~<object>"
MATRIX_EXTRA = []
if os.path.exists(Z + "/work/matrix_extra_rows.csv"):
    MATRIX_EXTRA = sorted({"%s~%s" % (r["cfg"], r["obj"]) for r in csv.DictReader(open(Z + "/work/matrix_extra_rows.csv"))})
    SETS["matrix_extra"] = []


def matrix_extra_path(name):
    cfg, obj = name.split("~", 1)
    return "%s/%s/%s" % (EVAL_OBJS, cfg, obj)


def objects(setname):
    seen = {}
    if setname == "matrix_extra":
        for n in MATRIX_EXTRA:
            p = matrix_extra_path(n)
            h = hashlib.md5(open(p, "rb").read()).hexdigest()
            seen.setdefault(h, []).append(p)
        return seen
    for d in SETS[setname]:
        for p in sorted(glob.glob(d + "/*.o")):
            h = hashlib.md5(open(p, "rb").read()).hexdigest()
            seen.setdefault(h, []).append(p)
    return seen


def main():
    os.makedirs(Z + "/results", exist_ok=True)
    fcsv = open(Z + "/results/inventory_functions.csv", "w", newline="")
    pcsv = open(Z + "/results/inventory_programs.csv", "w", newline="")
    fw = csv.writer(fcsv)
    pw = csv.writer(pcsv)
    fw.writerow(["set", "obj", "n_dup_files", "func", "section", "insns", "btf_linkage", "eff_linkage", "bind", "vis", "calls", "refs",
                 "n_distinct_callers", "nargs", "proto_ok", "proto_why", "used_by_progs", "n_arg_tags"])
    pw.writerow(["set", "obj", "n_dup_files", "prog", "section", "insns", "n_sub", "n_static", "n_global", "static_calls", "global_calls",
                 "static_refs", "n_static_proto_ok", "n_static_not_flippable_ref", "static_names", "global_names"])
    errs = []
    for sname in SETS:
        objs = objects(sname)
        for h, paths in objs.items():
            p = paths[0]
            name = os.path.basename(p)
            if sname == "matrix_extra":
                name = "%s~%s" % (p.split("/")[-2], name)
            try:
                o = E.parse(p)
            except Exception as e:  # noqa
                errs.append((sname, name, repr(e)))
                continue
            if o.btf is None or not o.ext_ok:
                # no BTF func_info: no linkage information at all (static/global undefined)
                for f in o.funclist:
                    if f.is_entry:
                        pw.writerow([sname, name, len(paths), f.name, f.sec, f.insns, -1, "", "", "", "", "", "", "", "nobtf", ""])
                continue
            users = {}
            for pn in o.progs:
                for r in E.reachable(o, pn):
                    users.setdefault(r, []).append(pn)
            for f in o.funclist:
                if f.is_entry:
                    continue
                tags = sum(1 for (tid, idx), v in o.btf.tags.items() if tid == f.btf_id for t in v if t.startswith("arg:"))
                fw.writerow([sname, name, len(paths), f.name, f.sec, f.insns, E.LINK_NAMES.get(f.linkage, "?"),
                             E.LINK_NAMES.get(E.effective_linkage(f), "?"), f.bind, f.other & 3, f.ncall, f.nref, len(set(f.callers)),
                             f.nargs, int(bool(f.proto_ok)), f.proto_why, ";".join(users.get(f.name, [])), tags])
            for f in o.funclist:
                if not f.is_entry:
                    continue
                reach = E.reachable(o, f.name)
                subs = [o.by_name[n] for n in reach if n in o.by_name and not o.by_name[n].is_entry]
                st = [s for s in subs if E.effective_linkage(s) == 0]
                gl = [s for s in subs if E.effective_linkage(s) == 1]
                pw.writerow([sname, name, len(paths), f.name, f.sec, f.insns, len(subs), len(st), len(gl),
                             sum(s.ncall for s in st), sum(s.ncall for s in gl), sum(s.nref for s in st),
                             sum(1 for s in st if s.proto_ok), sum(1 for s in st if s.nref), ";".join(sorted(s.name for s in st)),
                             ";".join(sorted(s.name for s in gl)), ""])
        print(sname, len(objs), "distinct objects", file=sys.stderr)
    for e in errs:
        print("ERR", e, file=sys.stderr)
    fcsv.close()
    pcsv.close()


if __name__ == "__main__":
    main()
