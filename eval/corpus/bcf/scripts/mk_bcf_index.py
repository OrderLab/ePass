#!/usr/bin/env python3
"""Index of the BCF dataset objects: one row per object file, written to bcf_objects.csv.

usage: python3 -I mk_bcf_index.py [DATASET_DIR [OUT.csv]]
  DATASET_DIR  the fetched dataset (default $EVAL_THIRD_PARTY/bcf-dataset); the objects are in bpf-progs/<project>/<file>
  OUT.csv      default $EVAL_ROOT/corpus/bcf/results/bcf_objects.csv

An object is named <project>__<file> everywhere else in the evaluation (stage-objects.sh uses the same names). The file name
carries the compiler and optimisation level (clang-<version>_-O<level>_<source>); files without that pattern (project
`collected`) have compiler `unknown`. in_accepted_index = the object appears in the dataset's own accepted_prog_index.json;
prog_type_hint = the dataset's obj_prog_type.json entry (used to tell the loader what the section name cannot).
"""
import csv, json, os, re, sys

def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v

ds = sys.argv[1] if len(sys.argv) > 1 else os.path.join(env("EVAL_THIRD_PARTY"), "bcf-dataset")
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(env("EVAL_ROOT"), "corpus/bcf/results/bcf_objects.csv")
prog = os.path.join(ds, "bpf-progs")
acc = json.load(open(os.path.join(prog, "accepted_prog_index.json")))
ptype = json.load(open(os.path.join(prog, "obj_prog_type.json")))
accepted = {(p, f) for p, srcs in acc.items() for fs in srcs.values() for f in fs}
pat = re.compile(r"^(?P<compiler>clang)-(?P<version>\d+)_(?P<opt>-O[0-9szg])_(?P<source>.+)$")
rows = []
for project in sorted(os.listdir(prog)):
    d = os.path.join(prog, project)
    if not os.path.isdir(d):
        continue
    for f in sorted(os.listdir(d)):
        p = os.path.join(d, f)
        if not (os.path.isfile(p) and f.endswith(".o")):
            continue
        m = pat.match(f)
        compiler, version, opt, source = (m["compiler"], m["version"], m["opt"], m["source"]) if m else ("unknown", "", "", f)
        rows.append(dict(obj=f"{project}__{f}", project=project, compiler=compiler, version=version, opt=opt, source=source,
                         prog_type_hint=ptype.get(f, ""), in_accepted_index=int((project, f) in accepted), size=os.path.getsize(p)))
os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
with open(out, "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["obj", "project", "compiler", "version", "opt", "source", "prog_type_hint", "in_accepted_index", "size"])
    w.writeheader()
    w.writerows(rows)
print(len(rows), "objects ->", out)
