#!/usr/bin/env python3
"""mk_jobs.py: the job list for the before/after loop runs (run_before_after.sh).
Writes stage/jobs.txt (line: ID PATH PROG TIMEOUT [extra epass-load args]; PATH relative to the guest's objs/) and stage/files.txt
(host path <TAB> objs/ path, for shipping), below $EVAL_RAW/repair/loop.

Inputs (all lists are in this repository; the object files are built by the corpus directories):
  matrix   lists/../../matrix/lists/loop_input.txt   "cfg obj prog"; objects $EVAL_OBJS/<cfg>/<obj>               (240 s each)
  V, T     ../certify/lists/vlist_6.12.tsv, tlist_6.12.tsv; objects below $CERTIFY_WORK (certify/scripts/stage-objects.sh)  (900 s)
  syncookie  the build of the 7.2.8 corpus: $CERTIFY_WORK/stage_p/d-c21-Oz/st__test_tcp_custom_syncookie.bpf.o   (900 s)
  BPFix    lists/bpfix_rejected.lst "case prog"; objects $EVAL_BPFIX_OBJ/<case>.o                                 (900 s)
  original evaluation programs   lists/original_programs_rejected.lst "path prog"; objects below $EVAL_ORIGINAL_OBJ (900 s)
  proof transfer   ../certify/lists/s5list_6.12.tsv and $CERTIFY_WORK/results/ranges_6.12/<n>.txt (made by certify/scripts/pipeline.sh step5) (900 s)
Entries whose object file is missing are skipped with a message on stderr."""
import os, sys, csv
from collections import Counter


def env(name, default=None):
    v = os.environ.get(name) or default
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


ROOT = env("EVAL_ROOT")
REPAIR = os.path.join(ROOT, "repair")
WORK = os.path.join(env("EVAL_RAW"), "repair", "loop")
OBJS = env("EVAL_OBJS")
CERTW = env("CERTIFY_WORK", os.path.join(env("EVAL_RAW"), "repair", "certify"))   # work directory of certify/ (object copies stage_*, ranges)
CERT = CERTW
BPFIX = env("EVAL_BPFIX_OBJ", os.path.join(OBJS, "bpfix"))
ORIG = env("EVAL_ORIGINAL_OBJ", os.path.join(OBJS, "original"))
os.makedirs(os.path.join(WORK, "stage"), exist_ok=True)

jobs, files = [], {}


def add(id_, host, rel, prog, to, extra=""):
    if not os.path.exists(host):
        print("skip (missing object):", host, file=sys.stderr)
        return
    files[rel] = host
    jobs.append(f"{id_} {rel} {prog} {to} {extra}".rstrip())


# compiler matrix loop (417 instances the default pipeline leaves; 240 s as the loop worker)
for line in open(os.path.join(REPAIR, "matrix", "lists", "loop_input.txt")):
    cfg, obj, prog = line.split()
    add(f"R__{cfg}__{obj}__{prog}", f"{OBJS}/{cfg}/{obj}", f"Q/{cfg}/{obj}", prog, 240)
# version-induced corpus lists (V) and original evaluation programs (T), as run by the certificate pipeline (900 s)
for set_, fn in (("V", "vlist_6.12.tsv"), ("T", "tlist_6.12.tsv")):
    for k, line in enumerate(open(os.path.join(REPAIR, "certify", "lists", fn))):
        f = line.rstrip("\n").split("\t")
        if len(f) < 2:
            continue
        add(f"{set_}__{k}", f"{CERT}/{f[0]}", "P/" + f[0], f[1], 900)
# syncookie, build of the 7.2.8 corpus (the 6.12 build is in the matrix list)
add("S__d-c21-Oz", f"{CERT}/stage_p/d-c21-Oz/st__test_tcp_custom_syncookie.bpf.o", "P/stage_p/d-c21-Oz/st__test_tcp_custom_syncookie.bpf.o", "tcp_custom_syncookie", 900)
# BPFix
for line in open(os.path.join(REPAIR, "loop", "lists", "bpfix_rejected.lst")):
    c, p = line.split()
    add(f"B__{c}", f"{BPFIX}/{c}.o", f"B/{c}.o", p, 900)
# original evaluation programs
for line in open(os.path.join(REPAIR, "loop", "lists", "original_programs_rejected.lst")):
    o, p = line.split()
    c = os.path.basename(o)[:-2]
    add(f"O__{c}__{p}", f"{ORIG}/{o}", f"OLD/{c}.o", p, 900)
# proof transfer: the loop with the ranges the newer verifier holds (certify/ step 5)
for line in open(os.path.join(REPAIR, "certify", "lists", "s5list_6.12.tsv")):
    f = line.rstrip("\n").split("\t")
    if len(f) < 3:
        continue
    rng = os.path.join(CERTW, "results", "ranges_6.12", f"{f[2]}.txt")
    if not os.path.exists(rng):
        print("skip (no ranges):", rng, file=sys.stderr)
        continue
    files[f"ranges/{f[2]}.txt"] = rng
    add(f"X__{f[2]}", f"{CERT}/{f[0]}", "P/" + f[0], f[1], 900, f"--ranges objs/ranges/{f[2]}.txt")
assert len(set(j.split()[0] for j in jobs)) == len(jobs), "duplicate ids"
open(os.path.join(WORK, "stage", "jobs.txt"), "w").write("\n".join(jobs) + "\n")
open(os.path.join(WORK, "stage", "files.txt"), "w").write("".join(f"{h}\t{r}\n" for r, h in sorted(files.items())))
print(Counter(j.split("__")[0] for j in jobs), len(files), "files")
