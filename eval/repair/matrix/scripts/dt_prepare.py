#!/usr/bin/env python3
"""Select programs whose type supports BPF_PROG_TEST_RUN and package them with the reference objects (Linux 6.12 run); the control run of the known-good set must be labelled ref_control (see README).
usage: dt_prepare.py repaired <evallabel> <name> [popt]   repaired programs of results/eval_<evallabel>.csv
       dt_prepare.py changed <name>                       known-good programs whose ePass output differs from the input
                                                          (needs results/dump/<dumplabel>: set DUMPLABEL)
writes results/dt_list_<name>.txt (cfg obj prog type [popt]) and $EVAL_TMP/dt_pkg_<name>.tgz"""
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

import csv, os, subprocess, sys, tempfile
R = OUT_MATRIX; Q = MATRIX_DIR
TESTABLE = {"xdp", "sched_cls", "sched_act", "socket_filter", "cgroup_skb", "lwt_in", "lwt_out", "lwt_xmit", "flow_dissector",
            "raw_tracepoint", "raw_tracepoint_writable", "syscall", "sk_lookup"}
mode = sys.argv[1]
kg = {tuple(l.strip().split("/", 1)) for l in open(f"{Q}/results/known_good.txt") if l.strip()}
lines, files, skipped = [], set(), {}
if mode == "repaired":
    label, name = sys.argv[2], sys.argv[3]
    popt = sys.argv[4] if len(sys.argv) > 4 else ""
    fixed = [r for r in csv.DictReader(open(f"{R}/results/eval_{label}.csv")) if r["verdict"] == "success"]
    if len(sys.argv) > 5:   # restrict to a cluster
        fixed = [r for r in fixed if r["cause"] == sys.argv[5]]
    ty = {}
    for cfg in {r["cfg"] for r in fixed}:
        for r in csv.DictReader(open(f"{R}/results/raw/{label}_{cfg}.epass.csv")):
            ty[(cfg, r["file_name"], r["prog_name"])] = r["prog_type"]
    for r in fixed:
        t = ty[(r["cfg"], r["obj"], r["prog"])]
        if t not in TESTABLE:
            skipped[t] = skipped.get(t, 0) + 1
            continue
        if (r["obj"], r["prog"]) not in kg:
            skipped["noref"] = skipped.get("noref", 0) + 1
            continue
        lines.append(f"{r['cfg']} {r['obj']} {r['prog']} {t}" + (f" {popt}" if popt else ""))
        files.add(f"ref/{r['obj']}"); files.add(f"{r['cfg']}/{r['obj']}")
    print(len(fixed), "repaired,", len(lines), "testable; skipped:", skipped)
else:
    name = sys.argv[2]
    dl = os.environ.get("DUMPLABEL", "kgdump")
    d = f"{R}/results/dump/{dl}"
    base = {(r["file_name"], r["prog_name"]): r for r in csv.DictReader(open(f"{R}/results/raw/ref_control.base.csv"))}
    for (o, p), r in sorted(base.items()):
        if r["verdict"] != "success" or f"{o}/{p}" not in {f"{a}/{b}" for a, b in kg}:
            continue
        a, b = f"{d}/{o}__{p}.in.bin", f"{d}/{o}__{p}.out.bin"
        if not (os.path.exists(a) and os.path.exists(b)):
            continue
        if open(a, "rb").read() == open(b, "rb").read():
            continue
        t = r["prog_type"]
        if t not in TESTABLE:
            skipped[t] = skipped.get(t, 0) + 1
            continue
        lines.append(f"ref {o} {p} {t}")
        files.add(f"ref/{o}")
    print(len(lines), "known-good testable programs whose ePass output differs from the input; skipped (not testable):", sum(skipped.values()))
open(f"{R}/results/dt_list_{name}.txt", "w").write("\n".join(lines) + "\n")
with tempfile.NamedTemporaryFile("w", delete=False) as f:
    f.write("\n".join(sorted(files)) + "\n"); lst = f.name
TMP = env("EVAL_TMP"); os.makedirs(TMP, exist_ok=True)
subprocess.run(["tar", "-C", env("EVAL_OBJS"), "-czf", f"{TMP}/dt_pkg_{name}.tgz", "-T", lst], check=True)
os.unlink(lst)
