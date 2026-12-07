#!/usr/bin/env python3
"""Per-function bytecode hashes of every compiled object -> $WORK/results/funcs.csv
(cfg,obj,func,section,insns,sha1).  Used to decide whether a program's
bytecode changed relative to the reference build."""
import csv, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from elfprogs import prog_funcs
from configs import CONFIGS, D, OBJS
from concurrent.futures import ProcessPoolExecutor

def one(args):
    cfg, f = args
    try:
        return [(cfg, f, fn, v["section"], v["insns"], v["sha1"]) for fn, v in prog_funcs(f"{OBJS}/{cfg}/{f}").items()]
    except Exception as e:
        return [(cfg, f, "!ERR", str(e), 0, "")]

if __name__ == "__main__":
    os.makedirs(f"{D}/results", exist_ok=True)
    jobs = [(c, f) for c in CONFIGS for f in sorted(os.listdir(f"{OBJS}/{c}"))]
    with ProcessPoolExecutor(3) as ex, open(f"{D}/results/funcs.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["cfg", "obj", "func", "section", "insns", "sha1"])
        for rows in ex.map(one, jobs, chunksize=20):
            w.writerows(rows)
