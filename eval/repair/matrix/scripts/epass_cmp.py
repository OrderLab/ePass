#!/usr/bin/env python3
"""Compare the ePass-off (base) and ePass-on runs of veristat-epass.

usage: epass_cmp.py <cfg> [<cfg> ...]   -> results/epass_<cfg>.csv + stdout summary
Row: obj,prog,base_verdict,base_insns,epass_outcome (compiled|fallback|rejected|none),
     reason,ein,eout,epass_verdict,epass_insns,flip (none|regress|fix)
"""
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

import csv, os, re, sys, collections, statistics
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_runs as P
from configs import D

R = f"{D}/results"


def norm_reason(r):
    r = re.sub(r"\(at \d+\)", "", r)
    r = re.sub(r"^epass: ", "", r).strip()
    return r


def compare(cfg, elabel=None, blabel=None, braw=None):
    """cfg: tree name; elabel: label of my epass run (results/raw/<elabel>.epass.*);
    blabel/braw: control run (default: <cfg>.base)."""
    b = P.load_run(blabel or cfg, "base", braw)
    e = P.load_run(elabel or cfg, "epass", P.MYRAW)
    if b is None or e is None:
        return None
    rows = []
    for k in sorted(set(b) | set(e)):
        bb, ee = b.get(k), e.get(k)
        if not bb or not ee:
            continue
        flip = "none"
        if bb["verdict"] == "success" and ee["verdict"] != "success":
            flip = "regress"
        elif bb["verdict"] != "success" and ee["verdict"] == "success":
            flip = "fix"
        rows.append(dict(cfg=cfg, obj=k[0], prog=k[1], base_verdict=bb["verdict"], base_insns=bb["insns"],
                         base_kind=bb.get("kind", ""), base_err=(bb.get("msg") or bb["err"])[:200],
                         epass_outcome=ee["epass"] or "none", reason=norm_reason(ee["ereason"]),
                         ein=ee["ein"], eout=ee["eout"], epass_verdict=ee["verdict"], epass_insns=ee["insns"],
                         epass_kind=ee.get("kind", ""), epass_err=(ee.get("msg") or ee["err"])[:200], flip=flip))
    out = f"{OUT_MATRIX}/results/cmp_{elabel or cfg}.csv"
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return rows


def summarize(cfg, rows):
    n = len(rows)
    ok = [r for r in rows if r["base_verdict"] == "success"]
    c = collections.Counter(r["epass_outcome"] for r in rows)
    cok = collections.Counter(r["epass_outcome"] for r in ok)
    print(f"[{cfg}] programs={n} base_success={len(ok)} base_fail={n-len(ok)}")
    print("  outcome (all):", dict(c), " outcome (base-success):", dict(cok))
    fb = collections.Counter(r["reason"].split(" (")[0] for r in rows if r["epass_outcome"] == "fallback")
    print("  fallback reasons:", dict(fb.most_common()))
    print("  regressions:", sum(r["flip"] == "regress" for r in rows), " fixes:", sum(r["flip"] == "fix" for r in rows))
    comp = [r for r in ok if r["epass_outcome"] == "compiled" and r["ein"] and r["eout"]]
    if comp:
        d = [int(r["eout"]) - int(r["ein"]) for r in comp]
        rel = [int(r["eout"]) / int(r["ein"]) for r in comp if int(r["ein"]) > 0]
        print(f"  compiled={len(comp)} insn delta: median={statistics.median(d)} mean={statistics.mean(d):.2f} "
              f"shrunk={sum(x<0 for x in d)} same={sum(x==0 for x in d)} grew={sum(x>0 for x in d)} "
              f"total_in={sum(int(r['ein']) for r in comp)} total_out={sum(int(r['eout']) for r in comp)}")
        vi = [(int(r["base_insns"]), int(r["epass_insns"])) for r in comp
              if r["epass_verdict"] == "success" and r["base_insns"] and r["epass_insns"] and int(r["base_insns"]) > 0]
        if vi:
            rr = sorted(b and e / b for b, e in vi)
            q = lambda p: rr[min(len(rr) - 1, int(p * len(rr)))]
            print(f"  verifier insns processed epass/base (n={len(vi)}): p10={q(.1):.2f} p50={q(.5):.2f} p90={q(.9):.2f} "
                  f"max={rr[-1]:.2f} sum_base={sum(b for b,_ in vi)} sum_epass={sum(e for _,e in vi)} "
                  f"lower={sum(e<b for b,e in vi)} equal={sum(e==b for b,e in vi)} higher={sum(e>b for b,e in vi)}")


if __name__ == "__main__":
    # usage: epass_cmp.py <tree> <epass-run-label> [<base-label> <base-raw-dir>]
    tree, elabel = sys.argv[1], sys.argv[2]
    blabel = sys.argv[3] if len(sys.argv) > 3 else None
    braw = sys.argv[4] if len(sys.argv) > 4 else None
    rows = compare(tree, elabel, blabel, braw)
    if rows:
        summarize(elabel, rows)
