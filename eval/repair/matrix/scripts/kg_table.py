#!/usr/bin/env python3
"""Known-good table: ePass pipeline on the reference build (clang-21 -O2 -mcpu=v4), 6.12.120 against an optional run on 7.2.8.
usage: kg_table.py <my cmp csv> [out.md]"""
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

import csv, sys, statistics, collections
mine = sys.argv[1]
out = sys.argv[2] if len(sys.argv) > 2 else "/dev/stdout"
# Optional comparison columns for a run on the newer kernel (7.2.8): the per-program comparison CSV of that run
# (same format as <my cmp csv>) and its known-good list. Without them only the 6.12.120 columns are written.
N = _os.environ.get("EVAL_NEWER_KG_CMP")
D_KG = _os.environ.get("EVAL_NEWER_KG_LIST")
Q_KG = _os.path.join(MATRIX_DIR, "results", "known_good.txt")
qkg = {l.strip() for l in open(Q_KG) if l.strip()}
dkg = {l.strip() for l in open(D_KG) if l.strip()} if D_KG else set()
both = dkg & qkg

def load(p):
    return {(r["obj"], r["prog"]): r for r in csv.DictReader(open(p))}
m, n = load(mine), (load(N) if N else {})

def stats(rows, label):
    ok = [r for r in rows if r["base_verdict"] == "success"]
    comp = [r for r in ok if r["epass_outcome"] == "compiled"]
    fb = [r for r in ok if r["epass_outcome"] == "fallback"]
    reg = [r for r in rows if r["flip"] == "regress"]
    fbr = collections.Counter(r["reason"].split(":")[0].split(" (")[0] if r["reason"] else "?" for r in fb)
    ein = sum(int(r["ein"]) for r in comp if r["ein"] and r["eout"])
    eout = sum(int(r["eout"]) for r in comp if r["ein"] and r["eout"])
    vi = [(int(r["base_insns"]), int(r["epass_insns"])) for r in comp
          if r["epass_verdict"] == "success" and r["base_insns"] and r["epass_insns"] and int(r["base_insns"]) > 0]
    rr = sorted(e / b for b, e in vi)
    q = lambda p: rr[min(len(rr) - 1, int(p * len(rr)))] if rr else float("nan")
    return dict(label=label, programs=len(rows), control_ok=len(ok), compiled=len(comp), fallback=len(fb),
                fb_reasons=dict(fbr), regress=len(reg), reg_names=[f"{r['obj']}/{r['prog']}" for r in reg],
                ein=ein, eout=eout, dpct=100.0 * (eout - ein) / max(1, ein),
                vi_n=len(vi), vi_med=statistics.median(rr) if rr else float("nan"), vi_p90=q(0.9), vi_max=rr[-1] if rr else float("nan"),
                vi_sum=sum(e for _, e in vi) / max(1, sum(b for b, _ in vi)))

sets = [("6.12.120, all known-good (this run)", [r for k, r in m.items() if f"{k[0]}/{k[1]}" in qkg])]
if n:
    sets += [
        ("7.2.8, all known-good", list(n.values())),
        ("6.12.120, programs known-good on both", [r for k, r in m.items() if f"{k[0]}/{k[1]}" in both]),
        ("7.2.8, programs known-good on both", [r for k, r in n.items() if f"{k[0]}/{k[1]}" in both]),
    ]
res = [stats(rows, label) for label, rows in sets]
L = []
L.append("| | " + " | ".join(r["label"] for r in res) + " |")
L.append("|---|" + "---|" * len(res))
def row(name, f):
    L.append(f"| {name} | " + " | ".join(f(r) for r in res) + " |")
row("programs in the run", lambda r: str(r["programs"]))
row("accepted with ePass off (control)", lambda r: str(r["control_ok"]))
row("compiled (of control-accepted)", lambda r: str(r["compiled"]))
row("fallback (of control-accepted)", lambda r: str(r["fallback"]))
row("fallback reasons", lambda r: "; ".join(f"{k}: {v}" for k, v in r["fb_reasons"].items()) or "-")
row("**regressions** (control accepts, ePass output rejected)", lambda r: f"**{r['regress']}**")
row("instructions in -> out (compiled, control-accepted)", lambda r: f"{r['ein']:,} -> {r['eout']:,} ({r['dpct']:+.1f}%)")
row("verifier insns processed, ePass/control: median / p90 / max / sum-ratio (n)",
    lambda r: f"{r['vi_med']:.2f} / {r['vi_p90']:.2f} / {r['vi_max']:.2f} / {r['vi_sum']:.3f} ({r['vi_n']})")
open(out, "w").write("\n".join(L) + "\n")
for r in res:
    if r["reg_names"]:
        print("regressions", r["label"], r["reg_names"])
