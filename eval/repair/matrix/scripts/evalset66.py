#!/usr/bin/env python3
"""Join an ePass run of the compiler matrix's 6.6.163 verifier rejections with the matrix's cluster table.

usage: evalset.py <label> <cfg> [<cfg> ...]
Reads results/raw/<label>_<cfg>.epass.{csv,trace}; writes results/eval_<label>.csv with one row per
(cfg,obj,prog) rejected by the 6.6 verifier in the matrix (rejected.csv of the 6.6 run, status=reject):
  cfg,obj,prog,cause,genuine,verdict,outcome,reason,ein,eout,insns_proc,prog_size,ref_insns,ref_size,msg
outcome: compiled | fallback | none (ePass produced no outcome line: libbpf failed first)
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

import csv, os, re, sys, collections

J = OUT_MATRIX
Q = MATRIX66_DIR
RAW = f"{J}/results/raw"


def parse_trace(path):
    out, key = {}, None
    if not os.path.exists(path):
        return out
    for line in open(path, errors="replace"):
        line = line.rstrip("\n")
        if line.startswith("@@P "):
            f, p = line[4:].split("/", 1)
            key = (f, p)
            out[key] = dict(epass="", ein="", eout="", ereason="", n=0)
            continue
        if line.startswith("@@R "):
            key = None
            continue
        if key is None or not line.startswith("@@L "):
            continue
        msg = line[4:]
        rec = out[key]
        m = re.search(r"ePass (\d+) -> (\d+) instructions", msg)
        if m:
            rec["epass"], rec["ein"], rec["eout"] = "compiled", m.group(1), m.group(2)
        elif "ePass failed" in msg:
            rec["epass"] = "fallback"
            rec["ereason"] = rec["ereason"] or re.sub(r".*ePass failed \((.*)\), loading.*", r"\1", msg)
        elif "ePass rejected the program" in msg:
            rec["epass"] = "rejected"
        elif rec["epass"] == "" and msg.startswith("libbpf: Running ePass"):
            rec["epass"] = "ran"
        elif rec["epass"] == "ran" and not msg.startswith("libbpf:") and not rec["ereason"]:
            rec["ereason"] = msg.strip()[:200]
    return out


def norm_reason(r):
    r = re.sub(r"\(at \d+\)", "", r)
    r = re.sub(r"^epass: ", "", r).strip()
    return r


def load(cfg, label):
    rows = {}
    p = f"{RAW}/{label}_{cfg}.epass.csv"
    if not os.path.exists(p):
        return None
    for r in csv.DictReader(open(p)):
        rows[(r["file_name"], r["prog_name"])] = r
    return rows, parse_trace(f"{RAW}/{label}_{cfg}.epass.trace")


def main():
    label, cfgs = sys.argv[1], sys.argv[2:]
    rc = {}
    for r in csv.DictReader(open(f"{Q}/rejected.csv")):
        if r["status"] == "reject":
            rc[(r["cfg"], r["obj"], r["prog"])] = r
    out = []
    for cfg in cfgs:
        got = load(cfg, label)
        if got is None:
            print(f"missing {cfg}", file=sys.stderr)
            continue
        rows, tr = got
        for (c, o, p), r in sorted(rc.items()):
            if c != cfg:
                continue
            v = rows.get((o, p))
            t = tr.get((o, p), {})
            out.append(dict(cfg=cfg, obj=o, prog=p, cause=r["cluster"], genuine=int(r["genuine"]),
                            verdict=(v or {}).get("verdict", "missing"),
                            outcome=t.get("epass") or "none", reason=norm_reason(t.get("ereason", "")),
                            ein=t.get("ein", ""), eout=t.get("eout", ""),
                            insns_proc=(v or {}).get("total_insns", ""), prog_size=(v or {}).get("prog_size", ""),
                            ref_insns=r["ref_insns"], ref_size=r["ref_size"], msg=r["msg"][:160]))
    path = f"{J}/results/eval66_{label}.csv"
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)
    by = collections.defaultdict(collections.Counter)
    for r in out:
        key = (r["cfg"], r["cause"])
        by[key]["n"] += 1
        by[key][r["outcome"]] += 1
        if r["verdict"] == "success":
            by[key]["fixed"] += 1
    print(f"{'cfg':8} {'cl':4} {'rej':>4} {'comp':>5} {'fb':>4} {'none':>4} {'fixed':>5}")
    for (cfg, cl), c in sorted(by.items()):
        print(f"{cfg:8} {cl:4} {c['n']:4d} {c['compiled']:5d} {c['fallback']:4d} {c['none']+c['ran']:4d} {c['fixed']:5d}")
    g = [r for r in out if r["genuine"]]
    print("TOTAL", len(out), "fixed", sum(r["verdict"] == "success" for r in out),
          "| genuine", len(g), "fixed", sum(r["verdict"] == "success" for r in g))


if __name__ == "__main__":
    main()
