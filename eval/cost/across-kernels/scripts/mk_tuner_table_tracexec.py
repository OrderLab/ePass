#!/usr/bin/env python3
"""Section A of results/tuner_618.md for the repository tree: the tracexec programs that 6.18.66 rejects and 6.12.120 accepts, after the search.

Inputs (all under $EVAL_COST_WORK/across-tracexec/):
  step1.g612a.stock.txt, step1.g618.stock.txt   the objects loaded unmodified on each kernel with the stock tracexec loader (cost/tracexec/guest/load-object.sh, ytload-stock)
  step3a.g618.txt                               the same objects through the repository's hook, default pipeline (guest/load-default-pipeline.sh)
  tune_raw/y_forget/<object>__<program>.txt     epass-tune output on 6.18.66 (guest/tune-worker.sh, forget search -b 300 -s 240) for the 64 programs of sets/lost_tracexec.tsv
Output: results/tuner_618_tracexec.md (the table that replaces section A of tuner_618.md); prints the headline numbers.
Run with python3 -I.
"""
import collections, glob, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
import importlib.util
def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m
# two modules are called parse_raw (lib/: epass-tune output, tracexec/scripts/: loader output): load both by path
parse_tune = _load("parse_tune_raw", os.path.join(HERE, "..", "..", "lib", "parse_raw.py")).parse
ytraw = _load("parse_yt_raw", os.path.join(HERE, "..", "..", "tracexec", "scripts", "parse_raw.py"))
parse_hook = _load("parse_hook", os.path.join(HERE, "..", "..", "tracexec", "scripts", "parse_hook.py"))

W = os.environ.get("EVAL_COST_WORK") or os.path.join(os.environ.get("EVAL_RAW") or sys.exit("EVAL_RAW is not set; run: . eval/env.sh"), "cost")
X = f"{W}/across-tracexec"
L = os.path.normpath(os.path.join(HERE, ".."))

def n(d, k):
    v = d.get(k, "-")
    return int(v) if re.fullmatch(r"\d+", v or "") else None
def fm(x): return "-" if x is None else f"{x:,}"

def stock(path):
    return {(r["obj"], r["prog"]): r for r in ytraw.parse(path)}

s612 = stock(f"{X}/step1.g612a.stock.txt")
s618 = stock(f"{X}/step1.g618.stock.txt")
hook = parse_hook.parse(f"{X}/step3a.g618.txt")
lost = collections.defaultdict(list)
for k in s618:
    if s618[k]["rc"] != 0 and s612[k]["rc"] == 0:
        lost[k[0]].append(k[1])

md = ["## A. Programs rejected for complexity on 6.18.66 and accepted on 6.12.120: tracexec (%d programs = %d objects x 4: sys_execve, sys_execveat, compat_sys_execve, compat_sys_execveat)\n"
      % (sum(len(v) for v in lost.values()), len(lost))]
md.append("| object | orig on 6.18 | orig on 6.12 | ePass default pipeline on 6.18 (ok/4) | ePass baseline on 6.18 | tuned on 6.18 (4 programs) | sites kept | loads (sum) | search s (sum) | insns added | result |")
md.append("|---|---|---|---|---|---|---|---|---|---|---|")
fixed = nofix = 0
fixed_range = []
for lab in sorted(lost):
    progs = sorted(lost[lab], key=["sys_execve", "sys_execveat", "compat_sys_execve", "compat_sys_execveat"].index)
    ds = []
    for p in progs:
        f = f"{X}/tune_raw/y_forget/{lab}__{p}.txt"
        ds.append((p, parse_tune(f) if os.path.exists(f) else None))
    o612 = [s612[(lab, p)]["processed"] for p in progs]
    hb = [hook.get(lab, {}).get(p) for p in progs]
    dp_ok = sum(1 for x in hb if x and x.get("rc") == 0)
    ok = [d for p, d in ds if d and d.get("best_ok") == "1"]
    if len(ok) == len(ds):
        fixed += len(ds)
        bp = [n(d, "base_processed") for p, d in ds]
        tp = [n(d, "best_processed") for p, d in ds]
        fixed_range += tp
        sites = [n(d, "best_sites") for p, d in ds]
        added = [n(d, "best_insns") - n(d, "base_insns") for p, d in ds]
        md.append(f"| {lab} | >1,000,000 (4/4 rejected) | {min(o612):,}..{max(o612):,} | {dp_ok}/4 | >= 1,000,001 (4/4 rejected, `{min(bp)}`) | **{min(tp):,}..{max(tp):,}** accepted 4/4 | {'/'.join(map(str, sites))} | "
                  f"{sum(n(d,'loads') for p,d in ds)} | {sum(n(d,'search_wall_ms') for p,d in ds)/1000:.0f} | {'/'.join(map(str, added))} | repaired |")
    else:
        nofix += len(ds)
        have = [d for p, d in ds if d]
        err = ((have[0].get("baseline_error") or "") if have else "not run")[:90]
        cnt = sum(1 for d in ok)
        md.append(f"| {lab} | >1,000,000 (4/4 rejected) | {min(o612):,}..{max(o612):,} | {dp_ok}/4 | not compiled | {('%d/4 accepted' % cnt) if cnt else '-'} | - | "
                  f"{sum(n(d,'loads') or 0 for d in have)} | {sum(n(d,'search_wall_ms') or 0 for d in have)/1000:.0f} | - | not repairable: `{err}` |")
tot = fixed + nofix
md.append(f"\n**{fixed} of {tot} programs repaired**, **{nofix} not repairable** by this pipeline.\n")
open(f"{L}/results/tuner_618_tracexec.md", "w").write("\n".join(md) + "\n")
print("\n".join(md))
print("repaired", fixed, "of", tot, "range", (min(fixed_range), max(fixed_range)) if fixed_range else None)
