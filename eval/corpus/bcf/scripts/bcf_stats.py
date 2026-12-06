#!/usr/bin/env python3
"""BCF dataset on the 6.12 kernel (stock veristat, libbpf 1.8, root): per-program rows -> $EVAL_BCF_OUT/bcf_programs_6.12.csv, tables on stdout,
and the comparison with a run on the newer kernel (the same script run on the newer kernel's raw output).

usage: python3 -I bcf_stats.py
env:   EVAL_RAW           raw veristat output: $EVAL_RAW/bcf/bcf.stock.all.csv (+ .faillog, .trace) from run-bcf.sh <guest> stock
       EVAL_BCF_NEWER     per-program CSV of the same dataset on the newer kernel (written by this script with BCF_LABEL=7.2 and
                          EVAL_RAW pointing to that run), default $EVAL_BCF_OUT/bcf_programs_7.2.csv
       BCF_LABEL          label of the kernel being analysed (default 6.12); output file bcf_programs_<label>.csv
       EVAL_BCF_OUT       default $EVAL_ROOT/corpus/bcf/results"""
import csv, collections, os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import parse_runs as P
from analyze import norm_msg, insn_kind
def env(name, default=None):
    v = os.environ.get(name, default)
    if not v:
        sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v
ROOT = env("EVAL_ROOT"); RAWD = env("EVAL_RAW") + "/bcf"
R = os.environ.get("EVAL_BCF_OUT") or ROOT + "/corpus/bcf/results"
LABEL = os.environ.get("BCF_LABEL", "6.12")
objs = {r["obj"]: r for r in csv.DictReader(open(f"{R}/bcf_objects.csv"))}
old = {(r["obj"], r["prog"]): r for r in csv.DictReader(open(os.environ.get("EVAL_BCF_NEWER") or f"{R}/bcf_programs_7.2.csv"))}
allrows = {(r["file_name"], r["prog_name"]): r for r in csv.DictReader(open(f"{RAWD}/bcf.stock.all.csv"))}
fail = P.load_run("bcf", "stock", RAWD)
out = []
for (o, p), r in allrows.items():
    meta = objs[o]
    row = dict(obj=o, prog=p, project=meta["project"], compiler=meta["compiler"] + meta["version"], opt=meta["opt"],
               source=meta["source"], in_accepted_index=int(meta["in_accepted_index"]), prog_type=r["prog_type"],
               verdict=r["verdict"], insns=r["total_insns"], kind="", msg_norm="", fail_kind="", msg="", err_class="")
    if r["verdict"] == "failure":
        v = fail.get((o, p))
        if v:
            row["kind"] = v.get("kind", "")
            row["msg"] = (v.get("msg") or v["err"])[:300]
            row["err_class"] = v.get("err_class", "")
            if row["kind"] == "verifier":
                row["msg_norm"] = norm_msg(v.get("msg", ""))
                row["fail_kind"] = insn_kind(v.get("fail_insn", ""))
    out.append(row)
with open(f"{R}/bcf_programs_{LABEL}.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
    w.writeheader(); w.writerows(out)
cur = {(r["obj"], r["prog"]): r for r in out}

def status(r):
    if r["verdict"] == "success": return "accepted"
    return "rejected" if r["kind"] == "verifier" else "not loadable"

def cls(r):
    if r["verdict"] == "success": return "accepted"
    if r["kind"] != "verifier":
        m = re.sub(r"'[^']*'", "'X'", r["msg"])[:90]
        return "load error: " + (m or "(no message)")
    return (r["fail_kind"].split(":")[0] + " " + r["msg_norm"].split(" | ")[0])[:100]

tot = collections.Counter(status(r) for r in out)
print(f"== {LABEL} verdicts:", dict(tot), "total", len(out))
tot0 = collections.Counter(status(r) for r in old.values())
print("== newer-kernel (7.2.8) verdicts:", dict(tot0))
def tab(keyf, title):
    print(f"\n== {title}")
    c = collections.defaultdict(collections.Counter)
    for r in out: c[keyf(r)][status(r)] += 1
    for k in sorted(c):
        t = sum(c[k].values())
        print(f"  {str(k):28s} programs={t:5d} accepted={c[k]['accepted']:5d} rejected={c[k]['rejected']:5d} not_loadable={c[k]['not loadable']:4d}")
tab(lambda r: r["project"], "by project"); tab(lambda r: r["compiler"], "by compiler"); tab(lambda r: r["opt"][:3] or "?", "by opt level")
print("\n== error classes of the 6.12 rejections (programs)")
c = collections.Counter(cls(r) for r in out if r["verdict"] != "success")
for m, n in c.most_common(40): print(f"  {n:5d} {m}")
print("\n== transitions 7.2.8 -> 6.12 (programs)")
tr = collections.Counter((status(old[k]), status(cur[k])) for k in cur)
for k, n in sorted(tr.items()): print(f"  {k[0]:13s} -> {k[1]:13s} {n}")
print("\n== accepted on 7.2.8, not accepted on 6.12: by 6.12 error class")
for m, n in collections.Counter(cls(cur[k]) for k in cur if old[k]["verdict"] == "success" and cur[k]["verdict"] != "success").most_common(): print(f"  {n:5d} {m}")
print("\n== rejected on 7.2.8, accepted on 6.12: by 7.2.8 error class")
def cls_old(r):
    if r["verdict"] == "success": return "accepted"
    if r["kind"] != "verifier": return "load error"
    return (r["fail_kind"].split(":")[0] + " " + r["msg_norm"].split(" | ")[0])[:100]
for m, n in collections.Counter(cls_old(old[k]) for k in cur if old[k]["verdict"] != "success" and cur[k]["verdict"] == "success").most_common(): print(f"  {n:5d} {m}")
print("\n== rejected/not loadable on both: class changed? (7.2.8 class -> 6.12 class)")
ch = collections.Counter((cls_old(old[k]), cls(cur[k])) for k in cur if old[k]["verdict"] != "success" and cur[k]["verdict"] != "success")
same = sum(n for (a, b), n in ch.items() if a == b)
print(f"  same class: {same}; different: {sum(ch.values()) - same}")
for (a, b), n in ch.most_common(25):
    if a != b: print(f"  {n:5d} {a}  ->  {b}")
# insns processed on accepted-both
both = [(int(old[k]["insns"]), int(cur[k]["insns"])) for k in cur if old[k]["verdict"] == "success" and cur[k]["verdict"] == "success"]
import statistics
eq = sum(a == b for a, b in both)
rr = sorted(b / a for a, b in both if a)
q = lambda p: rr[min(len(rr) - 1, int(p * len(rr)))]
print(f"\n== accepted on both: {len(both)}; identical insns processed {eq}; 6.12/7.2.8 ratio p10={q(.1):.3f} p50={q(.5):.3f} p90={q(.9):.3f} max={rr[-1]:.2f} min={rr[0]:.2f}")
# source-variant agreement
src = collections.defaultdict(list)
for r in out: src[(r["project"], r["source"].replace(".o", ""), r["prog"])].append(r["verdict"] == "success")
agree = collections.Counter("all_ok" if all(v) else "none_ok" if not any(v) else "mixed" for v in src.values())
print("\n== (source, program) groups across compiler/opt variants:", dict(agree), "groups", len(src))
