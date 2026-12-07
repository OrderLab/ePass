#!/usr/bin/env python3
"""6.12 matrix against the 7.2.8 matrix, same (config, object, program), restricted to programs in both known-good sets.
-> $WORK/results/vs_7.2.8_by_config.md / .csv, vs_7.2.8_rows.csv (one row per 6.12 rejection with the 7.2.8 counterpart).
code_same = entry function and shared .text subprograms are bytewise identical in the 7.2.8 and 6.12 builds (so the verdict
difference is the kernel, not the source/header version).
Needs $MATRIX_REF728_RESULTS (see ref728.py)."""
import csv, collections, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ref728 as dcmp
from configs import MAIN_ORDER
Q = dcmp.Q
d = dcmp.data()
qm = {(r["cfg"], r["obj"], r["prog"]): r for r in csv.DictReader(open(f"{Q}/matrix.csv"))}
dgood = {(o, p) for (c, o, p) in d["dm"] if c == "ref"}
qgood = {(o, p) for (c, o, p) in qm if c == "ref"}
both = dgood & qgood
rc = {(r["cfg"], r["obj"], r["prog"]): r for r in csv.DictReader(open(f"{Q}/rejected.csv"))}
print(f"programs in both known-good sets: {len(both)}")
hdr = ["cfg", "both evaluated (ok/reject in both)", "6.12 reject", "7.2.8 reject", "reject in both", "6.12 only", "7.2.8 only",
       "6.12 only, identical bytecode", "7.2.8 only, identical bytecode"]
lines = ["| " + " | ".join(hdr) + " |", "|" + "---|" * len(hdr)]
csvrows = []
tot = collections.Counter()
for cfg in MAIN_ORDER:
    if cfg == "ref": continue
    c = collections.Counter()
    for (o, p) in sorted(both):
        a, b = d["dm"].get((cfg, o, p)), qm.get((cfg, o, p))
        if not a or not b: continue
        sa, sb = a["status"], b["status"]
        if sa not in ("ok", "reject") or sb not in ("ok", "reject"): continue
        c["eval"] += 1
        same = dcmp.same_code(cfg, o, p)
        if sb == "reject": c["q"] += 1
        if sa == "reject": c["d"] += 1
        if sa == "reject" and sb == "reject": c["both"] += 1
        if sb == "reject" and sa == "ok":
            c["qonly"] += 1
            if same: c["qonly_same"] += 1
        if sa == "reject" and sb == "ok":
            c["donly"] += 1
            if same: c["donly_same"] += 1
    lines.append(f"| {cfg} | {c['eval']} | {c['q']} | {c['d']} | {c['both']} | {c['qonly']} | {c['donly']} | {c['qonly_same']} | {c['donly_same']} |")
    tot.update(c)
    csvrows.append([cfg, c["eval"], c["q"], c["d"], c["both"], c["qonly"], c["donly"], c["qonly_same"], c["donly_same"]])
lines.append(f"| **all** | {tot['eval']} | {tot['q']} | {tot['d']} | {tot['both']} | {tot['qonly']} | {tot['donly']} | {tot['qonly_same']} | {tot['donly_same']} |")
open(f"{Q}/vs_7.2.8_by_config.md", "w").write("\n".join(lines) + "\n")
with open(f"{Q}/vs_7.2.8_by_config.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(hdr); w.writerows(csvrows)
print("\n".join(lines))
# per-rejection counterpart (all 6.12 rejections)
out = []
for (cfg, o, p), r in qm.items():
    if r["status"] != "reject": continue
    ds = dcmp.d_status(cfg, o, p)
    same = dcmp.same_code(cfg, o, p)
    drow = d["dm"].get((cfg, o, p))
    x = rc.get((cfg, o, p), {})
    out.append(dict(cfg=cfg, obj=o, prog=p, cluster=x.get("cluster", ""), genuine=x.get("genuine", ""), msg=r["msg"][:200],
                    status_7_2_8=ds if ds else "not-in-7.2.8-known-good", code_same={True: "same", False: "differs", None: "n/a"}[same],
                    msg_7_2_8=(drow["msg"][:200] if drow and drow["status"] != "ok" else "")))
with open(f"{Q}/vs_7.2.8_rows.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(out[0].keys())); w.writeheader(); w.writerows(out)
c = collections.Counter((o["status_7_2_8"], o["code_same"]) for o in out)
print(c)
