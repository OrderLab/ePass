#!/usr/bin/env python3
"""Index the BPFix empirical corpus: one row per case (reads yaml with safe_load only). usage: mk_cases.py OUT.csv"""
import csv, os, sys, yaml
import os
TP = os.environ["EVAL_THIRD_PARTY"]
ROOT = f"{TP}/bpfix/bpfix-empirical/cases"
FIX = f"{TP}/bpfix-fixtures/bpfix-bench/cases"
out = sys.argv[1]
rows = []
for cid in sorted(os.listdir(ROOT)):
    d = os.path.join(ROOT, cid)
    c = yaml.safe_load(open(os.path.join(d, "case.yaml")))
    lab = c.get("label", {})
    cap = c.get("capture", {})
    rows.append(dict(
        case_id=cid,
        source=c["source"]["kind"],
        reconstruction=c.get("reproducer", {}).get("reconstruction", ""),
        label=lab.get("taxonomy_class", ""),
        error_id=lab.get("error_id", ""),
        fix_type=lab.get("fix_type", ""),
        bpfix_error=(cap.get("terminal_error") or "").replace("\n", " "),
        rejected_insn_idx=cap.get("rejected_insn_idx", ""),
        root_cause_insn_idx=lab.get("root_cause_insn_idx", ""),
        rejected_line=(lab.get("rejected_line") or "").replace("\n", " "),
        root_cause_line=(lab.get("root_cause_line") or "").replace("\n", " "),
        has_obj=os.path.exists(os.path.join(FIX, cid, "prog.o")),
        has_log=os.path.exists(os.path.join(FIX, cid, "replay-verifier.log")),
    ))
with open(out, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader(); w.writerows(rows)
from collections import Counter
print(len(rows), Counter(r["label"] for r in rows), Counter(r["source"] for r in rows))
print(Counter(r["fix_type"] for r in rows).most_common())
print(sum(r["has_obj"] for r in rows), sum(r["has_log"] for r in rows))
