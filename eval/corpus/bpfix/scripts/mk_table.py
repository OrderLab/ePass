#!/usr/bin/env python3
"""BPFix on 6.12 vs 7.2.8: stock verdicts, pipeline alone, pipeline + loop, by label.
usage: python3 -I mk_table.py [OUT.md]      (default $EVAL_ROOT/corpus/bpfix/results/table_bpfix_6.12_vs_7.2.md)
Inputs: $EVAL_RAW/bpfix/<series>/results/{stock_verdicts.csv, pipe_verdicts.csv, loop_outcomes.csv} for series 7.2 and 6.12 (run-analysis.sh)."""
import csv, collections, os, sys
RAW = os.environ["EVAL_RAW"] + "/bpfix"
N = RAW + "/7.2/results"
M = RAW + "/6.12/results"
OUT = sys.argv[1] if len(sys.argv) > 1 else os.environ["EVAL_ROOT"] + "/corpus/bpfix/results/table_bpfix_6.12_vs_7.2.md"
rd = lambda p: {r["case_id"]: r for r in csv.DictReader(open(p))}
s72, p72, l72 = rd(f"{N}/stock_verdicts.csv"), rd(f"{N}/pipe_verdicts.csv"), rd(f"{N}/loop_outcomes.csv")
s612, p612, l612 = rd(f"{M}/stock_verdicts.csv"), rd(f"{M}/pipe_verdicts.csv"), rd(f"{M}/loop_outcomes.csv")
labels = ["lowering_artifact", "verifier_false_positive", "verifier_limit", "source_bug", "environment_or_configuration"]
def row(name, ids):
    c = collections.Counter()
    out = [name, str(len(ids))]
    for k, s, p, l in (("7.2.8", s72, p72, l72), ("6.12", s612, p612, l612)):
        rej = [i for i in ids if s[i]["verdict"] == "REJECTED"]
        acc = [i for i in ids if s[i]["verdict"] == "ACCEPTED"]
        nl = [i for i in ids if s[i]["verdict"] == "NOT_LOADABLE"]
        pa = [i for i in rej if p[i]["verdict"] == "ACCEPTED"]
        o = collections.Counter(l[i]["outcome"] for i in rej)
        tot = o["repaired_pipeline"] + o["repaired_narrowed"] + o["repaired_guard"] + o["repaired_exact"]
        out.append(f"{len(acc)} / {len(rej)} / {len(nl)}")
        out.append(f"{len(pa)}")
        out.append(f"{o['repaired_pipeline']} / {o['repaired_exact']} / {o['repaired_guard']} / {o['repaired_narrowed']} = {tot}")
        out.append(f"{o['driver_artefact_loaded']}")
    return "| " + " | ".join(out) + " |"
hdr = ("| label | cases | stock 7.2.8: acc / rej / not loadable | pipeline alone 7.2.8 | loop 7.2.8: pipeline / exact / guard / narrowed = total | artefact 7.2.8 "
       "| stock 6.12: acc / rej / not loadable | pipeline alone 6.12 | loop 6.12: pipeline / exact / guard / narrowed = total | artefact 6.12 |\n|---|---|---|---|---|---|---|---|---|---|")
lines = [hdr]
for l in labels:
    lines.append(row(l, [c for c in s612 if s612[c]["label"] == l]))
lines.append(row("positive group (lowering + false pos. + limit)", [c for c in s612 if s612[c]["label"] in labels[:3]]))
lines.append(row("**all**", list(s612)))
open(OUT, "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
# stock message agreement
def agree(s):
    c = collections.Counter(r["match"] for r in s.values() if r["verdict"] == "REJECTED"); return dict(c)
print("agreement with BPFix recorded error (6.15.11): 7.2.8", agree(s72), "; 6.12", agree(s612))
# per-case differences 7.2.8 -> 6.12
print("\nper-case outcome differences (loop, N driver):")
for c in sorted(s612):
    a, b = l72[c], l612[c]
    if a["outcome"] != b["outcome"] or (a.get("popt") or "") != (b.get("popt") or ""):
        print(f"  {c} [{s612[c]['label']}] 7.2.8: {a['outcome']} {a.get('popt','')} -> 6.12: {b['outcome']} {b.get('popt','')} | {b.get('gave_up','')[:70]}")
print("\npipeline alone, differences:")
for c in sorted(s612):
    if p72[c]["verdict"] != p612[c]["verdict"]:
        print(f"  {c} [{s612[c]['label']}] 7.2.8 {p72[c]['verdict']} -> 6.12 {p612[c]['verdict']}")
