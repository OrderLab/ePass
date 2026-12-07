#!/usr/bin/env python3
"""Guard vs human fix on 6.12 (bug cases that load after the loop). Judgements (same kind / different, note) were made once, on the
7.2.8 run (inputs/guard_vs_human_judgements.csv) and are reused for the cases that still load; directives come from the 6.12 run.
usage: python3 -I mk_guard_vs_human.py     (run from $EVAL_RAW/bpfix/6.12; reads results/loop_outcomes.csv, ../7.2/results/loop_outcomes.csv;
writes results/guard_vs_human_6.12.{csv,md})"""
import csv, collections, os
H = {r["case_id"]: r for r in csv.DictReader(open(os.environ["EVAL_ROOT"] + "/corpus/bpfix/inputs/guard_vs_human_judgements.csv"))}
N = {r["case_id"]: r for r in csv.DictReader(open("../7.2/results/loop_outcomes.csv"))}
T = {r["case_id"]: r for r in csv.DictReader(open("results/loop_outcomes.csv"))}
rows = [r for r in T.values() if r["label"] == "source_bug" and r["outcome"].startswith("repaired")]
out = []
for r in sorted(rows, key=lambda r: r["case_id"]):
    c = r["case_id"]; h = H[c]
    out.append(dict(case_id=c, outcome=r["outcome"], human_fix_type=h["human_fix_type"], epass_directive_612=r["popt"], epass_directive_728=N[c].get("popt", ""), same_kind_as_human=h["same_kind_as_human"], insns_added=r["insns_added"], note=h["note"]))
lost = [c for c in N if N[c]["label"] == "source_bug" and N[c]["outcome"].startswith("repaired") and T[c]["outcome"] not in ("repaired_guard", "repaired_narrowed")]
with open("results/guard_vs_human_6.12.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
cnt = collections.Counter((o["human_fix_type"], o["same_kind_as_human"]) for o in out)
with open("results/guard_vs_human_6.12.md", "w") as f:
    f.write(f"Source_bug cases that load on 6.12 after pipeline + loop: {len(out)} (7.2.8: 21). Same kind of fix as the human one: {sum(o['same_kind_as_human']=='same' for o in out)}, different: {sum(o['same_kind_as_human']!='same' for o in out)}.\n")
    f.write("Repaired on 7.2.8 but not on 6.12: " + ", ".join(lost) + "\n\n")
    f.write("| human fix_type | same kind | different |\n|---|---|---|\n")
    for ft in sorted({k[0] for k in cnt}): f.write(f"| {ft} | {cnt[(ft,'same')]} | {cnt[(ft,'different')]} |\n")
    f.write("\n| case | human fix_type | directive 6.12 (7.2.8 if different) | outcome | insns added | same kind | note (judgement) |\n|---|---|---|---|---|---|---|\n")
    for o in out:
        d = f"`{o['epass_directive_612']}`" + ("" if o['epass_directive_612'] == o['epass_directive_728'] else f" (7.2.8: `{o['epass_directive_728']}`)")
        f.write(f"| {o['case_id'][-45:]} | {o['human_fix_type']} | {d} | {o['outcome'].replace('repaired_','')} | {o['insns_added']} | {o['same_kind_as_human']} | {o['note']} |\n")
print(open("results/guard_vs_human_6.12.md").read()[:1500])
ins=[int(r["insns_added"]) for r in T.values() if r.get("insns_added","")!="" and r["outcome"].startswith("repaired")]
import statistics
print("repaired (all labels) insns added: n=%d min %d median %s mean %.1f max %d" % (len(ins), min(ins), statistics.median(ins), statistics.mean(ins), max(ins)))
