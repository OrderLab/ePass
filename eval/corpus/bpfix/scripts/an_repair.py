#!/usr/bin/env python3
"""Parse epass-load outputs (TSV + round lines) of one run directory and join with the stock verdicts.
usage: an_repair.py RUNDIR OUT.csv"""
import sys, re, csv, os, glob
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import errclass as E
run, out = sys.argv[1], sys.argv[2]
stock = {r["case_id"]: r for r in csv.DictReader(open(os.environ.get("STOCK", "results/stock_verdicts.csv")))}
rows = []
for cid, st in sorted(stock.items()):
    f = f"{run}/{cid}.out"
    if not os.path.exists(f):
        continue
    txt = open(f).read()
    err = open(f"{run}/{cid}.err").read() if os.path.exists(f"{run}/{cid}.err") else ""
    tsv = None
    for ln in txt.splitlines():
        if ln.startswith("TSV\t"):
            tsv = ln.split("\t")
    rounds = re.findall(r"^round\s+(\d+): (\S+)\s+insns=(\d+)\s+verifier_us=(\S+)\s+compile_us=(\d+)\s+(.*)$", txt, re.M)
    errs = re.findall(r"^\s+errno=(\d+) insn (\S+) \(original (\S+)\) `(.*?)` -- (?:Some\()?(\w+)(?: \{[^}]*\})?\)?: (.*)$", txt, re.M)
    r0msg = errs[0][5] if errs else ""
    r0 = rounds[0][1] if rounds else "-"
    d = dict(case_id=cid, label=st["label"], fix_type=st["fix_type"], source=st["source"], prog=st["prog"])
    if tsv is None:
        d.update(status="ERROR", gave_up=(txt + err).strip().splitlines()[-1][:200] if (txt + err).strip() else "no output")
        rows.append(d); continue
    # TSV: name status rounds orig base final first_us final_us compile_us narrowed popt gave_up
    d.update(status=tsv[2], repair_rounds=int(tsv[3]), orig_insns=int(tsv[4]), baseline_insns=tsv[5], final_insns=tsv[6],
             compile_us=tsv[9], narrowed=tsv[10], popt=tsv[11], gave_up=tsv[12] if len(tsv) > 12 else "")
    d["round0"] = r0
    d["round0_msg"] = r0msg
    # does round-0 message agree with the stock loader's message?
    sm = [E.norm(m) for m in st["msg_now"].split(" || ")] if st["msg_now"] else []
    d["round0_agrees_stock"] = "yes" if (r0msg and E.norm(r0msg) in sm) or (r0 == "LOADED" and st["verdict"] == "ACCEPTED") else "no"
    # first failing class and failing action trace
    d["actions"] = ";".join(r[5].strip() for r in rounds[1:])
    d["error_class_first"] = errs[0][4].split("{")[0].strip() if errs else ""
    d["fail_insn_first"] = errs[0][2] if errs else ""
    d["fail_text_first"] = errs[0][3] if errs else ""
    d["fail_text_last"] = errs[-1][3] if errs else ""
    d["err_class_last"] = errs[-1][4].split("{")[0].strip() if errs else ""
    d["last_msg"] = errs[-1][5] if errs else ""
    rows.append(d)
keys = ["case_id","label","fix_type","source","prog","status","repair_rounds","orig_insns","baseline_insns","final_insns","narrowed","popt","actions","gave_up","round0","round0_agrees_stock","round0_msg","error_class_first","fail_insn_first","fail_text_first","err_class_last","fail_text_last","last_msg","compile_us"]
with open(out, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore"); w.writeheader(); w.writerows(rows)
import collections
c = collections.Counter(r["status"] for r in rows)
print(run, len(rows), dict(c), "round0 disagree:", sum(1 for r in rows if r.get("round0_agrees_stock") == "no"))
