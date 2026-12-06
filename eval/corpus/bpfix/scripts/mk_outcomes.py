#!/usr/bin/env python3
"""Join stock verdicts, repair-loop run and section info into results/outcomes.csv; build the label tables.
usage: mk_outcomes.py RUN_CSV(results/repair_raw.csv, from an_repair.py) OUT_PREFIX (e.g. results/loop -> results/loop_{outcomes.csv,by_label.md,reasons.md})"""
import csv, sys, re, collections, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import errclass as E
run_csv, outp = sys.argv[1], sys.argv[2]
stock = {r["case_id"]: r for r in csv.DictReader(open(os.environ.get("STOCK", "results/stock_verdicts.csv")))}
rep = {r["case_id"]: r for r in csv.DictReader(open(run_csv))}
cases = {r["case_id"]: r for r in csv.DictReader(open("results/cases.csv"))}
text, sec = {}, {}
for ln in open("results/sections.tsv"):
    c, s, n = ln.rstrip("\n").split("\t")
    if s == ".text": text[c] = int(n)
    else: sec[c] = s

def bucket(r, st):
    """primary reason a rejected case stayed rejected (priority order)."""
    gu = r["gave_up"]; m0 = r.get("round0_msg", "") or st["msg_now"].split(" || ")[-1]
    both = gu + " " + m0
    if r["case_id"] in sub:
        return "bpf-to-bpf calls / callbacks (object has subprograms)"
    if "loop_counter" in gu and "no stack space" in gu:
        return "complexity limit (1M insns) and loop_counter needs 8 free stack bytes"
    if "Pkt;" in gu or "invalid access to packet" in m0 or "pkt pointer" in both or "pkt_end" in both or "packet" in m0:
        return "packet access / packet-pointer arithmetic"
    if re.search(r"pointer type confusion|invalid mem access 'scalar'|prohibited|same insn cannot be used|pointer arithmetic on Fp|makes (fp|pkt) pointer", both):
        return "pointer misuse (scalar/ctx/fp pointer deref or arithmetic the verifier prohibits)"
    if "register read before write" in gu or "!read_ok" in m0:
        return "uninitialised register read (R# !read_ok)"
    if "helper argument type error" in gu or re.search(r"type=\w+ expected=|memory, len pair", m0):
        return "helper argument type error (R# type=... expected=...)"
    if "stack" in both or "misaligned" in both:
        return "stack access (outside frame / misaligned / variable offset / frame limit)"
    if "access is outside the object even with a zero offset" in gu:
        return "access outside the object even at zero offset (real OOB)"
    if re.search(r"dynptr|irq|iter_num|iterator|kfunc|kernel function|Possibly NULL pointer passed|rcu pointer|referenced|trusted|kptr|bpf_throw|reference leak|Unreleased reference|BPF_EXIT instruction|function calls are not allowed|prog BTF|sleepable|must be a known constant|must be a rcu|must point to scalar|or_null'", both):
        return "kfunc / dynptr / iterator / irq / reference-lifecycle rules"
    if "clamp did not satisfy" in gu:
        return "range guard inserted but verifier still rejects (non-relational / path-sensitive)"
    if "no register state" in gu or "cannot derive a size bound" in gu:
        return "planner could not obtain register state / size bound"
    if "invalid context access" in gu or "bpf_context access" in m0 or "access beyond struct" in m0:
        return "context / sock-field access"
    if "round budget" in gu:
        return "round budget exhausted"
    if "ePass failed open" in gu or "ePass:" in gu:
        return "ePass cannot process the program (lift/compile error)"
    if re.search(r"cannot use helper|helper access to the packet|only read from bpf_array|unknown opcode", m0):
        return "program type / helper availability (environment)"
    return "other: " + (gu or m0)[:60]

sub = {c for c, n in text.items() if n > 0}
rows = []
for cid in sorted(stock):
    st = stock[cid]; ca = cases[cid]
    d = dict(case_id=cid, label=st["label"], fix_type=st["fix_type"], source=st["source"], section=sec.get(cid, ""),
             prog=st["prog"], stock_verdict=st["verdict"], stock_msg=st["msg_now"].split(" || ")[-1][:160],
             bpfix_error=st["bpfix_error"][:160], stock_vs_bpfix=st["match"], has_subprogs=cid in sub)
    r = rep.get(cid)
    if st["verdict"] != "REJECTED" or r is None:
        d["outcome"] = {"ACCEPTED": "accepted_stock", "NOT_LOADABLE": "not_loadable"}.get(st["verdict"], st["verdict"])
        rows.append(d); continue
    d.update(rounds=r["repair_rounds"], orig_insns=r["orig_insns"], baseline_insns=r["baseline_insns"], final_insns=r["final_insns"],
             popt=r["popt"], actions=r["actions"], first_err_class=r["error_class_first"], fail_text=r["fail_text_first"][:80],
             gave_up=r["gave_up"][:160], round0_agrees=r["round0_agrees_stock"])
    if r["status"] == "LOADED" and r["repair_rounds"] == "0":
        d["outcome"] = "driver_artefact_loaded"        # epass-load loaded the original (stock loader rejected it)
        d["reason"] = bucket(r, st); d["rung"] = ""
    elif r["status"] == "LOADED":
        popt = r["popt"]
        if r["narrowed"] == "true": rung = "narrowed"
        elif "clamp" in popt or "loop_counter" in popt: rung = "guard"
        elif "remat" in popt: rung = "exact"
        elif popt == "": rung = "pipeline"
        else: rung = "?"
        d["outcome"] = "repaired_" + rung; d["rung"] = rung
        d["insns_added"] = int(r["final_insns"]) - int(r["orig_insns"])
        d["insns_vs_baseline"] = (int(r["final_insns"]) - int(r["baseline_insns"])) if r["baseline_insns"] not in ("-", "") else ""
        d["reason"] = ""
    else:
        d["outcome"] = "not_repaired"; d["rung"] = ""; d["reason"] = bucket(r, st)
    rows.append(d)
keys = ["case_id","label","fix_type","source","section","prog","stock_verdict","stock_msg","bpfix_error","stock_vs_bpfix","has_subprogs","outcome","rung","rounds","orig_insns","baseline_insns","final_insns","insns_added","insns_vs_baseline","popt","actions","first_err_class","fail_text","reason","gave_up","round0_agrees"]
with open(outp + "_outcomes.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore"); w.writeheader(); w.writerows(rows)

labels = ["lowering_artifact", "verifier_false_positive", "verifier_limit", "source_bug", "environment_or_configuration"]
cols = ["accepted_stock", "not_loadable", "driver_artefact_loaded", "repaired_pipeline", "repaired_exact", "repaired_guard", "repaired_narrowed", "not_repaired"]
tab = collections.defaultdict(collections.Counter)
for d in rows: tab[d["label"]][d["outcome"]] += 1
with open(outp + "_by_label.md", "w") as f:
    f.write("| label | cases | accepted by this kernel | not loadable (non-verifier) | rejected by verifier | repaired by the default pipeline (no directive) | repaired exact (remat) | repaired with guard | repaired narrowed | loaded only by driver artefact | not repaired |\n|---|---|---|---|---|---|---|---|---|---|---|\n")
    tot = collections.Counter()
    def line(name, t):
        rej = sum(t[c] for c in cols[2:])
        return f"| {name} | {sum(t[c] for c in cols)} | {t['accepted_stock']} | {t['not_loadable']} | {rej} | {t['repaired_pipeline']} | {t['repaired_exact']} | {t['repaired_guard']} | {t['repaired_narrowed']} | {t['driver_artefact_loaded']} | {t['not_repaired']} |\n"
    for l in labels:
        f.write(line(l, tab[l])); tot.update(tab[l])
    f.write(line("**all**", tot))
    pos = collections.Counter()
    for l in labels[:3]: pos.update(tab[l])
    f.write(line("*positive group (lowering + false positive + limit)*", pos))
print(open(outp + "_by_label.md").read())
rc = collections.Counter(d["reason"] for d in rows if d["outcome"] in ("not_repaired", "driver_artefact_loaded"))
with open(outp + "_reasons.md", "w") as f:
    f.write("| rank | reason (primary) | cases |\n|---|---|---|\n")
    for i, (k, v) in enumerate(rc.most_common(), 1): f.write(f"| {i} | {k} | {v} |\n")
print(open(outp + "_reasons.md").read())
