#!/usr/bin/env python3
"""Parse the loader outputs of a run directory (t_stock/*.out or t_pipe/*.out: vload on the guest kernel) + results/cases.csv -> <OUT>.csv and summary.
usage: an_verdicts.py BASEDIR RUNDIR OUT   (e.g. an_verdicts.py . t_stock results/stock_verdicts)"""
import sys, glob, re, csv, collections, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
import errclass as E

BASE = sys.argv[1] if len(sys.argv) > 1 else "."
T1 = sys.argv[2] if len(sys.argv) > 2 else "t_stock"
OUT = sys.argv[3] if len(sys.argv) > 3 else "results/stock_verdicts"
cases = {r["case_id"]: r for r in csv.DictReader(open(f"{BASE}/results/cases.csv"))}

INSN_RE = re.compile(r"^\d+: \([0-9a-f]{2}\)")
SKIP = re.compile(r"^(\d+: R\d+|from \d+ to \d+|; |\d+: safe|frame\d+:|mark_precise|propagating|last_idx|parent |regs=)")

def messages(lines):
    """Message lines after the last instruction line, stats removed."""
    last = -1
    for i, ln in enumerate(lines):
        if INSN_RE.match(ln):
            last = i
    msgs = []
    # verdict printed on the same line as a conditional branch
    if last >= 0:
        m = re.search(r"(BPF program is too large\. Processed \d+ insn)", lines[last])
        if m:
            msgs.append(m.group(1))
    for ln in lines[last + 1:]:
        s = ln.rstrip()
        if not s.strip() or SKIP.match(s):
            continue
        if E.STAT.match(s) and not s.startswith("BPF program is too large"):
            continue
        msgs.append(s)
    return msgs, (lines[last] if last >= 0 else "")

def parse_out(path):
    s = open(path).read()
    res = []
    for blk in re.split(r"(?m)^(?=RESULT )", s):
        m = re.match(r"RESULT (\S+) (\S+) (\S+)(?: errno=(\d+) insns=(-?\d+) vtime_us=(-?\d+) wall_us=(-?\d+) processed=(-?\d+))?", blk)
        if not m:
            continue
        body = blk.split("BEGIN LOG\n", 1)[-1].split("END LOG")[0] if "BEGIN LOG" in blk else ""
        lines = body.splitlines()
        msgs, lastinsn = messages(lines)
        res.append(dict(prog=m.group(2), status=m.group(3), errno=int(m.group(4) or 0), insns=int(m.group(5) or -1),
                        vtime=int(m.group(6) or -1), processed=int(m.group(8) or -1), msgs=msgs, lastinsn=lastinsn,
                        has_log=bool(lines)))
    return res

def stderr_reason(path):
    try:
        ls = [l.strip() for l in open(path) if l.startswith("libbpf:")]
    except FileNotFoundError:
        return ""
    # first line that explains
    for l in ls:
        if "failed to find kernel BTF" in l or "failed to create" in l or "extern" in l or "unsupported" in l or "not found" in l:
            return l
    return ls[0] if ls else ""

rows = []
for cid in sorted(cases):
    c = cases[cid]
    progs = parse_out(f"{T1}/{cid}.out")
    if not progs:
        rows.append(dict(case_id=cid, verdict="NOT_LOADABLE", reason="no RESULT line"))
        continue
    rej = [p for p in progs if p["status"] == "FAIL" and p["has_log"] and p["processed"] >= 0]
    nolog = [p for p in progs if p["status"] != "OK" and not (p["status"] == "FAIL" and p["has_log"] and p["processed"] >= 0)]
    if rej:
        p = rej[0]; verdict = "REJECTED"
    elif nolog:
        p = nolog[0]; verdict = "NOT_LOADABLE"
    else:
        p = progs[0]; verdict = "ACCEPTED"
    msgs = p["msgs"] if verdict == "REJECTED" else []
    bf = c["bpfix_error"]
    nbf = E.norm(bf)
    exact = any(E.norm(m) == nbf for m in msgs)
    cls_now = [E.err_class(m) for m in msgs]
    cls_bf = E.err_class(bf)
    if verdict != "REJECTED":
        match = "-"
    elif exact:
        match = "exact"
    elif cls_bf in cls_now:
        match = "class"
    elif {cls_bf} & {"pkt_bounds", "range"} and set(cls_now) & {"pkt_bounds", "range"}:
        match = "class"   # 7.x reports packet range errors as 'min value is outside of the allowed memory range'
    else:
        match = "different"
    rows.append(dict(case_id=cid, label=c["label"], fix_type=c["fix_type"], source=c["source"], nprogs=len(progs),
                     prog=p["prog"], verdict=verdict, errno=p["errno"], processed=p["processed"], insns=p["insns"],
                     msg_now=" || ".join(msgs)[:300], bpfix_error=bf[:200], match=match,
                     class_now=cls_now[-1] if cls_now else "", class_bpfix=cls_bf,
                     reason=(stderr_reason(f"{T1}/{cid}.err") if verdict == "NOT_LOADABLE" else "")))
keys = ["case_id","label","fix_type","source","nprogs","prog","verdict","errno","processed","insns","match","class_now","class_bpfix","msg_now","bpfix_error","reason"]
with open(OUT + ".csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore"); w.writeheader(); w.writerows(rows)

labels = ["source_bug", "lowering_artifact", "verifier_false_positive", "verifier_limit", "environment_or_configuration"]
tab = collections.defaultdict(collections.Counter)
for r in rows:
    tab[r["label"]][r["verdict"]] += 1
    if r["verdict"] == "REJECTED":
        tab[r["label"]]["m_" + r["match"]] += 1
with open(OUT + "_summary.md", "w") as f:
    f.write("| label | cases | accepted on this kernel | rejected by verifier | not loadable (non-verifier) | rejected: msg exact | rejected: same class | rejected: different class |\n|---|---|---|---|---|---|---|---|\n")
    tot = collections.Counter()
    for l in labels:
        t = tab[l]; n = sum(t[k] for k in ("ACCEPTED", "REJECTED", "NOT_LOADABLE"))
        f.write(f"| {l} | {n} | {t['ACCEPTED']} | {t['REJECTED']} | {t['NOT_LOADABLE']} | {t['m_exact']} | {t['m_class']} | {t['m_different']} |\n")
        tot.update(t)
    n = sum(tot[k] for k in ("ACCEPTED", "REJECTED", "NOT_LOADABLE"))
    f.write(f"| **all** | {n} | {tot['ACCEPTED']} | {tot['REJECTED']} | {tot['NOT_LOADABLE']} | {tot['m_exact']} | {tot['m_class']} | {tot['m_different']} |\n")
print(open(OUT + "_summary.md").read())
