#!/usr/bin/env python3
"""Build results/matrix.csv (one row per known-good program x config) and
results/matrix_summary.csv from the stock-veristat runs, funcs.csv and the
compile CSVs.

status: ok | reject (kernel verifier rejected) | loaderr (libbpf-level failure,
        no verifier verdict) | compile_fail (no object) | missing (object built
        but program absent)
changed: bytecode of the program entry function or of the shared .text
        subprograms differs from the reference build
"""
import csv, os, re, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_runs as P
from configs import MAIN_ORDER, D

R = f"{D}/results"


def insn_kind(fi):
    m = P.INSN_RE.match(fi or "")
    if not m:
        return ""
    op = int(m.group(2), 16)
    if op == 0x85:
        mm = re.search(r"call (\S+?)(#\d+)?$", m.group(3).strip())
        return "call:" + (mm.group(1) if mm else "?")
    if op == 0x18:
        return "ld_imm64"
    return {0: "ld", 1: "ldx", 2: "st", 3: "stx", 4: "alu32", 5: "jmp", 6: "jmp32", 7: "alu64"}[op & 7] + (
        ":exit" if op == 0x95 else "")


def norm_msg(m):
    m = P.norm(m)
    m = re.sub(r"\bfp-?N\b", "fp", m)
    return m[:160]


def load_funcs():
    ent, text = {}, collections.defaultdict(list)
    for r in csv.DictReader(open(f"{R}/funcs.csv")):
        ent[(r["cfg"], r["obj"], r["func"])] = (r["section"], int(r["insns"]), r["sha1"])
        if r["section"] == ".text":
            text[(r["cfg"], r["obj"])].append((r["func"], r["sha1"]))
    th = {k: hash(tuple(sorted(v))) for k, v in text.items()}
    return ent, th


def load_openfail(cfg):
    out, cur = {}, None
    p = f"{R}/raw/{cfg}.stock.openfail"
    if os.path.exists(p):
        for l in open(p, errors="replace"):
            l = l.rstrip("\n")
            if l.startswith("@@O "):
                cur = l[4:]
                out[cur] = []
            elif cur and l:
                out[cur].append(l)
    return {k: " | ".join(v)[:300] for k, v in out.items()}


def main():
    good = [l.strip().split("/", 1) for l in open(f"{R}/known_good_stock.txt") if l.strip()]
    ent, th = load_funcs()
    ref = {}
    for r in csv.DictReader(open(f"{R}/raw/ref.stock.all.csv")):
        ref[(r["file_name"], r["prog_name"])] = r
    comp = {}
    for cfg in MAIN_ORDER:
        comp[cfg] = {r["id"] + ".bpf.o": r for r in csv.DictReader(open(f"{R}/compile_{cfg}.csv"))}
    rows = []
    for cfg in MAIN_ORDER:
        run = P.load_run(cfg, "stock") if cfg != "ref" else None
        ofail = load_openfail(cfg) if cfg != "ref" else {}
        for obj, prog in good:
            r0 = ref[(obj, prog)]
            base = dict(cfg=cfg, obj=obj, prog=prog, corpus=obj.split("__")[0], prog_type=r0["prog_type"],
                        ref_insns=r0["total_insns"], ref_size=r0["prog_size"])
            if cfg == "ref":
                rows.append({**base, "status": "ok", "kind": "", "changed": 0, "insns": r0["total_insns"],
                             "size": r0["prog_size"], "err_class": "", "msg_norm": "", "fail_kind": "",
                             "fail_insn": "", "msg": ""})
                continue
            c = comp[cfg].get(obj)
            if c is None or c["status"] != "ok":
                rows.append({**base, "status": "compile_fail", "kind": "", "changed": "", "insns": "",
                             "size": "", "err_class": "", "msg_norm": "", "fail_kind": "", "fail_insn": "",
                             "msg": (c or {}).get("err", "")[:200]})
                continue
            e_ref = ent.get(("ref", obj, prog))
            e_cfg = ent.get((cfg, obj, prog))
            changed = 1
            if e_ref and e_cfg and e_ref[2] == e_cfg[2] and th.get(("ref", obj)) == th.get((cfg, obj)):
                changed = 0
            v = run.get((obj, prog)) if run else None
            if v is None and ofail.get(obj):
                rows.append({**base, "status": "objerr", "kind": "open", "changed": changed, "insns": "",
                             "size": "", "err_class": "", "msg_norm": "", "fail_kind": "", "fail_insn": "",
                             "msg": ofail[obj]})
                continue
            if v is None:
                rows.append({**base, "status": "missing", "kind": "", "changed": changed, "insns": "",
                             "size": "", "err_class": "", "msg_norm": "", "fail_kind": "", "fail_insn": "",
                             "msg": ""})
                continue
            if v["verdict"] == "success":
                rows.append({**base, "status": "ok", "kind": "", "changed": changed, "insns": v["insns"],
                             "size": v["size"], "err_class": "", "msg_norm": "", "fail_kind": "",
                             "fail_insn": "", "msg": ""})
                continue
            kind = v.get("kind", "load")
            rows.append({**base, "status": "reject" if kind == "verifier" else "loaderr", "kind": kind,
                         "changed": changed, "insns": v["insns"], "size": v["size"],
                         "err_class": v["err_class"], "msg_norm": norm_msg(v.get("msg", "")) if kind == "verifier" else "",
                         "fail_kind": insn_kind(v.get("fail_insn", "")), "fail_insn": v.get("fail_insn", ""),
                         "msg": (v.get("msg") or v["err"])[:300]})
    cols = list(rows[0].keys())
    with open(f"{R}/matrix.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    # summary
    summ = []
    for cfg in MAIN_ORDER:
        rr = [r for r in rows if r["cfg"] == cfg]
        c = collections.Counter(r["status"] for r in rr)
        ch = [r for r in rr if r["changed"] == 1]
        rej = [r for r in rr if r["status"] == "reject"]
        rejch = [r for r in rej if r["changed"] == 1]
        summ.append(dict(cfg=cfg, known_good=len(rr), compile_fail=c["compile_fail"], missing=c["missing"],
                         evaluated=len(rr) - c["compile_fail"] - c["missing"] - c["objerr"],
                         changed=len(ch) if cfg != "ref" else "", ok=c["ok"], reject=c["reject"],
                         loaderr=c["loaderr"], objerr=c["objerr"], reject_objs=len({r["obj"] for r in rej}),
                         reject_pct_of_changed=("%.1f" % (100 * len(rejch) / len(ch)) if ch else ""),
                         reject_unchanged=len(rej) - len(rejch)))
    with open(f"{R}/matrix_summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summ[0].keys()))
        w.writeheader()
        w.writerows(summ)
    for s in summ:
        print(s)


if __name__ == "__main__":
    main()
