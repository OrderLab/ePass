#!/usr/bin/env python3
"""Step 3 (global -> static) batch builder.
Selection: every program rejected on 6.12 (baseline_612.csv, cls verifier) whose message is at a call to a global function
(Caller passes invalid args into func#N), inside a global function (log shows 'Validating X()'), or a lock/preempt-held call to a global function.
Variants per program: 'involved' (the function named by the log -> static), 'all' (every global function the program reaches -> static),
and each reachable global function alone (programs with <= 8 reachable global functions)."""
import csv, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zlib_z as Zl


def involved(rec, glist):
    names = []
    blob = rec.get("key", []) + rec.get("tail", [])
    for l in blob:
        m = re.match(r"Caller passes invalid args into func#\d+ \('(.*)'\)", l)
        if m:
            names.append(m.group(1))
    if not names:
        v = [re.match(r"Validating (.*)\(\) func#", l).group(1) for l in blob if l.startswith("Validating ")]
        if v:
            names.append(v[-1])
    return [n for n in dict.fromkeys(names) if n in glist]


def main():
    batch = sys.argv[1]
    B = Zl.Z + "/work/batches/" + batch
    os.makedirs(B + "/var", exist_ok=True)
    base = {(r["set"], r["obj"], r["prog"]): r for r in csv.DictReader(open(Zl.Z + "/results/baseline_612.csv"))}
    raw = {}
    for l in open(Zl.Z + "/results/raw/baseline.6.12.jsonl"):
        r = json.loads(l)
        raw[r["job"]] = r
    jobs, meta, skipped = [], [], []
    n = 0
    for key, r in base.items():
        if r["cls"] != "verifier" or r["loc"] not in ("global_callsite", "in_global", "global_lock"):
            continue
        glist = [x for x in r["global_names"].split(";") if x]
        if not glist:
            continue
        n += 1
        rec = raw[r["job"]]
        inv = involved(rec, glist)
        variants = []
        if inv:
            variants.append(("involved", inv))
        variants.append(("all", glist))
        if len(glist) <= 8 and len(glist) > 1:
            for g in glist:
                if inv != [g]:
                    variants.append(("single", [g]))
        seen = set()
        for mode, fl in variants:
            k = (mode, tuple(sorted(fl)))
            if (tuple(sorted(fl))) in seen:
                continue
            seen.add(tuple(sorted(fl)))
            v = Zl.make_variant(B + "/var", key[0], key[1], slist=fl)
            nn, wk = Zl.call_work(B + "/var", v, key[2])
            if wk > Zl.WORK_LIMIT:
                skipped.append((key[0], key[1], key[2], mode, ";".join(fl), v, nn, wk))
                continue
            jid = "g%05d" % len(jobs)
            jobs.append((v, key[2], jid))
            meta.append((jid, key[0], key[1], key[2], mode, ";".join(fl), v, r["insns"], r["job"]))
    with open(B + "/jobs.tsv", "w") as f:
        for j in jobs:
            f.write("\t".join(j) + "\n")
    with open(B + "/jobs_meta.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["job", "set", "obj", "prog", "mode", "funcs", "variant", "base_insns", "base_job"])
        w.writerows(meta)
    with open(B + "/skipped.csv", "w", newline="") as f:
        csv.writer(f).writerows([("set", "obj", "prog", "mode", "funcs", "variant", "call_tree_nodes", "insns_scanned")] + skipped)
    print(n, "programs,", len(jobs), "jobs,", len(set(j[0] for j in jobs)), "files")


main()
