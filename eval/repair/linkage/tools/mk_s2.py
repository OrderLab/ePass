#!/usr/bin/env python3
"""Step 2 (static -> global) batch builder.
  mk_s2.py single <batch> [--top N] [--skip M]  : for each selected program (accepted at baseline, >=1 effective static function,
                                                  most expensive first) one job per static function flipped alone.
  mk_s2.py all <batch> <single_batch_jsonl> <sel_batch>: per program, flip together all functions that individually loaded.
Writes work/batches/<batch>/{var/,jobs.tsv,jobs_meta.csv}; jobs_meta has set,obj,prog,funcs,mode,base_insns.
"""
import csv, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zlib_z as Zl
import zclass


def selected(top=None, skip=0, cx=False):
    rows = list(csv.DictReader(open(Zl.Z + "/results/baseline_612.csv")))
    if cx:   # step 2b: rejected by a complexity message and having static functions
        sel = [r for r in rows if r["loc"] == "complexity" and int(r["n_static"]) > 0]
    else:
        sel = [r for r in rows if r["cls"] == "accepted" and int(r["n_static"]) > 0]
    sel.sort(key=lambda r: -int(r["insns"]))
    sel = sel[skip:]
    return sel[:top] if top else sel


SKIPPED = []


def guarded(B, v, prog, meta_row):
    """True if the variant may be loaded; otherwise records it in SKIPPED"""
    n, wk = Zl.call_work(B + "/var", v, prog)
    if wk > Zl.WORK_LIMIT:
        SKIPPED.append(meta_row + (n, wk))
        return False
    return True


def write(B, jobs, meta):
    with open(B + "/skipped.csv", "w", newline="") as f:
        csv.writer(f).writerows([("set", "obj", "prog", "mode", "funcs", "variant", "call_tree_nodes", "insns_scanned")] + SKIPPED)
    with open(B + "/jobs.tsv", "w") as f:
        for j in jobs:
            f.write("\t".join(j) + "\n")
    with open(B + "/jobs_meta.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["job", "set", "obj", "prog", "mode", "funcs", "variant", "base_insns", "base_job"])
        w.writerows(meta)
    print(B, len(jobs), "jobs,", len(set(j[0] for j in jobs)), "files")


def main():
    mode, batch = sys.argv[1], sys.argv[2]
    B = Zl.Z + "/work/batches/" + batch
    os.makedirs(B + "/var", exist_ok=True)
    jobs, meta = [], []
    if mode == "single":
        top = int(sys.argv[sys.argv.index("--top") + 1]) if "--top" in sys.argv else None
        skip = int(sys.argv[sys.argv.index("--skip") + 1]) if "--skip" in sys.argv else 0
        for r in selected(top, skip, cx="--cx" in sys.argv):
            for f in r["static_names"].split(";"):
                v = Zl.make_variant(B + "/var", r["set"], r["obj"], glist=[f])
                if not guarded(B, v, r["prog"], (r["set"], r["obj"], r["prog"], "single", f, v)):
                    continue
                jid = "s%05d" % len(jobs)
                jobs.append((v, r["prog"], jid))
                meta.append((jid, r["set"], r["obj"], r["prog"], "single", f, v, r["insns"], r["job"]))
    elif mode == "all":
        sj = sys.argv[3]
        prev = {m["job"]: m for m in csv.DictReader(open(sys.argv[4] + "/jobs_meta.csv"))}
        ok = {}
        for line in open(sj):
            rec = json.loads(line)
            if rec["verdict"] == "success":
                m = prev[rec["job"]]
                ok.setdefault((m["set"], m["obj"], m["prog"]), []).append(m["funcs"])
        cx = "--cx" in sys.argv
        base = {(r["set"], r["obj"], r["prog"]): r for r in selected(cx=cx)}
        for key, funcs in ok.items():
            r = base[key]
            allst = r["static_names"].split(";")
            if len(funcs) < 1:
                continue
            if len(funcs) == 1 and len(allst) == 1:
                continue        # same as the single flip
            v = Zl.make_variant(B + "/var", key[0], key[1], glist=funcs)
            if not guarded(B, v, key[2], (key[0], key[1], key[2], "all_ok", ";".join(sorted(funcs)), v)):
                continue
            jid = "a%05d" % len(jobs)
            jobs.append((v, key[2], jid))
            meta.append((jid, key[0], key[1], key[2], "all_ok", ";".join(sorted(funcs)), v, r["insns"], r["job"]))
        if cx:      # also: every static function at once, whether or not it loaded alone
            for key, r in base.items():
                allst = r["static_names"].split(";")
                v = Zl.make_variant(B + "/var", key[0], key[1], glist=allst)
                if not guarded(B, v, key[2], (key[0], key[1], key[2], "all_static", ";".join(sorted(allst)), v)):
                    continue
                jid = "a%05d" % len(jobs)
                jobs.append((v, key[2], jid))
                meta.append((jid, key[0], key[1], key[2], "all_static", ";".join(sorted(allst)), v, r["insns"], r["job"]))
    write(B, jobs, meta)


main()
