#!/usr/bin/env python3
"""Compile every manifest entry under the given configurations.

manifest.csv columns: id,corpus,src,sha256,cflags,license  (see mk_manifest.py; paths carry
@KTREE@ @KHDR@ @INC@ @TP@ @EPASS@ placeholders that are expanded here)
  id     unique object stem (corpus__name); the object is $OBJS/<cfg>/<id>.bpf.o
  cflags space-separated corpus flags (include dirs, defines), identical
         across configurations
Writes $WORK/results/compile_<cfg>.csv (id,status,rc,seconds,err) and keeps the
compiler stderr of failures in $WORK/logs/compile/<cfg>/<id>.err.
The compile runs in the directory of the source file, as the corpora's own makefiles do.
"""
import argparse, csv, os, shlex, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import CONFIGS, D, OBJS, KTREE, KHDR, INC, TP, EPASS, compile_cmd  # noqa: E402

SUBST = [("@KTREE@", KTREE), ("@KHDR@", KHDR), ("@INC@", INC), ("@TP@", TP), ("@EPASS@", EPASS)]


def expand(s):
    for k, v in SUBST:
        s = s.replace(k, v)
    return s



def one(cfg, ent, force):
    out_dir = f"{OBJS}/{cfg}"
    out = f"{out_dir}/{ent['id']}.bpf.o"
    errf = f"{D}/logs/compile/{cfg}/{ent['id']}.err"
    if not force and os.path.exists(out):
        return ent["id"], "ok", 0, 0.0, ""
    src = expand(ent["src"])
    cmd = compile_cmd(cfg, src, out, shlex.split(expand(ent["cflags"])))
    t = time.time()
    try:
        p = subprocess.run(["nice", "-n", "10"] + cmd, cwd=os.path.dirname(src),
                           capture_output=True, text=True, timeout=600)
        rc, err = p.returncode, p.stderr
    except subprocess.TimeoutExpired:
        rc, err = -9, "TIMEOUT"
    dt = time.time() - t
    if rc != 0:
        if os.path.exists(out):
            os.unlink(out)
        os.makedirs(os.path.dirname(errf), exist_ok=True)
        with open(errf, "w") as f:
            f.write(" ".join(cmd) + "\n" + err)
        first = next((l for l in err.splitlines() if "error" in l), err.strip()[:200])
        return ent["id"], "compile_fail", rc, dt, first[:300]
    return ent["id"], "ok", 0, dt, ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default=f"{D}/results/manifest.csv")
    ap.add_argument("--configs", required=True)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--only", help="file with ids to build (one per line)")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    os.makedirs(f"{D}/results", exist_ok=True)
    ents = list(csv.DictReader(open(a.manifest)))
    if a.only:
        keep = {l.strip() for l in open(a.only) if l.strip()}
        ents = [e for e in ents if e["id"] in keep]
    for cfg in a.configs.split(","):
        assert cfg in CONFIGS, cfg
        os.makedirs(f"{OBJS}/{cfg}", exist_ok=True)
        t0 = time.time()
        with ThreadPoolExecutor(a.jobs) as ex:
            res = list(ex.map(lambda e: one(cfg, e, a.force), ents))
        res_path = f"{D}/results/compile_{cfg}.csv"
        old = {}
        if a.only and os.path.exists(res_path):
            old = {r["id"]: r for r in csv.DictReader(open(res_path))}
        for r in res:
            old[r[0]] = dict(id=r[0], status=r[1], rc=r[2], seconds=f"{r[3]:.2f}", err=r[4])
        with open(res_path, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["id", "status", "rc", "seconds", "err"])
            w.writeheader()
            for k in sorted(old):
                w.writerow(old[k])
        nok = sum(1 for r in res if r[1] == "ok")
        print(f"{cfg}: {nok}/{len(res)} compiled in {time.time()-t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
