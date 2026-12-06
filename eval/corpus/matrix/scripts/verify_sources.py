#!/usr/bin/env python3
"""Check that the sources found on this machine are the ones the manifest was made from.

usage: python3 -I verify_sources.py [--manifest FILE]     (default: the manifest next to the committed results of the run:
                                                            results/manifest.csv for 6.12, results-6.6/manifest.csv for 6.6)
Expands the placeholders of the manifest (see mk_manifest.py), compares the sha256 of every source file and prints one line per
corpus: files, missing, differing. Exit status 1 if a third-party or kernel-selftest source is missing or differs. The repository's
own test programs (corpora epbt and eptp) are only reported: they change with the repository.
"""
import argparse, csv, hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from configs import RUN, KTREE, KHDR, INC, TP, EPASS  # noqa: E402

SUBST = [("@KTREE@", KTREE), ("@KHDR@", KHDR), ("@INC@", INC), ("@TP@", TP), ("@EPASS@", EPASS)]
here = os.path.dirname(os.path.abspath(__file__))
default = os.path.join(here, "..", "results" if RUN == "6.12" else f"results-{RUN}", "manifest.csv")
ap = argparse.ArgumentParser()
ap.add_argument("--manifest", default=default)
a = ap.parse_args()


def expand(s):
    for k, v in SUBST:
        s = s.replace(k, v)
    return s


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


stat = {}
for r in csv.DictReader(open(a.manifest)):
    c = stat.setdefault(r["corpus"], dict(files=0, missing=0, differ=0))
    c["files"] += 1
    p = expand(r["src"])
    if not os.path.exists(p):
        c["missing"] += 1
    elif sha256(p) != r["sha256"]:
        c["differ"] += 1
bad = 0
for corpus, c in sorted(stat.items()):
    own = corpus in ("epbt", "eptp")
    flag = "" if not (c["missing"] or c["differ"]) else (" (repository test programs: informational)" if own else "  <-- MISMATCH")
    if flag.endswith("MISMATCH"):
        bad += 1
    print(f"{corpus:9s} files={c['files']:5d} missing={c['missing']:4d} differ={c['differ']:4d}{flag}")
sys.exit(1 if bad else 0)
