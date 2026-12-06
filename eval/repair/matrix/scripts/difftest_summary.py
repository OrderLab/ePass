#!/usr/bin/env python3
"""difftest_summary.py <results/diff/*.txt>: status counts, EQUAL by program type, mismatches."""
import os as _os, sys as _sys


def env(name, default=None):
    v = _os.environ.get(name) or default
    if not v:
        _sys.exit(f"{name} is not set; run: . eval/env.sh")
    return v


EVAL_ROOT = env("EVAL_ROOT")
OUT_MATRIX = _os.path.join(env("EVAL_RAW"), "repair", "matrix")      # everything this script writes (results/, results/raw/)
MATRIX_DIR = env("EVAL_MATRIX_DIR", _os.path.join(EVAL_ROOT, "corpus", "matrix"))    # known-good list, rejection table
MATRIX66_DIR = env("EVAL_MATRIX66_DIR", _os.path.join(MATRIX_DIR, "results-6.6"))

import sys, collections
for path in sys.argv[1:]:
    st = collections.Counter(); eq = collections.Counter(); runs = 0; bad = []; other = []
    objs = set()
    for line in open(path, errors="replace"):
        if not line.startswith("RESULT "):
            continue
        t = line.split()
        if len(t) < 5:
            continue
        obj, prog, typ, status = t[1], t[2], t[3], t[4]
        st[status] += 1
        if status == "EQUAL":
            eq[typ] += 1
            runs += int(t[5])
            objs.add(obj)
        elif status.startswith("MISMATCH") or status == "LOAD_B_FAIL":
            bad.append(line.strip())
    print(f"== {path}")
    print("  status:", dict(st.most_common()))
    print(f"  EQUAL programs: {sum(eq.values())} in {len(objs)} objects, {runs} equal input runs; by type: {dict(eq.most_common())}")
    for b in bad:
        print("  ", b[:230])
