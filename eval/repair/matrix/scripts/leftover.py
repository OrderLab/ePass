#!/usr/bin/env python3
"""Print the last verifier-error lines for programs in a faillog (compact), grouped by message.
usage: leftover.py <raw-prefix>   e.g. results/raw/c21-O0.epass.sp1log"""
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

import re, sys, collections
pref = sys.argv[1]
log = {}
key = None
hdr = re.compile(r"^PROCESSING (\S+?)/([^/,]+), DURATION US: \d+, VERDICT: (\w+), VERIFIER LOG:")
for line in open(pref + ".faillog", errors="replace"):
    line = line.rstrip("\n")
    m = hdr.match(line)
    if m:
        key = (m.group(1).split("/")[-1], m.group(2)); log[key] = []
        continue
    if line.startswith(("File ", "@@")):
        key = None
        continue
    if key:
        log[key].append(line)
INSN = re.compile(r"^(\d+): \(([0-9a-f]{2})\)")
for k, lines in sorted(log.items()):
    body = [l for l in lines if l.strip()]
    last = max((i for i, l in enumerate(body) if INSN.match(l)), default=-1)
    msg = [l for l in body[last + 1:] if not re.match(r"^(from |\d+: R|\d+: safe|processed|verification|stack depth|max_states|mark_|propag|regs=|parent|last_idx|;)", l)]
    ins = re.sub(r"\s*;.*", "", body[last]) if last >= 0 else ""
    print(f"{k[0]}/{k[1]}\n    {ins}\n    {' | '.join(msg[:2])[:200]}")
