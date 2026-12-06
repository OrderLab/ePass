#!/usr/bin/env bash
# For every genuine rejected program that ePass compiled but the verifier still rejects (eval_<label>.csv),
# re-run with verifier logs; write results/left_<label>.txt.   usage: left.sh <label> [popt]
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
label=$1; popt=${2:-}
mkdir -p "$OUT/results/filters"
OUT="$OUT" "$EVAL_PYTHON" -I - $label <<'PY'
import csv, os, sys, collections
label = sys.argv[1]
R = os.environ["OUT"]
rows = list(csv.DictReader(open(f"{R}/results/eval_{label}.csv")))
by = collections.defaultdict(list)
for r in rows:
    if r["genuine"] == "1" and r["outcome"] == "compiled" and r["verdict"] != "success":
        by[r["cfg"]].append(f"{r['obj']}/{r['prog']}")
for c, l in by.items():
    open(f"{R}/results/filters/left_{c}_{label}.txt", "w").write("\n".join(l) + "\n")
PY
: > "$OUT/results/left_$label.txt"
for f in $(ls "$OUT/results/filters" | sed -n "s/^left_\(.*\)_$label.txt/\1/p"); do
  extra=""; [ -n "$popt" ] && extra="--popt $popt"
  "$REPAIR/scripts/gr.sh" veristat-epass $f ${label}log_$f epass "$OUT/results/filters/left_${f}_$label.txt" --per-prog $extra >/dev/null 2>&1
  echo "=== $f" >> "$OUT/results/left_$label.txt"
  "$EVAL_PYTHON" -I "$REPAIR/scripts/leftover.py" "$OUT/results/raw/${label}log_$f.epass" >> "$OUT/results/left_$label.txt"
done
wc -l "$OUT/results/left_$label.txt"
