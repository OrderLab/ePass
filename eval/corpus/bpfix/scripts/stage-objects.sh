#!/usr/bin/env bash
# stage-objects.sh : copy the BPFix case objects (prog.o of each case) to $EVAL_OBJS/bpfix/<case>.o. Nothing is compiled or run.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
src="$EVAL_THIRD_PARTY/bpfix-fixtures/bpfix-bench/cases"
dst="$EVAL_OBJS/bpfix"
[ -d "$src" ] || { echo "stage-objects.sh: $src is missing; run corpus/bpfix/fetch.sh first" >&2; exit 1; }
mkdir -p "$dst"
n=0
for d in "$src"/*/; do
  c=$(basename "$d")
  [ -f "$d/prog.o" ] || continue
  cp -f "$d/prog.o" "$dst/$c.o"
  n=$((n + 1))
done
echo "$n objects in $dst (expected 235)"
