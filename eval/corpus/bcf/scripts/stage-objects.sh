#!/usr/bin/env bash
# stage-objects.sh : copy the BCF dataset objects to $EVAL_OBJS/bcf/ under the names the evaluation uses (<project>__<file>).
# Nothing is compiled or executed; the objects are copied byte for byte from the fetched dataset (fetch.sh).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
src="$EVAL_THIRD_PARTY/bcf-dataset/bpf-progs"
dst="$EVAL_OBJS/bcf"
[ -d "$src" ] || { echo "stage-objects.sh: $src is missing; run corpus/bcf/fetch.sh first" >&2; exit 1; }
mkdir -p "$dst"
n=0
for d in "$src"/*/; do
  project=$(basename "$d")
  for f in "$d"*.o; do
    [ -f "$f" ] || continue
    cp -f "$f" "$dst/${project}__$(basename "$f")"
    n=$((n + 1))
  done
done
echo "$n objects in $dst"
