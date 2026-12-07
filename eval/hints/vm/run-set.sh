#!/usr/bin/env bash
# run-set.sh TAG BZIMAGE NAME...  : for each NAME stage cmds/cmds-NAME.txt and boot BZIMAGE; log $HINTS_RESULTS/vm-NAME-TAG.log
# TMO (default 900) is the per-boot timeout in seconds. OBJDIR / HLOAD are passed through to stage.sh.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
HINTS_RESULTS="${HINTS_RESULTS:-$HINTS_WORK/results}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mkdir -p "$HINTS_RESULTS"
tag=$1; bz=$2; shift 2
for n in "$@"; do
  cmds=$here/cmds/cmds-$n.txt
  [ -f "$cmds" ] || cmds=$HINTS_WORK/gen/cmds/cmds-$n.txt
  "$here/stage.sh" "$n" "$cmds" >/dev/null
  BZIMAGE=$bz "$here/run-vm.sh" "$HINTS_WORK/stage/$n" "$HINTS_RESULTS/vm-$n-$tag.log" "${TMO:-900}" > /dev/null 2>&1
  want=$(grep -v -E '^(#|SEED=|SUB=|NOSUB|FORBID=|NOFORBID|$)' "$cmds" | wc -l); got=$(grep -c '^CMD' "$HINTS_RESULTS/vm-$n-$tag.log")
  [ "$want" = "$got" ] || echo "WARNING: $n ($tag): $got of $want commands logged"
  echo "== $n ($tag): $(grep -c '^RESULT' "$HINTS_RESULTS/vm-$n-$tag.log") RESULT lines; $(tail -1 "$HINTS_RESULTS/vm-$n-$tag.log")"
  rm -rf "$HINTS_WORK/stage/$n"
done
