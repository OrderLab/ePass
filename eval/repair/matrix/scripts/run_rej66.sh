#!/usr/bin/env bash
# Linux 6.6.163, counts only: run the loader over the compiler matrix's 6.6 rejections.
# usage: run_rej66.sh <flavor epass|base> <label> [popt]
# The 6.6 object trees and rejection table are those of the 6.6 matrix run (see corpus/matrix): $OBJROOT66, $MATRIX66/rejected.csv.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
mkfilters "$MATRIX66/rejected.csv" "$OUT/results/filters66"
flavor=$1; label=$2; popt=${3:-}
CFGS=${CFGS:-"c21-O0h c21-O1 c21-Os c21-Oz c21-v1 c21-v2 c19-O2 c18-O2 c17-O2 gcc-O1 gcc-O2 gcc-Os"}
extra="--no-pass2"; [ -n "$popt" ] && extra="$extra --popt $popt"
for c in $CFGS; do
  [ -s "$OUT/results/filters66/rej_$c.txt" ] || { echo "skip $c"; continue; }
  GUEST=$GUEST66 OBJROOT=$OBJROOT66 "$REPAIR/scripts/gr.sh" veristat-epass $c ${label}_$c $flavor "$OUT/results/filters66/rej_$c.txt" $extra 2>&1 | grep -E "^pass1" | sed "s/^/$c: /"
done
