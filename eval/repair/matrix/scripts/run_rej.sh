#!/usr/bin/env bash
# Run veristat-epass (ePass flavour) or the control over the compiler matrix's verifier rejections, per configuration.
# usage: run_rej.sh <flavor epass|base> <label> [popt] ; env GD, CFGS, EXTRA
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
flavor=$1; label=$2; popt=${3:-}
CFGS=${CFGS:-"c21-O0 c21-O1 c21-Os c21-Oz c21-v1 c21-v2 c19-O2 c18-O2 c17-O2 c20-O2 gcc-O1 gcc-O2 gcc-Os"}
extra="--no-pass2 ${EXTRA:-}"
mkfilters "$MATRIX/results/rejected.csv" "$OUT/results/filters"
[ -n "$popt" ] && extra="$extra --popt $popt"
for c in $CFGS; do
  [ -s "$OUT/results/filters/rej_$c.txt" ] || { echo "skip $c"; continue; }
  "$REPAIR/scripts/gr.sh" veristat-epass $c ${label}_$c $flavor "$OUT/results/filters/rej_$c.txt" $extra 2>&1 | grep -E "^pass1" | sed "s/^/$c: /"
done
