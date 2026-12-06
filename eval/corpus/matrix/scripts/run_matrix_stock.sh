#!/usr/bin/env bash
# Stock-veristat verdict pass in the guest for every given configuration, filtered to the known-good set.
# usage: run_matrix_stock.sh <cfg>...      (MATRIX_RUN=6.12 or 6.6, GUEST as in run_guest.sh)
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
W=$EVAL_RAW/matrix/${MATRIX_RUN:-6.12}
for cfg in "$@"; do
  echo "== $cfg $(date +%T)"
  "$HERE/run_guest.sh" "$cfg" stock "$W/results/known_good.txt" --per-prog 2>&1 | grep -E "^(pass1|done|chunk)" || echo "FAILED $cfg"
done
echo "ALL DONE $(date +%T)"
