#!/usr/bin/env bash
# Run every program of the given objects in a guest running the stock 6.12.120 kernel (HINTS_GUEST, default g612b),
# single-threaded under nice; save the RESULT lines and the verifier logs locally.
#   run-stock.sh l1 l3 l4 ...        (objects without .o)
# Before the first run: guest.sh push "$HINTS_WORK/bin/hload" "$HINTS_WORK"/progs/out/*.o
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
HINTS_RESULTS="${HINTS_RESULTS:-$HINTS_WORK/results}"
G="$(dirname "${BASH_SOURCE[0]}")/guest.sh"
mkdir -p "$HINTS_RESULTS/stock-logs"
for o in "$@"; do
  "$G" run "rm -rf logs-$o; sudo nice -n 10 ./hload -l 4 -o logs-$o $o.o" \
      > "$HINTS_RESULTS/stock-$o.txt" 2> "$HINTS_RESULTS/stock-$o.err" || true
  mkdir -p "$HINTS_RESULTS/stock-logs/$o"
  "$G" run "sudo tar -C logs-$o -cf - ." | tar -C "$HINTS_RESULTS/stock-logs/$o" -xf -
  echo "== $o: $(grep -c ^RESULT "$HINTS_RESULTS/stock-$o.txt") results"
done
