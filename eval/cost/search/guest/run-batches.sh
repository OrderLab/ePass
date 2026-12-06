#!/bin/bash
# Guest side (root or via sudo), one program at a time under nice. usage: run-batches.sh forget|flips|combo|entry [more batch names...]
# The batches of the search runs, with the options used for the measurements:
#   forget  forget search (budget 400, --diff = differential test run) on the complexity rows, the 32 distinct BCF bytecodes and the 100 reference programs
#   flips   branch-flip search only (budget 200, --no-forget --flips 200 --no-loops)
#   combo   forget + flips (budget 300, --flips 200)
#   entry   entry-function-only search for programs with bpf-to-bpf calls/callbacks (needs a driver that searches programs with subprograms:
#           set TUNER accordingly); with PIN the runs can be pinned to CPUs
# env: MAXSECS overrides the per-program wall cap of each batch; BUDGET overrides the forget budget.
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/search"
export SKIP_DONE=1
run=./guest/run-set.sh
for b in "$@"; do
  case $b in
  forget)
    export MAXSECS=${MAXSECS:-240}; B=${BUDGET:-400}
    bash $run cxu $B --diff
    bash $run bcf100u $B --diff
    bash $run ref100 $B --diff ;;
  flips)
    export MAXSECS=${MAXSECS:-150}
    bash $run fl_cxu 200 --no-forget --flips 200 --no-loops
    bash $run fl_bcf100u 200 --no-forget --flips 200 --no-loops --diff
    bash $run fl_ref100 200 --no-forget --flips 200 --no-loops --diff ;;
  combo)
    export MAXSECS=${MAXSECS:-200}
    bash $run combo_cxu 300 --flips 200
    bash $run combo_bcf100u 300 --flips 200 --diff
    bash $run combo_ref100 300 --flips 200 --diff ;;
  old)
    export MAXSECS=${MAXSECS:-120}
    bash $run oldu 400
    bash $run fl_oldu 200 --no-forget --flips 200 --no-loops
    bash $run combo_oldu 300 --flips 200 ;;
  entry)
    export MAXSECS=${MAXSECS:-240}
    bash $run ref100sp 400 --diff
    bash $run fl_ref100sp 200 --no-forget --flips 200 --no-loops --diff
    bash $run ref100np 400 --diff
    bash $run cxspu 400 --diff
    bash $run fl_cxspu 200 --no-forget --flips 200 --no-loops ;;
  *) echo "unknown batch $b" >&2; exit 2 ;;
  esac
done
