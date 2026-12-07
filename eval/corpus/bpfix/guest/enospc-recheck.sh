#!/bin/bash
# Runs in the guest as root: re-run the loads whose level-1 verifier log overflowed the 64 MB buffer (-ENOSPC) at log level 0.
# usage: enospc-recheck.sh <work dir>   (output on stdout; save it as $EVAL_RAW/bpfix/old/<series>/enospc_recheck.txt)
cd "${1:?usage: enospc-recheck.sh <work dir>}" || exit 1
for o in obj/custom__loop1.v3.o obj/custom__loop1.v4.o obj/evaluation__counter_loop1.v3.o obj/evaluation__counter_loop1.v4.o obj_old/custom__loop1.c17v1.o obj_old/evaluation__counter_loop1.c17v1.o; do
  echo "##### $o (level 0)"
  nice -n 10 timeout 300 ./bin/vload -l 0 "$o" 2>&1
done
