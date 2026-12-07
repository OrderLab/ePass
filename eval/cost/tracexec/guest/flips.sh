#!/bin/bash
# guest side: gflips.sh label... : sys_execve of each object with (a) flips only, (b) forget + flips
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec"; mkdir -p tune/f dumps/f
for lab in "$@"; do
  for mode in flipsonly forget_flips; do
    extra="--flips 150"; [ $mode = flipsonly ] && extra="--no-forget --flips 150"
    t0=$(date +%s%N)
    sudo nice ./bin/epass-tune -p sys_execve -b 300 -s 240 ${GOPT_ARGS-} $extra --dump dumps/f/${lab}__$mode objs/$lab/tracexec_system.bpf.o > tune/f/${lab}__$mode.txt 2> tune/f/${lab}__$mode.err
    t1=$(date +%s%N)
    echo "$lab $mode wall_ms=$(( (t1 - t0) / 1000000 )) $(grep -m1 '^SUMMARY' tune/f/${lab}__$mode.txt | tr '\t' ' ' | grep -o 'best_ok=[0-9]* best_processed=[^ ]* best_sites=[0-9]* best_flips=[0-9]* flip_cands=[0-9]* loads=[0-9]*')" >> tune/f/progress.txt
  done
done
echo DONE >> tune/f/progress.txt
