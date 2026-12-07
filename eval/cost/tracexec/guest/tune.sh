#!/bin/bash
# guest side: gtune.sh <outdir> <budget> <maxsecs> <extra epass-tune args...> -- label...   (all 4 big programs of each object, one after the other, nice)
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec"
out=$1; B=$2; S=$3; shift 3
extra=(); while [ "$1" != "--" ]; do extra+=("$1"); shift; done; shift
mkdir -p tune/$out dumps/$out
for lab in "$@"; do
  for p in sys_execve sys_execveat compat_sys_execve compat_sys_execveat; do
    # resume: skip a program whose search already finished (its output has a SUMMARY line)
    if [ -s tune/$out/${lab}__$p.txt ] && grep -q '^SUMMARY' tune/$out/${lab}__$p.txt; then continue; fi
    t0=$(date +%s%N)
    sudo nice ./bin/epass-tune -p $p -b $B -s $S ${GOPT_ARGS-} "${extra[@]}" --dump dumps/$out/${lab}__$p objs/$lab/tracexec_system.bpf.o > tune/$out/${lab}__$p.txt 2> tune/$out/${lab}__$p.err
    t1=$(date +%s%N)
    echo "$lab $p wall_ms=$(( (t1 - t0) / 1000000 )) $(grep -m1 '^SUMMARY' tune/$out/${lab}__$p.txt | tr '\t' ' ' | grep -o 'best_ok=[0-9]* best_processed=[^ ]*')" >> tune/$out/progress.txt
  done
done
echo DONE >> tune/$out/progress.txt
