#!/bin/bash
# guest side (run as a normal user; uses sudo): tune-worker.sh <tuner-bin> <outdir> <worker k> <of N> <budget> <maxsecs> <extra args...>  -- reads sets/<outdir>.tsv in the guest work directory ($HOME/$EVAL_GUEST_DIR/cost/across) (obj, prog, ...) lines i%N==k
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/across"
bin=$1; out=$2; k=$3; N=$4; B=$5; S=$6; shift 6
extra=("$@")
mkdir -p tune/$out dumps/$out
i=0
while IFS=$'\t' read -r obj prog rest; do
  i=$((i+1)); [ $(( (i-1) % N )) -eq $k ] || continue
  lab=${obj%.bpf.o}
  f=tune/$out/${lab}__$prog.txt
  if [ -s $f ] && grep -q '^SUMMARY' $f; then continue; fi
  t0=$(date +%s%N)
  sudo nice ./bin/$bin -p $prog -b $B -s $S "${extra[@]}" --dump dumps/$out/${lab}__$prog objs/${SETDIR:-tracexec}/$obj > $f 2> tune/$out/${lab}__$prog.err
  t1=$(date +%s%N)
  echo "$lab $prog wall_ms=$(( (t1 - t0) / 1000000 )) $(grep -m1 '^SUMMARY' $f | tr '\t' ' ' | grep -o 'best_ok=[0-9]* best_processed=[^ ]*')" >> tune/$out/progress.$k.txt
done < sets/$out.tsv
echo DONE >> tune/$out/progress.$k.txt
