#!/usr/bin/env bash
# usage: run_batch.sh <batch> start|status|fetch [guest]     batch dir: $Z/work/batches/<batch>/{var/,jobs.tsv}
# start: copies var/ and jobs.tsv to the guest (~/$GD/<batch>), runs zrun.py there under nice in the background (as root, bpf needs it)
# fetch: copies <batch>.jsonl back to $Z/results/raw/<batch>.<kernel>.jsonl once finished
# Z = $EVAL_RAW/repair/linkage (work directory). A sacrificial guest is advisable: a flipped variant can make the kernel spin
# uninterruptibly (see ../README.md).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
Z="$EVAL_RAW/repair/linkage"; K="$EVAL_ROOT/kernels"; GD="$EVAL_GUEST_DIR/linkage"
b=$1; act=${2:-status}; g=${3:-${EVAL_GUEST_LINKAGE:-g612b}}; ZOPTS=${ZOPTS:-}
case $g in g66*) kv=6.6;; *) kv=6.12;; esac
mkdir -p "$Z/results/raw"
case $act in
start)
  "$K/gssh" $g "mkdir -p ~/$GD/$b && rm -rf ~/$GD/$b/var ~/$GD/$b/out.jsonl ~/$GD/$b/run.log"
  "$K/gscp" $g "$(dirname "${BASH_SOURCE[0]}")/zrun.py" :~/$GD/
  "$K/gssh" $g "test -x ~/$GD/veristat-stock" || "$K/gscp" $g "$EVAL_VERISTAT" :~/$GD/veristat-stock   # (a running veristat keeps the file busy)
  tar -C "$Z/work/batches/$b" -cf - var jobs.tsv | "$K/gssh" $g "cd ~/$GD/$b && tar xf -"
  "$K/gssh" $g "chmod +x ~/$GD/veristat-stock; cd ~/$GD/$b && sudo sh -c 'nohup python3 ../zrun.py ../veristat-stock var jobs.tsv out.jsonl $ZOPTS > run.log 2>&1 &'; sleep 1; pgrep -fa zrun.py | head -2"
  ;;
status)
  "$K/gssh" $g "cd ~/$GD/$b && tail -2 run.log; wc -l out.jsonl 2>/dev/null; pgrep -fa 'zrun.py' | head -2 || true"
  ;;
fetch)
  "$K/gscp" $g :~/$GD/$b/out.jsonl "$Z/results/raw/$b.$kv.jsonl"
  "$K/gscp" $g :~/$GD/$b/run.log "$Z/results/raw/$b.$kv.runlog"
  wc -l "$Z/results/raw/$b.$kv.jsonl"
  ;;
esac
