#!/bin/bash
# Guest side. Single-threaded under nice: run-set.sh SET BUDGET [epass-tune args...]
# Reads sets/SET.tsv (id, set, obj, prog, ptype, insns, note, [refobj]); runs the search driver on objs/<obj> and writes
# raw/SET/<id>.txt|.err, dumps/SET/<id>.*; progress in raw/SET.progress.
# env: MAXSECS (wall cap per program, default 240), SKIP_DONE=1 (skip finished ids),
#      TUNER (search driver in the guest, default ./bin/epass-tune), PIN (command prefix to pin the search, e.g. 'taskset -c 0,2,3')
# Work directory: $HOME/$EVAL_GUEST_DIR/cost/search (bin/, sets/, objs/ are copied there by ../stage-to-guest.sh).
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/search"
set=$1; budget=$2; shift 2
tuner=${TUNER:-./bin/epass-tune}
mkdir -p raw/$set dumps/$set
while IFS=$'\t' read -r id st obj prog ptype dinsns note refobj; do
  [ -n "$SKIP_DONE" ] && [ -s raw/$set/$id.txt ] && continue
  ro=""; [ -n "$refobj" ] && ro="--ref-obj objs/$refobj"
  t0=$(date +%s.%N)
  $PIN nice -n 10 $tuner -p "$prog" -b $budget -s ${MAXSECS:-240} --dump dumps/$set/$id $ro "$@" objs/$obj > raw/$set/$id.txt 2> raw/$set/$id.err
  rc=$?
  t1=$(date +%s.%N)
  echo "WALL_S $(awk "BEGIN{print $t1-$t0}")" >> raw/$set/$id.txt
  echo "$id rc=$rc $(grep -c '^TRIAL' raw/$set/$id.txt)" >> raw/$set.progress
done < sets/$set.tsv
echo done >> raw/$set.progress
