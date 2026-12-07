#!/bin/bash
# Guest side: level-2 verifier log (tail ring) of one program through the search driver and its summary.
# usage: level2-log.sh name obj prog which [MB]    (which = the log selector of the driver's --log2 option; obj relative to objs/)
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/search"
mkdir -p l2
name=$1; obj=$2; prog=$3; which=$4; mb=${5:-300}
nice -n 10 ${TUNER:-./bin/epass-tune} -p $prog --log2 l2/$name.log "$which" $mb objs/$obj > l2/$name.info 2>&1
python3 -I l2_analyze.py l2/$name.log --top 10 > l2/$name.summary 2>&1
tail -c 3000000 l2/$name.log > l2/$name.tail
ls -la l2/$name.log >> l2/$name.info
rm -f l2/$name.log
