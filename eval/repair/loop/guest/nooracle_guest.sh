#!/bin/bash
# guest side (cwd = the run directory): run every line of dt_jobs.txt "ID TREE OBJ PROG MODE INPUTS POPT" with runprog.TREE
# (TREE = before | after: the helper built against the repair driver before / after the fix; see ../runprog/README.md)
mkdir -p out
while read -r id tree obj prog mode inp popt; do
  args=(); [ "$popt" != "-" ] && args+=(--popt "$popt"); [ "$mode" = rawtp ] && args+=(--rawtp)
  sudo nice -n 10 timeout 600 ./runprog.$tree "${args[@]}" objs/$obj $prog $inp > out/$id.txt 2>&1
  echo "rc=$?" >> out/$id.txt
done < dt_jobs.txt
echo done > out/ALLDONE
