#!/bin/bash
# guest side: runtime.sh <label> [runs]   original (stock loader) and repaired (tuned popts, hook) loaded alternately, <runs> times each (default 7);
# per run the workload of guest/workload.sh with kernel.bpf_stats_enabled=1; the STATS lines of ytrun (run_cnt, run_time_ns per program) stay in ev/rt.orig.N.err and ev/rt.rep.N.err
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec"
lab=$1; n=${2:-7}
for i in $(seq 1 $n); do
  bash guest/behaviour.sh rt.orig.$i $lab stock
  bash guest/behaviour.sh rt.rep.$i $lab epass popts/$lab.env
done
