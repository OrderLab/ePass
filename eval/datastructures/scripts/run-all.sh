#!/usr/bin/env bash
# One measurement round: the BPF backends (round-robin, one process, pinned vCPU), then the kernel module.
# usage: run-all.sh <round-name> [reps] [cpu]      host and guest load averages are recorded in $DS_RESULTS/round_<name>.load
# Needs the objects built by `make` (objects and driver already copied to the guest: see README.md).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
rnd=$1; reps=${2:-21}; cpu=${3:-3}
RES=${DS_RESULTS:-$EVAL_RAW/datastructures}; mkdir -p "$RES/raw"
GDIR=$EVAL_GUEST_DIR/datastructures
L=$RES/round_$rnd.load
{ echo "host-load-before: $(cat /proc/loadavg) $(date +%T)"; echo "host-runnable-cpu-share: $(ps -eo pcpu --no-headers | awk '{s+=$1} END {printf "%.0f%% of one core summed over all host processes", s}')"; } > "$L"
OBJS="obj/bench_A.bpf.o obj/bench_Ap.bpf.o obj/bench_Ad.bpf.o obj/bench_Ade.bpf.o obj/bench_B.bpf.o obj/bench_Bn.bpf.o obj/bench_C.bpf.o obj/bench_Cc.bpf.o obj/bench_D.bpf.o obj/bench_De.bpf.o obj/bench_N.bpf.o obj/bench_Bch.bpf.o obj/bench_Ach.bpf.o"
"$here/guest.sh" ssh "cd ~/$GDIR && echo guest-load-before: \$(cat /proc/loadavg) && sudo nice -n 5 ./dsbench -r $reps -c $cpu $OBJS > bpf_$rnd.jsonl 2> bpf_$rnd.err; echo guest-load-mid: \$(cat /proc/loadavg); sudo nice -n 5 taskset -c $cpu insmod e_ds_kmod.ko reps=$reps && cat /proc/e_ds_kmod > kmod_$rnd.jsonl; sudo rmmod e_ds_kmod; echo guest-load-after: \$(cat /proc/loadavg)" >> "$L"
echo "host-load-after: $(cat /proc/loadavg) $(date +%T)" >> "$L"
"$here/guest.sh" get "bpf_$rnd.jsonl" "$RES/"; "$here/guest.sh" get "kmod_$rnd.jsonl" "$RES/"; "$here/guest.sh" get "bpf_$rnd.err" "$RES/raw/"
cat "$L"
