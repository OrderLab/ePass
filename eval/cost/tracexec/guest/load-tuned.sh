#!/bin/bash
# guest side: load-tuned.sh <loader> <label> <envfile> [more args]  (hook env sourced as root; spawn-command rodata like load-object.sh)
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec"
L=$1; O=$2; E=$3; shift 3
NC=$(( $(cat /sys/devices/system/cpu/possible | sed 's/.*-//') + 1 ))
mkdir -p logs/$O.x
sudo bash -c ". $E; exec nice ./bin/$L -o logs/$O.x -S tracexec_config.max_num_cpus=$NC -S tracexec_config.follow_fork=1 -S tracexec_config.tracee_pid=4242 -S tracexec_config.tracee_pidns_inum=4026531836 -M cache=$NC $* objs/$O/tracexec_system.bpf.o"
