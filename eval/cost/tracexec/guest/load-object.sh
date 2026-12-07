#!/bin/bash
# runs in the guest: [YENV="A=1 B=2"] load-object.sh <loader> <objdir-label> [extra ytload args]
# (tracexec spawn-command configuration: follow_fork=1, tracee_pid, pidns, max_num_cpus = possible cpus, cache map size)
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec"
L=$1; O=$2; shift 2
NC=$(( $(cat /sys/devices/system/cpu/possible | sed 's/.*-//') + 1 ))
mkdir -p logs/$O
sudo env ${YENV:-X=1} nice ./bin/$L -o logs/$O -S tracexec_config.max_num_cpus=$NC -S tracexec_config.follow_fork=1 -S tracexec_config.tracee_pid=4242 -S tracexec_config.tracee_pidns_inum=4026531836 -M cache=$NC "$@" objs/$O/tracexec_system.bpf.o
