#!/bin/bash
# guest side: gbeh.sh <name> <label> stock|epass [envfile]  -> ev/<name>.txt (normalised events), ev/<name>.err
cd "$HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec"; mkdir -p ev bin/s bin/e; cp -f bin/ytrun-stock bin/s/ytrun; cp -f bin/ytrun-epass bin/e/ytrun 2>/dev/null
name=$1; lab=$2; mode=$3; env=$4
if [ "$mode" = stock ]; then
  sudo sysctl -q kernel.bpf_stats_enabled=1; sudo nice ./bin/s/ytrun -o ev/$name.txt objs/$lab/tracexec_system.bpf.o -- /bin/sh $HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec/guest/workload.sh > /dev/null 2> ev/$name.err
else
  sudo sysctl -q kernel.bpf_stats_enabled=1; sudo bash -c ". $env; exec nice ./bin/e/ytrun -o ev/$name.txt objs/$lab/tracexec_system.bpf.o -- /bin/sh $HOME/${EVAL_GUEST_DIR:-eval}/cost/tracexec/guest/workload.sh" > /dev/null 2> ev/$name.err
fi
echo "$name rc=$? $(grep -m1 "command exited" ev/$name.err | cut -c1-200) lines=$(wc -l < ev/$name.txt 2>/dev/null)"
sudo sysctl -q kernel.bpf_stats_enabled=0
