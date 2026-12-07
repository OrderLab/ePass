#!/bin/bash
# guest side (6.12 guest): behaviour-pair.sh <label...> : original vs repaired (popt found on 6.18) tracexec objects; events -> ev/{orig,rep}.<label>.txt, stats in .err
W="$HOME/${EVAL_GUEST_DIR:-eval}/cost/across"; cd "$W"; mkdir -p ev bin/s bin/e; cp -f bin/ytrun-stock bin/s/ytrun; cp -f bin/ytrun-epass bin/e/ytrun
sudo sysctl -q kernel.bpf_stats_enabled=1
for lab in "$@"; do
  sudo nice ./bin/s/ytrun -o ev/orig.$lab.txt objs/tx/$lab.bpf.o -- /bin/sh $W/workload.sh > /dev/null 2> ev/orig.$lab.err
  echo "orig $lab rc=$? lines=$(wc -l < ev/orig.$lab.txt 2>/dev/null) $(grep -m1 'programs loaded' ev/orig.$lab.err)"
  sudo bash -c ". env/$lab.env; exec nice ./bin/e/ytrun -o ev/rep.$lab.txt objs/tx/$lab.bpf.o -- /bin/sh $W/workload.sh" > /dev/null 2> ev/rep.$lab.err
  echo "rep  $lab rc=$? lines=$(wc -l < ev/rep.$lab.txt 2>/dev/null) $(grep -m1 'programs loaded' ev/rep.$lab.err)"
done
sudo sysctl -q kernel.bpf_stats_enabled=0
echo ALLDONE
