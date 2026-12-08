#!/bin/sh
# Deliberately wrong records (o/w*.o) against the stock load of the same program; libbpf's messages kept.
cd "$(dirname "$0")"
echo mode=optin > /proc/sys/kernel/bpf_epass_policy 2>/dev/null
mkdir -p out
for o in o/w*.o; do
    n=$(basename $o .o)
    case $n in w9*) base=o/bcf001.o; p=cil_to_netdev;; *) base=o/mapping.o; p=p1;; esac
    echo "STOCK $n $(./hpload-stock -E -X $base $p | head -1)" >> out/wrong.txt
    echo "WITH $n $(./hpload -E -X $o $p | head -1)" >> out/wrong.txt
    echo "MSG $n $(./hpload -E -v $o $p 2>&1 | grep -E 'hint|epass.hints' | tr '\n' ' ')" >> out/wrong.txt
done
cat out/wrong.txt | cut -c1-250
