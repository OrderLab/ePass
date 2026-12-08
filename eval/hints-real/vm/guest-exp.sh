#!/bin/sh
# In the guest: the earlier measurement's record sets (x/KEY.o: the object with those records in its section) against
# the stock load of the original (o/KEY.o). jobs.txt: "KEY|ID|PROG". Out: out/exp.txt.
echo mode=optin > /proc/sys/kernel/bpf_epass_policy 2>/dev/null
mkdir -p out
while IFS='|' read -r key pid p; do
    echo "STOCK $pid $(./hpload-stock -E -X o/$key.o $p | head -1)" >> out/exp.txt
    echo "EXP $pid $(./hpload -E -X x/$key.o $p | head -1)" >> out/exp.txt
done < jobs.txt
true
