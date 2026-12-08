#!/bin/sh
# In the guest: the records found for one build (src/X.txt, text form of the section) put unchanged into the
# object of every other build (t/Y.o), then the four big programs loaded with the repository's libbpf.
# Out: out/transfer.txt: "STOCK Y prog RESULT..." and "XFER X Y prog RESULT...".
echo mode=optin > /proc/sys/kernel/bpf_epass_policy 2>/dev/null
mkdir -p out
P="sys_execve sys_execveat compat_sys_execve compat_sys_execveat"
for y in t/*.o; do
    yn=$(basename $y .o)
    for p in $P; do echo "STOCK $yn $p $(./hpload-stock -E $y $p | head -1)" >> out/transfer.txt; done
done
for x in src/*.txt; do
    xn=$(basename $x .txt)
    for y in t/*.o; do
        yn=$(basename $y .o)
        ./epass-tune --set-hints $x --write-hints /tmp/t.o $y > /dev/null 2>&1 || { echo "XFER $xn $yn - setfail" >> out/transfer.txt; continue; }
        for p in $P; do echo "XFER $xn $yn $p $(./hpload -E /tmp/t.o $p | head -1)" >> out/transfer.txt; done
    done
    echo "done $xn"
done
true
