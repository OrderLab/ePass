#!/bin/sh
# In the guest: every program of jobs.txt ("KEY|ID|PROG", object o/KEY.o with the section) loaded by the search
# driver without and with the section's records and, where the program type allows a side-effect-free test run,
# run on the differential inputs (epass-tune --run-hints --diff). Out: out/diff.txt.
echo mode=optin > /proc/sys/kernel/bpf_epass_policy 2>/dev/null
echo 1 > /proc/sys/net/core/bpf_jit_enable 2>/dev/null
mkdir -p out
while IFS='|' read -r key id p; do
    echo "== $id" >> out/diff.txt
    ./epass-tune --run-hints -p "$p" --diff "o/$key.o" >> out/diff.txt 2>&1
done < jobs.txt
true
