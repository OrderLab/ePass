#!/bin/sh
# In the guest: objects without the hint section, loaded once with the stock libbpf (hpload-stock) and once
# with the repository's libbpf (hpload), alternating per program. progs.txt: "obj.o/prog" lines, objects in o/.
# Out: out/nosec.txt with "BASE id RESULT..." and "HP id RESULT..." lines.
echo mode=optin > /proc/sys/kernel/bpf_epass_policy 2>/dev/null
echo 1 > /proc/sys/net/core/bpf_jit_enable 2>/dev/null
ulimit -n 4096 2>/dev/null
mkdir -p out
for f in /sys/fs/bpf/*; do [ -f "$f" ] && rm -f "$f"; done
while read -r line; do
    [ -n "$line" ] || continue
    o=${line%%/*}; p=${line#*/}
    echo "BASE $line $(./hpload-stock ${LOPT:-} -X o/$o $p 2>/dev/null | head -1)" >> out/nosec.txt
    for f in /sys/fs/bpf/*; do [ -f "$f" ] && rm -f "$f"; done
    echo "HP $line $(./hpload ${LOPT:-} -X o/$o $p 2>/dev/null | head -1)" >> out/nosec.txt
    for f in /sys/fs/bpf/*; do [ -f "$f" ] && rm -f "$f"; done
done < progs.txt
grep -c "^HP" out/nosec.txt
dmesg | grep -v "ommand line" | grep -E "WARNING|BUG:|Oops|Call Trace|KASAN|general protection|panic" | head -40 > out/dmesg.txt
true
