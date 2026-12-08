#!/bin/sh
# In the guest: the pipeline for every job of jobs.txt, one line per object:
#   KEY|OBJ|ID:PROG ID:PROG ...
# For each program: record search on the object as it is so far (records of earlier programs already in its
# section), writing the program's records into the section; then every program is loaded with the stock libbpf
# (hpload-stock) from the original object and with the repository's libbpf (hpload) from the object with the
# section. Env: BUDGET (400), SECS (240), MODE (search | all: every candidate as a record, no search).
# Output in out/: search/ID.txt|.err, load/ID.stock|.pipe|.off (LIBBPF_EPASS_HINTS=0), dump/ID.dump, objs/KEY.o
echo mode=optin > /proc/sys/kernel/bpf_epass_policy 2>/dev/null
echo 1 > /proc/sys/net/core/bpf_jit_enable 2>/dev/null
ulimit -n 4096 2>/dev/null
mkdir -p out/search out/load out/dump out/objs
B=${BUDGET:-400}; S=${SECS:-240}
while IFS='|' read -r key obj progs; do
    case "$key" in ''|'#'*) continue;; esac
    cur=/tmp/cur.o; cp "$obj" $cur
    for ip in $progs; do
        id=${ip%%:*}; p=${ip#*:}
        if [ "${MODE:-search}" = all ]; then
            ./epass-tune --records --all-candidates -p "$p" --write-hints /tmp/next.o $cur > out/search/$id.txt 2> out/search/$id.err
        else
            ./epass-tune --records -p "$p" -b $B -s $S --write-hints /tmp/next.o $cur > out/search/$id.txt 2> out/search/$id.err
        fi
        echo "SEARCH $id exit $? $(grep '^SUMMARY' out/search/$id.txt | cut -f4-12 | tr '\t' ' ')"
        [ -s /tmp/next.o ] && mv /tmp/next.o $cur
    done
    cp $cur out/objs/$key.o
    for ip in $progs; do
        id=${ip%%:*}; p=${ip#*:}
        ./hpload-stock -E -X "$obj" "$p" > out/load/$id.stock 2>&1
        ./hpload -E -X -D out/dump/$id.dump out/objs/$key.o "$p" > out/load/$id.pipe 2>&1
        LIBBPF_EPASS_HINTS=0 ./hpload -E -X out/objs/$key.o "$p" > out/load/$id.off 2>&1
        echo "LOAD $id $(cat out/load/$id.pipe | head -1 | cut -c1-200)"
    done
done < jobs.txt
dmesg | grep -v "ommand line" | grep -E "WARNING|BUG:|Oops|Call Trace|KASAN|general protection|panic|hint" | head -40 > out/dmesg.txt
true
