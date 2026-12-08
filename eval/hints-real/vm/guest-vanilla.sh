#!/bin/sh
# On an unmodified 6.12.120 guest (as root): every program of jobs.txt loaded with the stock libbpf from the
# original object and with the repository's libbpf from the object with the section. Out: van.txt.
cd "$(dirname "$0")"
: > van.txt
while IFS='|' read -r key obj progs; do
    case "$key" in ''|'#'*) continue;; esac
    for ip in $progs; do
        id=${ip%%:*}; p=${ip#*:}
        echo "STOCK $id $(./hpload-stock -E -X "$obj" "$p" 2>/dev/null | head -1)" >> van.txt
        echo "PIPE $id $(./hpload -E -X objs/$key.o "$p" 2>/dev/null | head -1)" >> van.txt
        echo "PIPEV $id $(./hpload -E -X -v objs/$key.o "$p" 2>&1 | grep -E 'verifier hint' | tr '\n' ' ')" >> van.txt
    done
done < jobs.txt
grep -c '^PIPE ' van.txt
