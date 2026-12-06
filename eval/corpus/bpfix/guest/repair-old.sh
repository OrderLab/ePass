#!/bin/bash
# Runs in the guest as root. usage: repair-old.sh <work dir> <output dir>
# For every "<object> <program>" in valid_rejected.lst: (a) the stock loader, (b) the default pipeline alone (loader built against
# the repository's libbpf), (c) pipeline + repair loop. Tools in <work dir>/bin: vload-stock, vload-epass, epass-load.
cd "${1:?usage: repair-old.sh <work dir> <output dir>}" || exit 1
OUT=${2:-rep}; rm -rf "$OUT"; mkdir -p "$OUT"
while read -r o p; do
  c=$(basename "$o" .o)
  env VLOAD_LIBBPF_WARN=1 nice -n 10 timeout 300 ./bin/vload-stock -l 1 "$o" "$p" > "$OUT/$c.$p.stock.out" 2> "$OUT/$c.$p.stock.err"
  env LIBBPF_ENABLE_EPASS=1 VLOAD_EPASS_TRACE=1 VLOAD_LIBBPF_WARN=1 nice -n 10 timeout 300 ./bin/vload-epass -l 1 "$o" "$p" > "$OUT/$c.$p.pipe.out" 2> "$OUT/$c.$p.pipe.err"
  nice -n 10 timeout 900 ./bin/epass-load -p "$p" -v --tsv --log "$OUT/$c.$p.loop.lastlog" "$o" > "$OUT/$c.$p.loop.out" 2> "$OUT/$c.$p.loop.err"
done < valid_rejected.lst
echo finished > "$OUT/FINISHED"
