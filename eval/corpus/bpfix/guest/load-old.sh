#!/bin/bash
# Runs in the guest as root, single-threaded and niced. usage: load-old.sh <work dir> <output dir>
# Loads every object of the original evaluation programs with the stock loader (./bin/vload, libbpf of the evaluation):
#   obj/       clang-21 builds at -mcpu=v3 and v4          -> load_obj_raw.txt
#   prebuilt/  kernel-sample and bpftrace objects          -> load_prebuilt_raw.txt
#   obj_old/   clang-17 builds with the old recipe (v1)    -> load_old_raw.txt
# <work dir>/types.tsv ("<name without cpu suffix><TAB><section name>") gives the program type for objects whose section name
# modern libbpf cannot map; that is a loader issue, not a verifier verdict.
cd "${1:?usage: load-old.sh <work dir> <output dir>}" || exit 1
OUT=${2:-raw}; mkdir -p "$OUT"
run_set() { # setdir outfile
  local d=$1 out=$2
  : > "$out"
  for o in "$d"/*.o; do
    b=$(basename "$o" .o); k=${b%.v3}; k=${k%.v4}; k=${k%.c17v1}
    t=$(awk -F'\t' -v k="$k" '$1==k{print $2}' types.tsv 2>/dev/null)
    echo "##### $o ${t:+(type override $t)}" >> "$out"
    if [ -n "$t" ]; then
      nice -n 10 timeout 300 ./bin/vload -t "$t" "$o" >> "$out" 2>&1
    else
      env VLOAD_LIBBPF_WARN=1 nice -n 10 timeout 300 ./bin/vload "$o" >> "$out" 2>&1
    fi
  done
}
run_set obj "$OUT/load_obj_raw.txt"
run_set prebuilt "$OUT/load_prebuilt_raw.txt"
run_set obj_old "$OUT/load_old_raw.txt"
echo finished > "$OUT/FINISHED"
