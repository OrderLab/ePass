#!/usr/bin/env bash
# run-old.sh <guest> load|repair : load the original evaluation programs in a guest and fetch the raw outputs to
# $EVAL_RAW/bpfix/old/<series>/ (series 6.12, 6.6, 7.2 by guest name).
#   load    stock loader over obj/ (clang-21 v3+v4), prebuilt/ and obj_old/ (clang-17)   -> load_*_raw.txt   (guest/load-old.sh)
#   repair  stock / pipeline alone / pipeline + loop for inputs/valid_rejected.lst         -> rep/             (guest/repair-old.sh)
# Then: parse_load_output.py on each raw file and mk_old_tables.py (load), mk_old_repair.py <series> (repair).
# Objects come from build-old-programs.sh. BPF programs are loaded only inside the guest.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
g=${1:?usage: run-old.sh <guest> load|repair}; what=${2:?}
gssh="$EVAL_ROOT/kernels/gssh"; gscp="$EVAL_ROOT/kernels/gscp"
HERE="$EVAL_ROOT/corpus/bpfix"; GD="$EVAL_GUEST_DIR/old-programs"; O="$EVAL_OBJS/old-programs"
case $g in g66*) series=6.6;; g612*) series=6.12;; g728*) series=7.2;; *) echo "run-old.sh: unknown guest '$g'" >&2; exit 2;; esac
out="$EVAL_RAW/bpfix/old/$series"; mkdir -p "$out"
"$gssh" "$g" "mkdir -p ~/$GD/bin"
tar -C "$O" -cf - obj prebuilt obj_old | "$gssh" "$g" "cd ~/$GD && tar xf -"
"$gscp" "$g" "$HERE/inputs/types.tsv" "$HERE/inputs/valid_rejected.lst" "$HERE/guest/load-old.sh" "$HERE/guest/repair-old.sh" ":~/$GD/"
case $what in
  load)
    "$gscp" "$g" "$EVAL_VLOAD" ":~/$GD/bin/vload"
    "$gssh" "$g" "cd ~/$GD && chmod +x *.sh bin/* && sudo ./load-old.sh \$PWD raw"
    "$gscp" "$g" -r ":~/$GD/raw/." "$out/" ;;
  repair)
    "$gscp" "$g" "$EVAL_VLOAD" ":~/$GD/bin/vload-stock"; "$gscp" "$g" "$EPASS_VLOAD" ":~/$GD/bin/vload-epass"; "$gscp" "$g" "$EPASS_LOAD" ":~/$GD/bin/epass-load"
    "$gssh" "$g" "cd ~/$GD && chmod +x *.sh bin/* && sudo ./repair-old.sh \$PWD rep"
    "$gscp" "$g" -r ":~/$GD/rep" "$out/" ;;
  *) echo "unknown run '$what'" >&2; exit 2 ;;
esac
echo "outputs in $out"
