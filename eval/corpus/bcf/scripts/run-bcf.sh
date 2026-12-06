#!/usr/bin/env bash
# run-bcf.sh <guest> <run> : load the BCF dataset objects in a guest and fetch the raw veristat output to $EVAL_RAW/bcf/.
# BPF programs are loaded only inside the guest, never on the host. One veristat process per chunk of objects, niced, single-threaded.
#
#   stock-all   all programs with the unmodified veristat (EVAL_VERISTAT), no second pass     -> bcf.stock.all.*   (verdicts)
#   stock-fail  the programs that failed in stock-all, one process each, verifier log tails   -> bcf.stock.*       (failure classes)
#   base        veristat built against the repository's libbpf with ePass off (EPASS_VERISTAT) -> bcf6.base.*      (control)
#   epass       the same binary with the default pipeline on (--epass)                         -> bcf6.epass.*     (ePass run)
#   ablate      the programs that load only with ePass, with undefined registers NOT defined as zero
#               (--gopt noundefzero --popt '!undef_init'; the gopt existed only in the measured build) -> bcf6_noundef.epass.*
# Order: stock-all, stock-fail, base, epass, then (after `python3 -I epass_cmp.py bcf bcf6 bcf6 "$EVAL_RAW/bcf"`) ablate.
# Option names after --gopt/--popt are those of the repository's libbpf hook; check them against $EPASS_LIBBPF_SRC.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"

guest=${1:?usage: run-bcf.sh <guest> stock-all|stock-fail|base|epass|ablate}
run=${2:?usage: run-bcf.sh <guest> stock-all|stock-fail|base|epass|ablate}
gssh="$EVAL_ROOT/kernels/gssh"; gscp="$EVAL_ROOT/kernels/gscp"
VRUN="${EVAL_VRUN:-$EVAL_ROOT/corpus/matrix/scripts/guest/vrun.py}"     # the veristat driver shared by all corpus runs
OUT="$EVAL_RAW/bcf"; GD="$EVAL_GUEST_DIR/bcf"; mkdir -p "$OUT" "$EVAL_TMP"

case $run in
  stock-all)  tool=$EVAL_VERISTAT;  prefix=bcf.stock.all;     args=(--no-pass2) ;;
  stock-fail) tool=$EVAL_VERISTAT;  prefix=bcf.stock;         args=(--per-prog --filter "res/bcf_fail.txt") ;;
  base)       tool=$EPASS_VERISTAT; prefix=bcf6.base;         args=(--no-pass2) ;;
  epass)      tool=$EPASS_VERISTAT; prefix=bcf6.epass;        args=(--no-pass2 --epass) ;;
  ablate)     tool=$EPASS_VERISTAT; prefix=bcf6_noundef.epass
              args=(--filter "res/bcf6_fix_filter.txt" --no-pass2 --epass --gopt noundefzero --popt '!undef_init') ;;
  *) echo "run-bcf.sh: unknown run '$run'" >&2; exit 2 ;;
esac

# filters derived from earlier runs (obj/prog lines, the format of veristat -f @file)
filter=""
case $run in
  stock-fail)
    filter=$EVAL_TMP/bcf_fail.txt
    "$EVAL_PYTHON" -I -c '
import csv, sys
for r in csv.DictReader(open(sys.argv[1])):
    if r["verdict"] == "failure":
        print(r["file_name"] + "/" + r["prog_name"])' "$OUT/bcf.stock.all.csv" > "$filter"; remote=res/bcf_fail.txt ;;
  ablate)
    filter=$EVAL_TMP/bcf6_fix_filter.txt
    "$EVAL_PYTHON" -I -c '
import csv, sys
for r in csv.DictReader(open(sys.argv[1])):
    if r["flip"] == "fix":
        print(r["obj"] + "/" + r["prog"])' "$EVAL_ROOT/corpus/bcf/results/cmp_bcf6.csv" > "$filter"; remote=res/bcf6_fix_filter.txt ;;
esac

# ship: objects, driver, tool, filter
"$gssh" "$guest" "mkdir -p ~/$GD/objs ~/$GD/res"
if ! "$gssh" "$guest" "[ -d ~/$GD/objs/bcf ]"; then
  tar -C "$EVAL_OBJS" -cf - bcf | "$gssh" "$guest" "cd ~/$GD/objs && tar xf -"
fi
"$gscp" "$guest" "$VRUN" "$tool" ":~/$GD/"
[ -z "$filter" ] || "$gscp" "$guest" "$filter" ":~/$GD/$remote"

# run (root: BPF; the guest's bpffs and tracefs are root-only)
"$gssh" "$guest" "cd ~/$GD && chmod +x $(basename "$tool") && sudo nice -n 19 python3 vrun.py ./$(basename "$tool") objs/bcf res/$prefix ${args[*]}"

# fetch
for s in csv trace trace2 faillog crash openfail; do
  "$gscp" "$guest" ":~/$GD/res/$prefix.$s" "$OUT/" 2>/dev/null || true
done
ls -la "$OUT/$prefix".* 
