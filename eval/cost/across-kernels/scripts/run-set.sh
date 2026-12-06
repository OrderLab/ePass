#!/usr/bin/env bash
# usage: run-set.sh <guest> <set> [--no-pass2]
#   guest: g66 | g612a | g618 | g728, or a guest booted with another kernel through lib/vm-extra.sh (then set LABEL=<kernel tag>,
#          e.g. LABEL=k614, so that the output files carry the kernel and not the guest name)
#   set:   bcf | ref | cx | tracexec | o1   (object directories: see lib.py SETDIR and make-sets.sh)
# Stages the objects of the set and the loader into the guest (once), runs the stock static loader ($EVAL_VERISTAT, libbpf 1.8)
# over the set with lib/vrun.py (nice 19, one process at a time, root), and copies csv/faillog/crash/openfail/log back to
# $EVAL_COST_WORK/across/raw/<set>.<label>.*  (large; not committed).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../../env.sh"
COST_WORK="${EVAL_COST_WORK:-$EVAL_RAW/cost}"
SETS="${EVAL_COST_SETS:-$EVAL_OBJS/cost-sets}"
declare -A SETDIR=(
  [bcf]="${EVAL_BCF_OBJS:-$EVAL_OBJS/bcf}"
  [ref]="$SETS/ref"
  [cx]="$SETS/cx"
  [tracexec]="$SETS/tracexec"
  [o1]="$EVAL_OBJS/c21-O1"
)
gssh="$EVAL_ROOT/kernels/gssh"; gscp="$EVAL_ROOT/kernels/gscp"
g=$1; set=$2; shift 2; extra="$*"; lab=${LABEL:-$g}
src=${SETDIR[$set]:?unknown set $set}; n=$(ls "$src" | wc -l)
gd="$EVAL_GUEST_DIR/cost/across"                     # relative to the guest's $HOME
out="$COST_WORK/across/raw"; mkdir -p "$out"
$gssh "$g" "mkdir -p ~/$gd/tools ~/$gd/objs ~/$gd/raw"
if [ "$($gssh "$g" "ls ~/$gd/tools | tr '\n' ' '")" != "veristat-stock vrun.py " ]; then
  $gscp "$g" "$EVAL_VERISTAT" "$here/../../lib/vrun.py" ":~/$gd/tools/"
  $gssh "$g" "mv ~/$gd/tools/$(basename "$EVAL_VERISTAT") ~/$gd/tools/veristat-stock 2>/dev/null || true"
fi
have=$($gssh "$g" "ls ~/$gd/objs/$set 2>/dev/null | wc -l" || echo 0)
if [ "$have" != "$n" ]; then
  echo "[$(date +%T)] staging $set ($n objects) to $g"
  tar -C "$src" -cf - . | $gssh "$g" "rm -rf ~/$gd/objs/$set; mkdir -p ~/$gd/objs/$set && tar -C ~/$gd/objs/$set -xf -"
fi
echo "[$(date +%T)] $g: running $set"
start=$(date +%s)
$gssh "$g" "cd ~/$gd && chmod +x tools/veristat-stock && sudo nice -n 19 python3 tools/vrun.py tools/veristat-stock objs/$set raw/$set.$lab $extra > raw/$set.$lab.log 2>&1; tail -3 raw/$set.$lab.log"
echo "[$(date +%T)] $lab ($g): $set done in $(( $(date +%s) - start )) s"
for ext in csv faillog crash openfail log; do
  $gscp "$g" ":~/$gd/raw/$set.$lab.$ext" "$out/" 2>/dev/null || true
done
ls -la "$out/$set.$lab."* | tail -6
