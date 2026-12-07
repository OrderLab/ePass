#!/usr/bin/env bash
# run_difftest.sh <difftest tool> <tree> <label> <objlist-file> [extra difftest args]
# Differential test, original-versus-output style, in a guest: the original program against the ePass output
# (BPF_PROG_TEST_RUN, same inputs, maps compared). <difftest tool> is the built binary (default: $EVAL_TOOLS/bin/difftest-io).
# Runs ~/$GD/dt_<label> over the listed object names of $OBJROOT/<tree>; output $OUT/results/diff/<label>.txt
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
tool=${1:-$EVAL_TOOLS/bin/difftest-io}; tree=$2; label=$3; list=$4; shift 4 || shift $#
extra="$*"
g() { "$GSSH" "$GUEST" "$@"; }
mkdir -p "$OUT/results/diff"
D=$GD/dt_$label
g "mkdir -p ~/$D && rm -rf ~/$D/objs && mkdir -p ~/$D/objs"
"$GSCP" "$GUEST" "$tool" :~/$D/difftest
mkdir -p "$EVAL_TMP"
tmp=$EVAL_TMP/dt-$label
(cd "$OBJROOT/$tree" && while read o; do [ -e $o ] && echo $o; done < "$list") > $tmp.list
tar -C "$OBJROOT/$tree" -czf $tmp.tgz -T $tmp.list
"$GSCP" "$GUEST" $tmp.tgz :~/$D/pkg.tgz
g "cd ~/$D && tar -C objs -xzf pkg.tgz && rm pkg.tgz && chmod +x difftest && ls objs | wc -l"
g "cd ~/$D && nohup sudo sh -c 'for o in objs/*.o; do nice -n 19 timeout 300 ./difftest $extra \$o 2>&1; done > out.txt; echo done > out.done' > /dev/null 2>&1 &"
sleep 5
while ! g "test -e ~/$D/out.done" 2>/dev/null; do sleep 20; done
"$GSCP" "$GUEST" :~/$D/out.txt "$OUT/results/diff/$label.txt"
g "rm -rf ~/$D"
grep -c "^RESULT" "$OUT/results/diff/$label.txt" || true
