#!/usr/bin/env bash
# Run the log-driven repair loop ($EPASS_LOAD) on the instances of a list ("cfg obj prog" per line) in a guest.
# usage: run_loop.sh <name> <list> [parallel]   -> $OUT/results/raw/loop_<name>/ (one .out/.err/.lastlog per instance)
# env: EPASS_LOAD selects the build of the repair driver (run once with a build that has a fix and once without to compare).
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../matrix/scripts/common.sh"
LOOP="$EVAL_ROOT/repair/loop"
name=$1; list=$2; par=${3:-3}
GD=$GD/loop_$name
g() { "$GSSH" "$GUEST" "$@"; }
[ -x "$EPASS_LOAD" ] || { echo "run_loop.sh: $EPASS_LOAD not found (build the repair driver, see env.sh)" >&2; exit 2; }
g "mkdir -p ~/$GD/bin ~/$GD/objs ~/$GD/out && rm -rf ~/$GD/out/* ~/$GD/objs/*"
"$GSCP" "$GUEST" "$EPASS_LOAD" :~/$GD/bin/epass-load
"$GSCP" "$GUEST" "$LOOP/guest/loop_worker.sh" :~/$GD/bin/
mkdir -p "$EVAL_TMP"
tmp=$EVAL_TMP/loop-$name; cut -d' ' -f1,2 "$list" | sort -u | awk '{print $1"/"$2}' > $tmp.objs
tar -C "$OBJROOT" -czf $tmp.tgz -T $tmp.objs
"$GSCP" "$GUEST" $tmp.tgz :~/$GD/objs.tgz
awk '{id=$1"__"$2"__"$3; gsub(/[^A-Za-z0-9_.-]/,"_",id); print id, $1, $2, $3}' "$list" > $tmp.jobs
"$GSCP" "$GUEST" $tmp.jobs :~/$GD/jobs.txt
g "cd ~/$GD && tar -xzf objs.tgz -C objs && chmod +x bin/*"
g "cd ~/$GD && nohup sh -c 'cat jobs.txt | xargs -P $par -L 1 ./bin/loop_worker.sh; echo done > out/ALLDONE' > /dev/null 2>&1 &"
sleep 5
while true; do
  if g "test -e ~/$GD/out/ALLDONE" 2>/dev/null; then break; fi
  sleep 15
done
g "cd ~/$GD && tar -czf out.tgz out"
mkdir -p "$OUT/results/raw/loop_$name"
"$GSCP" "$GUEST" :~/$GD/out.tgz $tmp-out.tgz
tar -C "$OUT/results/raw/loop_$name" -xzf $tmp-out.tgz --strip-components=1
g "cd ~/$GD && rm -rf objs out out.tgz objs.tgz"
ls "$OUT/results/raw/loop_$name" | wc -l
