#!/usr/bin/env bash
# host: run_before_after.sh NAME JOBS [PAR]  -> $LOOP_WORK/raw/NAME/{before,after,raw}/
# Runs every job of JOBS (written by mk_jobs.py, shipped with stage/files.txt) in a 6.12.120 guest with the build of the repair
# driver before the fix ($EPASS_LOAD_BEFORE) and the fixed build ($EPASS_LOAD).
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../matrix/scripts/common.sh"
LOOP="$EVAL_ROOT/repair/loop"
LOOP_WORK="$EVAL_RAW/repair/loop"
name=$1; jobs=$2; par=${3:-3}
GD=$GD/loop_ba/$name
g() { "$GSSH" "$GUEST" "$@"; }
: "${EPASS_LOAD_BEFORE:?set EPASS_LOAD_BEFORE to the repair driver built before the directive-scope fix}"
g "mkdir -p ~/$GD/bin ~/$GD/objs ~/$GD/out/before ~/$GD/out/after ~/$GD/out/raw && rm -rf ~/$GD/out/*/* ~/$GD/out/ALLDONE"
mkdir -p "$EVAL_TMP/ba"
cp "$EPASS_LOAD_BEFORE" "$EVAL_TMP/ba/epass-load.before"; cp "$EPASS_LOAD" "$EVAL_TMP/ba/epass-load.after"
"$GSCP" "$GUEST" "$EVAL_TMP/ba/epass-load.before" "$EVAL_TMP/ba/epass-load.after" "$LOOP/guest/before_after_guest.sh" :~/$GD/bin/
tmp=$(mktemp -d "$EVAL_TMP/ba.XXXXXX")
while IFS=$'\t' read -r h r; do mkdir -p "$tmp/objs/$(dirname "$r")"; cp "$h" "$tmp/objs/$r"; done < "$LOOP_WORK/stage/files.txt"
tar -C "$tmp" -czf "$tmp/objs.tgz" objs; "$GSCP" "$GUEST" "$tmp/objs.tgz" :~/$GD/objs.tgz; "$GSCP" "$GUEST" "$jobs" :~/$GD/jobs.txt; rm -rf "$tmp"
g "cd ~/$GD && tar -xzf objs.tgz && chmod +x bin/* && rm objs.tgz"
g "cd ~/$GD && nohup sh -c 'cat jobs.txt | xargs -P $par -L 1 ./bin/before_after_guest.sh; echo done > out/ALLDONE' > /dev/null 2>&1 &"
sleep 10
while ! g "test -e ~/$GD/out/ALLDONE" 2>/dev/null; do sleep 30; done
mkdir -p "$LOOP_WORK/raw/$name"
g "cd ~/$GD && tar -czf - out" | tar -C "$LOOP_WORK/raw/$name" -xzf - --strip-components=1
ls "$LOOP_WORK/raw/$name/before" | wc -l
