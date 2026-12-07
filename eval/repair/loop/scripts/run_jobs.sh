#!/usr/bin/env bash
# host: run_jobs.sh NAME JOBS [PAR] -> $LOOP_WORK/raw/NAME/   (one .out/.err/.lastlog/.final.bin per job, raw/ = dumps of the originals)
# Runs every job of JOBS (written by mk_jobs.py, shipped with stage/files.txt) with the repair driver under test ($EPASS_LOAD) in the guest
# $GUEST (default: the 6.12.120 guest; GUEST=<6.6 guest> for the 6.6.163 runs of the original programs). run_before_after.sh runs two builds
# of the driver on the same jobs; this runs one.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../matrix/scripts/common.sh"
LOOP="$EVAL_ROOT/repair/loop"
LOOP_WORK="$EVAL_RAW/repair/loop"
name=$1; jobs=$2; par=${3:-3}
GD=$GD/loop_jobs/$name
g() { "$GSSH" "$GUEST" "$@"; }
[ -x "$EPASS_LOAD" ] || { echo "run_jobs.sh: $EPASS_LOAD not found (build the repair driver, see env.sh)" >&2; exit 2; }
g "mkdir -p ~/$GD/bin ~/$GD/objs ~/$GD/out/raw && rm -rf ~/$GD/out/* ~/$GD/out/ALLDONE; mkdir -p ~/$GD/out/raw"
"$GSCP" "$GUEST" "$EPASS_LOAD" :~/$GD/bin/epass-load; "$GSCP" "$GUEST" "$LOOP/guest/job.sh" :~/$GD/bin/
mkdir -p "$EVAL_TMP"; tmp=$(mktemp -d "$EVAL_TMP/jobs.XXXXXX")
# the objects (and range tables) the jobs name
awk '{print $2}' "$jobs" | sort -u > "$tmp/rels"; grep -o 'objs/ranges/[0-9]*\.txt' "$jobs" | sed 's#^objs/##' | sort -u >> "$tmp/rels"
while IFS=$'\t' read -r h r; do grep -qx "$r" "$tmp/rels" && { mkdir -p "$tmp/objs/$(dirname "$r")"; cp "$h" "$tmp/objs/$r"; }; done < "$LOOP_WORK/stage/files.txt"
tar -C "$tmp/objs" -czf "$tmp/objs.tgz" .; "$GSCP" "$GUEST" "$tmp/objs.tgz" :~/$GD/objs.tgz; "$GSCP" "$GUEST" "$jobs" :~/$GD/jobs.txt
g "cd ~/$GD && tar -xzf objs.tgz -C objs && chmod +x bin/* && rm objs.tgz"
g "cd ~/$GD && nohup sh -c 'cat jobs.txt | xargs -P $par -L 1 ./bin/job.sh; echo done > out/ALLDONE' > /dev/null 2>&1 &"
sleep 10
while ! g "test -e ~/$GD/out/ALLDONE" 2>/dev/null; do sleep 20; done
mkdir -p "$LOOP_WORK/raw/$name"
g "cd ~/$GD && tar -czf - out" | tar -C "$LOOP_WORK/raw/$name" -xzf - --strip-components=1
rm -rf "$tmp"; ls "$LOOP_WORK/raw/$name" | grep -c '\.out$'
