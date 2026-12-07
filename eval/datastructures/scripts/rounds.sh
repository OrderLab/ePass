#!/usr/bin/env bash
# Several measurement rounds spread over time: rounds.sh <first> <last> <gap-seconds>
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
RES=${DS_RESULTS:-$EVAL_RAW/datastructures}; mkdir -p "$RES/raw"
for i in $(seq "$1" "$2"); do
  "$here/run-all.sh" "r$i" 21 3 > "$RES/raw/run_all_r$i.log" 2>&1
  echo "r$i done $(date +%T)" >> "$RES/raw/rounds.log"
  [ "$i" -lt "$2" ] && sleep "$3"
done
