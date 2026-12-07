#!/usr/bin/env bash
# usage: chain.sh <guest> <set...>: run the sets one after another on one guest (one job per guest); log in $EVAL_COST_WORK/across/chain.<guest>.log
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../../env.sh"
g=$1; shift
log="${EVAL_COST_WORK:-$EVAL_RAW/cost}/across/chain.$g.log"; mkdir -p "$(dirname "$log")"
for s in "$@"; do "$here/run-set.sh" "$g" "$s"; done > "$log" 2>&1
echo "[$(date +%T)] chain $g finished: $*" >> "$log"
