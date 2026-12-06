#!/usr/bin/env bash
# usage: level2-log.sh <guest> <name> <set> <obj> <prog> [log-size-bytes]
# Level-2 verifier log of one program, kept in the guest as ~/$EVAL_GUEST_DIR/cost/across/l2/<name>.<guest>.log (+ .stats); analyse it with
# ../../lib/l2_analyze.py (most visited instructions, differing states), ../scripts/l2_compare.py, ../../lib/l2_why.py. Logs are hundreds of MB: not committed.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../../env.sh"
g=$1; name=$2; set=$3; obj=$4; prog=$5; sz=${6:-536870912}
gd="$EVAL_GUEST_DIR/cost/across"
"$EVAL_ROOT/kernels/gssh" "$g" "mkdir -p ~/$gd/l2 && cd ~/$gd && t0=\$(date +%s) && sudo nice -n 10 tools/veristat-stock -vl2 --log-size=$sz -f '$obj/$prog' objs/$set/$obj > l2/$name.$g.log 2> l2/$name.$g.err; echo rc=\$? wall=\$(( \$(date +%s) - t0 ))s size=\$(stat -c %s l2/$name.$g.log); tail -c 400 l2/$name.$g.log | tail -n 4"
