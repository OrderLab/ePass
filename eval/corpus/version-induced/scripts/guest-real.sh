#!/usr/bin/env bash
# guest-real.sh <guest> start|fetch : the unmodified veristat over the real-tool objects of all 16 configurations, inside <guest>.
#   start  ship $EVAL_RAW/version-induced/stage/, veristat and the veristat driver; start guest/real-loop.sh in the background (root)
#   fetch  copy the per-configuration results to $EVAL_RAW/version-induced/<series>/ (series: 6.12, 6.6 or 7.2 by guest name)
# Run it for the two old kernels and for the newer one (guest g728), then run real_compare.py.
# BPF programs are loaded only inside the guest.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
g=${1:?usage: guest-real.sh <guest> start|fetch}; act=${2:-start}
gssh="$EVAL_ROOT/kernels/gssh"; gscp="$EVAL_ROOT/kernels/gscp"
VRUN="${EVAL_VRUN:-$EVAL_ROOT/corpus/matrix/scripts/guest/vrun.py}"
HERE="$EVAL_ROOT/corpus/version-induced"
RAW="$EVAL_RAW/version-induced"; GD="$EVAL_GUEST_DIR/version-induced"
case $g in g66*) v=6.6;; g612*) v=6.12;; g728*) v=7.2;; g618*) v=6.18;; *) echo "guest-real.sh: unknown guest '$g'" >&2; exit 2;; esac
case $act in
start)
  "$gssh" "$g" "mkdir -p ~/$GD/real"
  tar -C "$RAW/stage" -cf - . | "$gssh" "$g" "cd ~/$GD/real && tar xf -"
  "$gscp" "$g" "$VRUN" "$EVAL_VERISTAT" "$HERE/guest/real-loop.sh" ":~/$GD/"
  "$gssh" "$g" "cd ~/$GD && chmod +x $(basename "$EVAL_VERISTAT") real-loop.sh && sudo sh -c 'nohup ./real-loop.sh \$PWD $(basename "$EVAL_VERISTAT") > real.log 2>&1 &'; sleep 2; tail -2 real.log"
  ;;
fetch)
  mkdir -p "$RAW/$v"
  "$gscp" "$g" -r ":~/$GD/out/." "$RAW/$v/"
  "$gscp" "$g" ":~/$GD/real.log" "$RAW/$v/real.log"
  ;;
*) echo "guest-real.sh: unknown action '$act'" >&2; exit 2 ;;
esac
