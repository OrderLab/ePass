#!/usr/bin/env bash
# Run things in a 6.12 guest (guest name in HINTS_GUEST, default g612b); only ~/$EVAL_GUEST_DIR/hints is used there.
#   guest.sh push FILE...     copy files to ~/$EVAL_GUEST_DIR/hints/
#   guest.sh run 'CMD'        run CMD in ~/$EVAL_GUEST_DIR/hints
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
g=${HINTS_GUEST:-g612b}
gd="$EVAL_GUEST_DIR/hints"
case "$1" in
push) shift; "$EVAL_ROOT/kernels/gscp" "$g" "$@" ":~/$gd/" ;;
run) shift; "$EVAL_ROOT/kernels/gssh" "$g" "mkdir -p ~/$gd && cd ~/$gd && $*" ;;
*) echo "usage: $0 push FILE... | run CMD" >&2; exit 2 ;;
esac
