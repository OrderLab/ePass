#!/usr/bin/env bash
# guest.sh ssh '<cmd>' | put <subdir> <files...> | get <path relative to the guest work dir> <local dir>
# Helper around the kernels/ wrappers for the benchmark guest. The guest is $DS_GUEST (default g612c: a quiet 6.12.120 guest,
# see kernels/README.md); files live in ~/$EVAL_GUEST_DIR/datastructures there. Use DS_GUEST=g66 for the 6.6.163 probes.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
G=${DS_GUEST:-g612c}
GDIR=$EVAL_GUEST_DIR/datastructures
case "${1:-}" in
    ssh) shift; exec "$EVAL_ROOT/kernels/gssh" "$G" "$@" ;;
    put) sub=$2; shift 2; exec "$EVAL_ROOT/kernels/gscp" "$G" "$@" ":~/$GDIR/$sub/" ;;
    get) exec "$EVAL_ROOT/kernels/gscp" "$G" -r ":~/$GDIR/$2" "$3" ;;
    *) sed -n '2,4p' "$0"; exit 2 ;;
esac
