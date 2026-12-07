#!/usr/bin/env bash
# One pass off at a time (popt !name) over the compiler matrix's rejections. Labels abl_<pass>_<cfg>.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
for p in stack_promote zext_args frame_align ptr_bool edge_eq ext_cse ctx_cse undef_init; do
  echo "== abl $p $(date +%T)"
  "$REPAIR/scripts/run_rej.sh" epass abl_$p "!$p"
done
echo "ABL DONE $(date +%T)"
