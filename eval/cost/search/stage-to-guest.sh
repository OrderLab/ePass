#!/usr/bin/env bash
# usage: stage-to-guest.sh <guest> <set>...
# Copy what the search batches need into the guest work directory ~/$EVAL_GUEST_DIR/cost/search: the search driver ($EPASS_TUNE, as
# bin/epass-tune), the guest scripts, the set files, lib/l2_analyze.py, and the objects the listed sets name (objs/<column 3 of the set file>).
# Objects are taken from $EVAL_OBJS/cost (written by make-sets.py), or from $EVAL_OBJS/<that path> when it exists there.
# Fetch the raw outputs afterwards with: kernels/gscp <guest> -r :~/$EVAL_GUEST_DIR/cost/search/raw $EVAL_RAW/cost/search/
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../env.sh"
gssh="$EVAL_ROOT/kernels/gssh"; gscp="$EVAL_ROOT/kernels/gscp"
g=$1; shift
gd="$EVAL_GUEST_DIR/cost/search"
$gssh "$g" "mkdir -p ~/$gd/bin ~/$gd/guest ~/$gd/sets ~/$gd/raw"
$gscp "$g" "$EPASS_TUNE" ":~/$gd/bin/epass-tune"
$gscp "$g" "$here"/guest/*.sh ":~/$gd/guest/"
$gscp "$g" "$here/../lib/l2_analyze.py" ":~/$gd/"
for s in "$@"; do
  $gscp "$g" "$here/sets/$s.tsv" ":~/$gd/sets/"
  cut -f3,8 "$here/sets/$s.tsv" | tr '\t' '\n' | sort -u | grep -v '^$' | while read -r rel; do
    f="${EVAL_COST_OBJS:-$EVAL_OBJS/cost}/$rel"; [ -f "$f" ] || f="$EVAL_OBJS/$rel"
    [ -f "$f" ] || { echo "missing object $rel" >&2; continue; }
    $gssh "$g" "mkdir -p ~/$gd/objs/$(dirname "$rel")"
    $gscp "$g" "$f" ":~/$gd/objs/$rel"
  done
done
