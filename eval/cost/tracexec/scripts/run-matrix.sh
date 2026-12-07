#!/usr/bin/env bash
# usage: run-matrix.sh <guest> <loader> <outfile> <label>...
# Host side. Loads every program of each tracexec object (<label> = $EVAL_OBJS/tracexec/<label>/, already staged in the guest under
# ~/$EVAL_GUEST_DIR/cost/tracexec/objs/<label>) with <loader> (ytload-stock or ytload-epass, built by ../tools/build-loaders.sh) and
# appends one "### OBJ <label> guest=... loader=..." block per object to <outfile>. For an extra kernel booted with ../../lib/vm-extra.sh
# pass the borrowed guest name; the tables name the kernel, not the guest (see ../README.md).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../../env.sh"
g=$1; L=$2; out=$3; shift 3
: > "$out"
for lab in "$@"; do
  echo "### OBJ $lab guest=$g loader=$L" >> "$out"
  "$EVAL_ROOT/kernels/gssh" "$g" "bash ~/$EVAL_GUEST_DIR/cost/tracexec/guest/load-object.sh $L $lab" >> "$out" 2>&1
done
