#!/usr/bin/env bash
# make-includes.sh: assemble the header directory of one matrix run, $EVAL_RAW/matrix/<run>/include:
#   vmlinux.h        BTF-derived header of the run's kernel build  (from $EVAL_KART/<series>, made by kernels/mkart.sh)
#   bpf/*.h          libbpf headers of the run's kernel tree (bpf_helpers.h, bpf_tracing.h, bpf_helper_defs.h, ...)
#   bpfonly/bpf/*.h  the same headers without vmlinux.h next to them (for corpora that bring their own vmlinux.h)
# For the 6.6 run it also makes include_const/, the 6.6 headers with the `const` helper declarations of the 6.12 tree
# (the comparable -O0 row c21-O0h; see README.md).
# usage: make-includes.sh            (MATRIX_RUN=6.12 default, or 6.6)
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
RUN=${MATRIX_RUN:-6.12}
A=$EVAL_KART/$RUN
W=$EVAL_RAW/matrix/$RUN
[ -r "$A/vmlinux.h" ] && [ -d "$A/bpf" ] || { echo "make-includes.sh: $A/vmlinux.h or $A/bpf missing (run kernels/mkart.sh $RUN)" >&2; exit 1; }
rm -rf "$W/include"
mkdir -p "$W/include/bpf" "$W/include/bpfonly/bpf"
ln -s "$A/vmlinux.h" "$W/include/vmlinux.h"
cp "$A"/bpf/*.h "$W/include/bpf/"
cp "$A"/bpf/*.h "$W/include/bpfonly/bpf/"
if [ "$RUN" = 6.6 ]; then
  rm -rf "$W/include_const"
  mkdir -p "$W/include_const/bpf"
  cp "$A"/bpf/*.h "$W/include_const/bpf/"
  cp "$EVAL_KART/6.12/bpf/bpf_helper_defs.h" "$W/include_const/bpf/bpf_helper_defs.h"
fi
echo "headers for the $RUN run: $W/include"
