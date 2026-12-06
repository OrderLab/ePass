#!/usr/bin/env bash
# (csv columns: file,prog,verdict,duration in microseconds,insns processed)
# time the load (static and all-global variants) of a chain of D subprograms, each calling the next 50 times (reduced copy of a
# selftest with exponentially many call paths): measures check_max_stack_depth's call-tree walk. Run in a guest, single threaded,
# nice. Needs exp<D>.bpf.o and exp<D>_g.bpf.o in ~/$GD/stackwalk on the guest (the reduced programs and their all-global variants,
# made with btf_flip.py).
. "$(dirname "${BASH_SOURCE[0]}")/../../../env.sh"
K="$EVAL_ROOT/kernels"; GD="$EVAL_GUEST_DIR/linkage"
G=${GUEST:-${EVAL_GUEST_LINKAGE:-g612b}}
for D in ${DEPTHS:-2 3 4 5}; do
  for v in "exp$D.bpf.o" "exp${D}_g.bpf.o"; do
    "$K/gssh" $G "cd ~/$GD/stackwalk && sudo nice -n 19 ../veristat-stock -o csv -e file,prog,verdict,duration,insns $v 2>&1 | tail -1"
  done
done
