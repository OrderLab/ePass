#!/usr/bin/env bash
# Run the precision/liveness tests (cmds-mut, cmds-mut2, with --state-freq variants) and the negative tests on every test kernel,
# and the contract-hole tests on the shipped and the earlier-contract kernel. Needs the kernels built by kernel/build.sh all.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
K=$HINTS_WORK/kernels
for k in v2 v1 m1-backtrack m2-s1-prec m3-liveness m4-narrow; do
  "$here/run-set.sh" $k "$K/bzImage-$k" mut mut2 neg
done
for k in v2 holes-v1; do
  "$here/run-set.sh" $k "$K/bzImage-$k" holes-all s1h
done
