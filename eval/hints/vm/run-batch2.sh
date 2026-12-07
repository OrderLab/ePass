#!/usr/bin/env bash
# Second batch: run time per iteration on the patched kernel, fuzzer sensitivity on mutated kernels, and the selftest regression
# (vanilla against patched, no hints). Needs the kernels of kernel/build.sh all and the selftest objects of harness/build-selftests.sh
# (SELFTEST_OBJDIR, default $HINTS_WORK/selftests/out) and cmds-selftests.txt from harness/gen-selftests-cmds.sh.
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
K=$HINTS_WORK/kernels
# run time per iteration on the patched kernel
TMO=900 "$here/run-set.sh" v2 "$K/bzImage-v2" c2
# fuzzer sensitivity: core fuzz on the no-containment mutation, adversarial contract fuzz on the earlier-contract kernel
TMO=1500 "$here/run-set.sh" m4-narrow "$K/bzImage-m4-narrow" fuzz
TMO=1500 "$here/run-set.sh" holes-v1 "$K/bzImage-holes-v1" s1hf
TMO=1500 "$here/run-set.sh" v1 "$K/bzImage-v1" s1f
# selftest regression: vanilla and patched in the same QEMU harness, no hints
OBJDIR=${SELFTEST_OBJDIR:-$HINTS_WORK/selftests/out} TMO=3000 "$here/run-set.sh" vanilla "$K/bzImage-vanilla" selftests
OBJDIR=${SELFTEST_OBJDIR:-$HINTS_WORK/selftests/out} TMO=3000 "$here/run-set.sh" v2 "$K/bzImage-v2" selftests
