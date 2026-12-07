#!/usr/bin/env bash
# usage: kbuild.sh <6.12|6.6|6.18|7.2|full-version> : build bzImage (+vmlinux), modules_prepare, Module.symvers and headers_install
# out of tree, into $EVAL_KBUILD/<series> and $EVAL_KHDR/<series>. Run kcfg.sh first. Reference toolchain: clang/LLD 21 (LLVM=1), pahole.
# Parallelism: JOBS (default 10). About 70 to 170 s at -j10 for 6.12 and 6.6 on a 16-core host (measured when the guests were built).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
series=$1; full=$(kfull "$series")
src=$EVAL_KSRC/linux-$full; out=$EVAL_KBUILD/$series
[ -f "$out/.config" ] || { echo "kbuild.sh: $out/.config missing (run kernels/scripts/kcfg.sh $series)" >&2; exit 1; }
export PATH=$EVAL_LLVM_BIN:$PATH
M="make -C $src O=$out LLVM=1"
date +%s > "$out/.build-start"
$M -j"${JOBS:-10}" bzImage
$M -j"${JOBS:-10}" modules_prepare
$M -j"${JOBS:-10}" modules   # no =m left; this just produces Module.symvers for external modules
mkdir -p "$EVAL_KHDR/$series"
$M -j"${JOBS:-10}" headers_install INSTALL_HDR_PATH="$EVAL_KHDR/$series"
echo "BUILD-DONE $series ($full) in $(( $(date +%s) - $(cat "$out/.build-start") )) s"
