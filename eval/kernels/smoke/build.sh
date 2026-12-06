#!/usr/bin/env bash
# Build the smoke objects and the static loader (host side; nothing is loaded here).
# Output directory: $EVAL_KERNELS/smoke. Needs the per-series artifacts (vmlinux.h, libbpf headers: scripts/mkart.sh) and the
# stock libbpf (EVAL_LIBBPF_STOCK, built by corpus/matrix/build-tools.sh). SMOKE_SERIES (default "6.12 6.6") selects the kernels
# for which the per-kernel objects (struct_ops, LSM with IMA helper) are built; the common objects use the 6.12 headers.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mod=$(cd "$here/../modtest" && pwd)
out=$EVAL_KERNELS/smoke; mkdir -p "$out"
CL=$EVAL_LLVM_BIN/clang
B="-target bpf -O2 -g -D__TARGET_ARCH_x86 -I $EVAL_KART/6.12/bpf -I $EVAL_KART/6.12 -I $EVAL_KHDR/6.12/include"
$CL $B -mcpu=v3 -c "$here/smoke.bpf.c" -o "$out/smoke.bpf.o"
$CL $B -mcpu=v3 -c "$here/trace.bpf.c" -o "$out/trace.bpf.o"
$CL $B -mcpu=v4 -c "$here/ext612.bpf.c" -o "$out/ext612.bpf.o"          # arena + may_goto: 6.12 only
$CL $B -mcpu=v3 -c "$mod/modtest.bpf.c" -o "$out/modtest.bpf.o"
for v in ${SMOKE_SERIES:-6.12 6.6}; do   # struct_ops needs the kernel's own vmlinux.h
  $CL -target bpf -mcpu=v3 -O2 -g -D__TARGET_ARCH_x86 -I "$EVAL_KART/$v" -I "$EVAL_KART/$v/bpf" -c "$here/structops.bpf.c" -o "$out/structops.$v.bpf.o"
  $CL -target bpf -mcpu=v3 -O2 -g -D__TARGET_ARCH_x86 -I "$EVAL_KART/$v" -I "$EVAL_KART/$v/bpf" -c "$here/lsm_ima.bpf.c" -o "$out/lsm_ima.$v.bpf.o"
done
LB=$EVAL_LIBBPF_STOCK                                   # libbpf 1.8, the same build as the verdict veristat
$CL -O2 -static -Wall -I "$LB/include-pub" "$here/evsmoke.c" "$LB/libbpf.a" -lelf -lz -lzstd -o "$out/evsmoke"
ls -la "$out"
