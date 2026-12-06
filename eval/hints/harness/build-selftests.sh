#!/usr/bin/env bash
# Compile the kernel's own selftest BPF programs (the 6.12.120 tree) with clang against the 6.12 headers, for the no-hint
# regression run (vm/run-batch2.sh). Third-party sources are read from $EVAL_KSRC; objects go to $HINTS_WORK/selftests/out (not committed).
#   build-selftests.sh [names...]   (default: every progs/*.c)       JOBS (default 2) = parallel compiles
# Expect about 779 of 798 sources to compile in this setup (the others clash with the bpf_testmod header).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
KS=$EVAL_KSRC/linux-$EVAL_KVER_6_12
ST=$KS/tools/testing/selftests/bpf
OUT=$HINTS_WORK/selftests/out; mkdir -p "$OUT"
CL=$EVAL_CLANG
inc="-I$EVAL_KART/6.12 -I$EVAL_KART/6.12/bpf -I$ST -I$ST/progs -I$KS/tools/include -I$KS/tools/include/uapi -I$KS/tools/lib -I$EVAL_KHDR/6.12/include -I/usr/include/x86_64-linux-gnu"
one() {
  n=$1
  if $CL -g -O2 -target bpf -mcpu=v4 -D__TARGET_ARCH_x86 -Wno-compare-distinct-pointer-types -Wno-missing-declarations $2 -c $3/progs/$n.c -o $4/$n.o 2>$4/$n.err; then rm -f $4/$n.err; echo "ok $n"; else echo "FAIL $n"; fi
}
export -f one; export CL
if [ $# -eq 0 ]; then set -- $(cd "$ST/progs" && ls *.c | sed 's/\.c$//'); fi
printf '%s\n' "$@" | xargs -P "${JOBS:-2}" -I{} bash -c 'one "$@"' _ {} "$inc" "$ST" "$OUT" | sort | awk '{c[$1]++} END{for(k in c) print k, c[k]}'
