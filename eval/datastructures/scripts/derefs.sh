#!/usr/bin/env bash
# Per-dereference sequences: bytecode (from the .o files) and JITed x86-64 (from $DS_RESULTS/dump, the loaded program's JIT image,
# written by `dsbench -L -D <dumpdir>`). Writes $DS_RESULTS/deref_bytecode.md and $DS_RESULTS/deref_x86.txt.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
RES=${DS_RESULTS:-$EVAL_RAW/datastructures}
BUILD=${DS_BUILD:-$EVAL_OBJS/datastructures/build}
OD=$EVAL_LLVM_BIN/llvm-objdump
declare -A NAME=( [A]="A arena" [B]="B heap direct (clang CSE)" [Bn]="B no-CSE (a pass that rewrites each access alone)" [C]="C array lookup, verifier-inlined" [Cc]="C real helper call" [D]="D heap + per-object checks" [De]="D checks elided (one check per object)" [Ad]="A arena + per-object checks" [Ade]="A arena + checks elided" )
{
for v in A B Bn C Cc D De Ad Ade; do
  for p in p_deref1 p_deref4; do
    n=$($OD -d --no-show-raw-insn --disassemble-symbols=$p "$BUILD/bench_$v.bpf.o" | grep -cE '^\s+[0-9]+:')
    echo "### ${NAME[$v]}: $p ($n bytecode lines)"; echo '```'
    $OD -d --no-show-raw-insn --disassemble-symbols=$p "$BUILD/bench_$v.bpf.o" | grep -E '^\s+[0-9]+:'
    echo '```'; echo
  done
done
} > "$RES/deref_bytecode.md"
{
for v in A B Bn C Cc D De Ad Ade; do
  for p in p_deref1 p_deref4; do
    echo "### $v $p (x86-64, JITed by 6.12.120; prologue/epilogue included)"
    objdump -D -b binary -m i386:x86-64 -M intel --no-show-raw-insn "$RES/dump/$v.$p.jit.bin" | sed -n '8,$p' | grep -E '^\s+[0-9a-f]+:' | sed 's/^ *//'
    echo
  done
done
} > "$RES/deref_x86.txt"
