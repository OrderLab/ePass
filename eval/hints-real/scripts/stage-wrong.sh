#!/usr/bin/env bash
# stage-wrong.sh: $HINTS_REAL_WORK/stage-wrong/ for vm/guest-wrong.sh: deliberately wrong records in copies of
# progs/mapping.bpf.o (program p1), written with `epass-tune --set-hints` (no kernel), a corrupt section added with
# llvm-objcopy, and the BCF program bcf001 with a record at every candidate (from a MODE=all run, RUN=map by default).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
w=$HINTS_REAL_WORK st=$w/stage-wrong m=$w/progs/mapping.bpf.o
rm -rf "$st"; mkdir -p "$st/o"
full=$'0\t18446744073709551615\t-9223372036854775808\t9223372036854775807'
rec() { printf '%s\n' "$2" > "$st/$1.txt"; "$EPASS_TUNE" --set-hints "$st/$1.txt" --write-hints "$st/o/$1.o" "$m" > /dev/null; }
rec w1-contract-on-entry $'p1\tp1\t0\tpre\tr1\t0\t1\t0\t1\t0x61/2/1'          # the kernel refuses it (-EINVAL)
rec w2-stale-opcode "p1"$'\t'"shared_a"$'\t'"2"$'\tgeneralize\tr1\t'"$full"$'\t0x00/0/0'
rec w3-ldimm64-second-half "p1"$'\t'"shared_a"$'\t'"6"$'\tgeneralize\tr1\t'"$full"$'\t0x00/0/0'
rec w4-past-function-end "p1"$'\t'"leaf"$'\t'"999"$'\tgeneralize\tr1\t'"$full"$'\t0x61/2/1'
rec w5-no-such-function "p1"$'\t'"nosuchfunc"$'\t'"0"$'\tgeneralize\tr1\t'"$full"$'\t0x61/2/1'
rec w6-no-such-program "nosuchprog"$'\t'"nosuchprog"$'\t'"0"$'\tgeneralize\tr1\t'"$full"$'\t0x61/2/1'
rec w7-frame-pointer "p1"$'\t'"shared_a"$'\t'"2"$'\tgeneralize\tr10\t'"$full"$'\t0x63/10/1'
"$EPASS_TUNE" --set-hints "$st/w2-stale-opcode.txt" --hints-blob "$st/blob" "$m" > /dev/null
printf 'XXXX' | dd of="$st/blob" conv=notrunc status=none
"$EVAL_LLVM_BIN/llvm-objcopy" --add-section .epass.hints="$st/blob" "$m" "$st/o/w8-malformed-section.o"
cp "$m" "$st/o/mapping.o"
b=bcf/cilium__clang-19_-O1_bpf_host.o
cp "$EVAL_COST_OBJS/$b" "$st/o/bcf001.o"
cp "$w/raw/${RUN:-map}-"*/out/objs/bcf__cilium__clang-19_-O1_bpf_host.o "$st/o/w9-bcf001-all-candidates.o"
cp "$w/bin/hpload" "$w/bin/hpload-stock" "$(dirname "${BASH_SOURCE[0]}")/../vm/guest-wrong.sh" "$st/"
printf '#!/bin/sh\nsh ./guest-wrong.sh\n' > "$st/guest.sh"
