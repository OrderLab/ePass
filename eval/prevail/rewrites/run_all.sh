#!/usr/bin/env bash
# Reproduce the hand rewrites: patch real objects in place or build the reduced cases, show PREVAIL (stock CLI) verdicts before and after,
# and show llvm-objdump diffs. Nothing is loaded into Linux: the rewritten programs are NOT re-verified by the kernel here.
# Inputs: the reference build of the corpus ($PREVAIL_OBJS, default $EVAL_OBJS/ref: the object set accepted by the 7.2.8 verifier), the
# synthetic objects of hints/ ($HINTS_WORK/progs/out/l1.o), PREVAIL ($EVAL_PREVAIL) and the driver ($EVAL_PVCHECK).
# Outputs go to $PREVAIL_WORK/rewrites; the verdict summary is in results/rewrites.md.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
PREVAIL_WORK="${PREVAIL_WORK:-$EVAL_WORK/prevail}"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
EVAL_PREVAIL="${EVAL_PREVAIL:-$EVAL_TOOLS/bin/prevail}"
EVAL_PVCHECK="${EVAL_PVCHECK:-$EVAL_TOOLS/bin/pvcheck}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
S="$here/../scripts"
OBJ="${PREVAIL_OBJS:-$EVAL_OBJS/ref}"
OUT="$PREVAIL_WORK/rewrites"; mkdir -p "$OUT"
CL=$EVAL_CLANG
CF="-O2 -g -target bpf -mcpu=v4 -I$EVAL_LIBBPF_STOCK/include-pub -I/usr/include/x86_64-linux-gnu"
OBJDUMP="$EVAL_LLVM_BIN/llvm-objdump"
P=$EVAL_PREVAIL
PYI() { python3 -I "$@"; }
hdr() { echo; echo "=================== $*"; }
# the reduced C cases derived from third-party programs (A_loop/reduced/loop.bpf.c, B_join, D_stride) are not part of this tree
have() { [ -f "$1" ] || { echo "skipped: $1 is not in this tree"; return 1; }; }

hdr "C. runqlen (REAL program, in-place patch of one instruction: 32-bit compare on r0 -> 64-bit compare on the copy r2)"
PYI "$S/patch_insn.py" "$OBJ/bcc__runqlen.bpf.o" "$OUT/runqlen_patched.o" do_sample 57 --opcode 0x25 --regs 0x02
diff <("$OBJDUMP" -d --no-show-raw-insn "$OBJ/bcc__runqlen.bpf.o") <("$OBJDUMP" -d --no-show-raw-insn "$OUT/runqlen_patched.o") | head
echo "--- before:"; $P "$OBJ/bcc__runqlen.bpf.o" perf_event do_sample | head -2
echo "--- after:";  $P "$OUT/runqlen_patched.o" perf_event do_sample | head -2

hdr "A. loop: bound re-checked at the top of the loop body (reduced from a corpus program)"
if have "$here/A_loop/reduced/loop.bpf.c"; then
  mkdir -p "$OUT/A_loop"
  $CL $CF -c "$here/A_loop/reduced/loop.bpf.c" -o "$OUT/A_loop/loop.bpf.o"
  echo "--- before:"; $P "$OUT/A_loop/loop.bpf.o" raw_tp/sched_wakeup before | head -2
  echo "--- after:";  $P "$OUT/A_loop/loop.bpf.o" raw_tp/sched_wakeup after_head_recheck | head -2
fi

hdr "A'. real runqslower, one-byte patch of the exit test (== to >=): not sufficient for stock PREVAIL, sufficient when assertions are checked on final invariants"
PYI "$S/patch_insn.py" "$OBJ/bcc__runqslower.bpf.o" "$OUT/runqslower_patched.o" handle_sched_wakeup 51 --opcode 0x35
echo "--- stock CLI, patched:"; $P "$OUT/runqslower_patched.o" raw_tp/sched_wakeup handle_sched_wakeup | head -2
echo "--- own driver (final-invariant checks; needs pvcheck built with PVCHECK_DEFERRED, which this tree does not provide), original / patched:"
for f in "$OBJ/bcc__runqslower.bpf.o" "$OUT/runqslower_patched.o"; do "$EVAL_PVCHECK" --normalise --all-groups --deferred-check "$f" raw_tp/sched_wakeup handle_sched_wakeup | PYI -c "import json,sys; d=json.loads(sys.stdin.read()); print('  ',d['status'], d['nerrors'])"; done

hdr "A. REAL runqslower (4 programs) and bitesize: loop-entry goto retargeted to the exit test + exit test == 16 -> >= 16 (2 instructions edited in place)"
PYI "$S/rq_patch_all.py" "$OBJ/bcc__runqslower.bpf.o" "$OUT/runqslower_A.o" handle_sched_wakeup handle_sched_wakeup_new handle_switch
diff <("$OBJDUMP" -d --no-show-raw-insn "$OBJ/bcc__runqslower.bpf.o") <("$OBJDUMP" -d --no-show-raw-insn "$OUT/runqslower_A.o") | grep -v "file format"
for pair in "raw_tp/sched_wakeup handle_sched_wakeup" "raw_tp/sched_wakeup_new handle_sched_wakeup_new" "raw_tp/sched_switch handle_sched_switch" "tp_btf/sched_switch sched_switch"; do set -- $pair
  echo -n "before $2: "; $P "$OBJ/bcc__runqslower.bpf.o" $1 $2 | head -1; echo -n "after  $2: "; $P "$OUT/runqslower_A.o" $1 $2 | head -1; done
PYI "$S/rq_patch_all.py" "$OBJ/bcc__bitesize.bpf.o" "$OUT/bitesize_A.o" trace_rq_issue
echo "bitesize before / after (errors): "
for f in "$OBJ/bcc__bitesize.bpf.o" "$OUT/bitesize_A.o"; do "$EVAL_PVCHECK" --normalise --all-groups "$f" tp_btf/block_rq_issue block_rq_issue | PYI -c "import json,sys; d=json.loads(sys.stdin.read()); print('  ',d['status'], [(e['at'],e['msg'][:48]) for e in d['errors']])"; done

hdr "A'-l1. l1 (hints/progs): exit test == N -> >= N only (1 byte): still FAIL on stock PREVAIL (rotated loop), PASS with final-invariant checking"
cp "$HINTS_WORK/progs/out/l1.o" "$OUT/l1_patched.o"
for f in l1_100 l1_1000 l1_10000 l1_100000 l1_150000 l1_200000 l1_250000 l1_1000000; do PYI "$S/patch_insn.py" "$OUT/l1_patched.o" "$OUT/l1_patched.o" $f 6 --opcode 0x35 > /dev/null; done
for n in 100 1000000; do echo -n "l1_$n stock: "; $P "$OUT/l1_patched.o" xdp l1_$n | head -1; echo -n "l1_$n final-invariant checks: "; "$EVAL_PVCHECK" --normalise --all-groups --deferred-check "$OUT/l1_patched.o" xdp l1_$n | PYI -c "import json,sys; print(json.loads(sys.stdin.read())['status'])"; done

hdr "A''-l1. l1 with the bound re-checked at the loop head (l1_head.bpf.c)"
$CL $CF -c "$here/l1_head.bpf.c" -o "$OUT/l1_head.bpf.o"
for n in 100 150000 200000 1000000; do $P "$OUT/l1_head.bpf.o" xdp l1h_$n | head -1; done

hdr "B. join: tail duplication after a stack-or-map-value pointer merge (reduced from a corpus program)"
if have "$here/B_join/join.bpf.c"; then
  mkdir -p "$OUT/B_join"
  $CL $CF -c "$here/B_join/join.bpf.c" -o "$OUT/B_join/join.bpf.o"
  echo "--- before:"; $P "$OUT/B_join/join.bpf.o" kprobe/x before | head -2
  echo "--- after:";  $P "$OUT/B_join/join.bpf.o" kprobe/x after_tail_dup | head -2
fi

hdr "D. strided pointer next to its counter: index masked at the use (reduced from a corpus program)"
if have "$here/D_stride/stride.bpf.c"; then
  mkdir -p "$OUT/D_stride"
  $CL $CF -c "$here/D_stride/stride.bpf.c" -o "$OUT/D_stride/stride.bpf.o"
  echo "--- before:"; $P "$OUT/D_stride/stride.bpf.o" kprobe/x before | head -2
  echo "--- after:";  $P "$OUT/D_stride/stride.bpf.o" kprobe/x after_mask | head -2
fi
hdr "real tcpconnect (unmodified) for comparison"
$P "$OBJ/bcc__tcpconnect.bpf.o" kretprobe/tcp_v4_connect tcp_v4_connect_ret | head -2
