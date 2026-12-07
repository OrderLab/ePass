#!/usr/bin/env bash
# test-run stock and pipeline output of the may_goto programs that lose a may_goto, on a guest (oracle | old612); same bytes loader for both
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"; cd "$W"; w=$1   # w: oracle | old612
L="mgobjs/D/st__verifier_bpf_fastcall.bpf.o:may_goto_interaction_x86_64:raw_tp mgobjs/D/st__verifier_bpf_fastcall.bpf.o:may_goto_interaction_arm64:raw_tp mgobjs/Q/st__verifier_bpf_fastcall.bpf.o:may_goto_interaction:raw_tp mgobjs/D/st__verifier_may_goto_1.bpf.o:may_goto_simple:raw_tp mgobjs/D/st__verifier_may_goto_1.bpf.o:may_goto_batch_0:raw_tp mgobjs/D/st__verifier_may_goto_1.bpf.o:may_goto_batch_1:raw_tp mgobjs/D/st__verifier_may_goto_1.bpf.o:may_goto_batch_2:raw_tp mgobjs/D/st__verifier_may_goto_2.bpf.o:may_goto_c_code:raw_tp mgobjs/D/st__verifier_stack_ptr.bpf.o:stack_check_size_512_with_may_goto:socket mgobjs/D/st__verifier_stack_ptr.bpf.o:stack_check_size_512_with_may_goto_jit:socket"
cmd="cd $GD"
for e in $L; do o=${e%%:*}; r=${e#*:}; p=${r%%:*}; t=${r#*:}
  for mode in raw pipe; do m="--raw"; [ $mode = pipe ] && m="--apply ''"
    cmd="$cmd; echo \"## $p $mode\"; sudo ./epass-load -p $p $m -o tr_${p}_$mode.bin $o | head -1 | cut -c1-120; sudo taskset -c 1 python3 bpfrun.py tr_${p}_$mode.bin $t 2"
  done; done
if [ $w = oracle ]; then $O ssh "$cmd"; else "$K/gssh" ${G[6.12]} "$cmd"; fi
