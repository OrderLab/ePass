/* may_goto +0 probes. Build: clang-21 -target bpf -mcpu=v4 -O2 -c mg_probe.bpf.c
 * Programs (raw_tp, hand written asm; ".8byte 0xe5" is `may_goto +0`: code 0xe5 = BPF_JMP|BPF_JCOND, src_reg 0, off 0, imm 0):
 *  loop_plus0   : r0 = 0; L: may_goto +0; may_goto EXIT; r0 += 1; goto L; EXIT: exit   (count of iterations until the budget is cut)
 *  loop_plain   : same without the +0
 *  loop_only0   : L: may_goto +0; r0 += 1; goto L   (the ONLY loop guard is a +0; LOAD ONLY, never run: it can spin forever)
 *  ladder_loop  : r0 = 0; L: may_goto +1; may_goto +0; may_goto EXIT; r0 += 1; goto L  (the +1 skips the +0; ladder inside a loop)
 *  plus0_then_work : L: may_goto EXIT; may_goto +0; r0 += 1; goto L
 */
char _license[] __attribute__((section("license"), used)) = "GPL";
#define PROG(name) __attribute__((section("raw_tp"), used, naked)) int name(void)
PROG(loop_plus0)  { asm volatile("r0 = 0; 1: .8byte 0xe5; may_goto 2f; r0 += 1; goto 1b; 2: exit;"); }
PROG(loop_plain)  { asm volatile("r0 = 0; 1: may_goto 2f; r0 += 1; goto 1b; 2: exit;"); }
PROG(loop_only0)  { asm volatile("r0 = 0; 1: .8byte 0xe5; r0 += 1; goto 1b;"); }
PROG(ladder_loop) { asm volatile("r0 = 0; 1: may_goto 3f; .8byte 0xe5; 3: may_goto 2f; r0 += 1; goto 1b; 2: exit;"); }
PROG(plus0_after) { asm volatile("r0 = 0; 1: may_goto 2f; .8byte 0xe5; r0 += 1; goto 1b; 2: exit;"); }
/* skip_dead_loop: a real may_goto +1 that jumps over a dead stack store, inside a loop that is only ended by the budget:
 * stock keeps two may_goto per iteration (two counter decrements), the pipeline deletes the dead store and then the +1 (equal edges) */
PROG(skip_dead_loop) { asm volatile("r0 = 0; 1: may_goto 3f; *(u64 *)(r10 - 8) = r0; 3: may_goto 2f; r0 += 1; goto 1b; 2: exit;"); }
