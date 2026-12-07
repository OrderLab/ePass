// SPDX-License-Identifier: GPL-2.0
// how many can_loop (may_goto) iterations does one program invocation get on 6.12.120?  (source: BPF_MAX_LOOPS = 8M, include/linux/bpf.h:1972)
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"
char _license[] SEC("license") = "GPL";
struct ctx { __u64 out[4]; };
SEC("syscall") int t_budget(struct ctx *c)
{
	__u64 n = 0, t0 = bpf_ktime_get_ns();
	for (;;) {
		if (!can_loop)
			break;
		n++;
		barrier_var(n);
	}
	c->out[0] = n;                       /* iterations until may_goto gave up */
	c->out[1] = bpf_ktime_get_ns() - t0; /* ns for the whole loop */
	return 0;
}
/* the budget is per call frame and not reset between loops: two loops after each other */
SEC("syscall") int t_budget_two_loops(struct ctx *c)
{
	__u64 n1 = 0, n2 = 0;
	for (;;) { if (!can_loop) break; n1++; barrier_var(n1); }
	for (;;) { if (!can_loop) break; n2++; barrier_var(n2); }
	c->out[0] = n1; c->out[1] = n2;
	return 0;
}
