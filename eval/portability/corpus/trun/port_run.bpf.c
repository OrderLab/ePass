/* Kernel-level check of the two lowerings (xadd_dead, sdiv_lower).  Built with -mcpu=v4 (sdiv/smod, fetching atomics), loaded
 * through the ePass hook with isa=v3 on kernels that reject both, and run with BPF_PROG_TEST_RUN. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct { __u64 c64; __u32 c32; __u32 pad; __u64 mix; } g;

/* data[0..1] = a, b ; results are written back into the packet */
SEC("xdp")
int sd(struct xdp_md *ctx)
{
	volatile long *p = (volatile long *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	long a, b;
	int ia, ib;

	if ((void *)(p + 10) > end)
		return XDP_ABORTED;
	a = p[0];
	b = p[1];
	ia = (int)a;
	ib = (int)b;
	p[2] = a / b;
	p[3] = a % b;
	p[4] = (unsigned int)(ia / ib);
	p[5] = (unsigned int)(ia % ib);
	p[6] = a / 7 + a % -5;
	p[7] = (long)(ia / -3) + (long)(ia % 1000);
	p[8] = a / -2147483647L;
	p[9] = (unsigned int)(ia / 2) ^ (unsigned int)(ia % -2147483647);
	return XDP_PASS;
}

/* atomic fetch-add whose result is dead: three widths/ops, counters in .bss; packet gets the totals */
SEC("xdp")
int xa(struct xdp_md *ctx)
{
	volatile long *p = (volatile long *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	long a;

	if ((void *)(p + 4) > end)
		return XDP_ABORTED;
	a = p[0];
	__sync_fetch_and_add(&g.c64, a);
	__sync_fetch_and_add(&g.c32, (unsigned int)a + 1);
	__sync_fetch_and_add(&g.c64, 1);
	p[0] = g.c64;
	p[1] = g.c32;
	return XDP_PASS;
}
