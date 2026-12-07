/* MGB: how many iterations does an endless may_goto loop run before the kernel cuts it?
 * Returns the iteration count (XDP test_run retval). */
#include "common.h"

SEC("xdp") int mg_endless(struct xdp_md *ctx)
{
	u32 n = 0;
	NOUNROLL while (can_loop) {
		n++;
		asm volatile("" : "+r"(n));
	}
	return n;
}
/* same with two loops in sequence: is the budget per program or per loop? */
SEC("xdp") int mg_endless2(struct xdp_md *ctx)
{
	u32 n = 0, m = 0;
	NOUNROLL while (can_loop) { n++; asm volatile("" : "+r"(n)); }
	NOUNROLL while (can_loop) { m++; asm volatile("" : "+r"(m)); }
	opaque(n);
	return m;
}
