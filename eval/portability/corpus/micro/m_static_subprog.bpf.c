/* static non-inlined bpf-to-bpf calls (kernel 4.16): v2 ePass falls back on these */
#include "common.h"
static __noinline __u64 sp(__u64 a, __u64 b)
{
	return (a ^ b) + (a >> 3);
}
TP_WRITE int prog(void *ctx)
{
	__u64 x = bpf_get_prandom_u32();
	return sp(x, 5) + sp(x, 9);
}
