/* bpf_loop() helper with a callback (kernel 5.17) */
#include "common.h"
struct lctx { __u64 sum; };
static long cb(__u64 i, void *data)
{
	struct lctx *c = data;
	__u32 k = i & 1023;
	__u64 *v = bpf_map_lookup_elem(&arr, &k);
	if (v)
		c->sum += *v;
	return 0;
}
TP_WRITE int prog(void *ctx)
{
	struct lctx c = {};
	bpf_loop(1000, cb, &c, 0);
	return c.sum & 1;
}
