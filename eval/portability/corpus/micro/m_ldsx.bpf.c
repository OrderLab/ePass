/* signed narrow loads from packet data: ldsx in -mcpu=v4 (kernel 6.6) */
#include "common.h"
SEC("xdp")
int prog(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	signed char *p = data;
	short *q = data + 4;
	int *r = data + 8;
	if ((void *)(r + 1) > end)
		return XDP_PASS;
	long a = p[0], b = q[0], c = r[0];
	return (a + b + c) < 0 ? XDP_DROP : XDP_PASS;
}
