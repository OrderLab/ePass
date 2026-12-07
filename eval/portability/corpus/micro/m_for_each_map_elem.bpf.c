/* bpf_for_each_map_elem() helper with a callback (kernel 5.13) */
#include "common.h"
struct lctx { __u64 sum; };
static long cb(struct bpf_map *m, __u32 *key, __u64 *val, void *data)
{
	struct lctx *c = data;
	c->sum += *val;
	return 0;
}
TP_WRITE int prog(void *ctx)
{
	struct lctx c = {};
	bpf_for_each_map_elem(&hsh, cb, &c, 0);
	return c.sum & 1;
}
