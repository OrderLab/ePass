/* global (non-static) functions verified separately (kernel 5.5); one has __arg_nonnull, one __arg_ctx (6.9/6.10) */
#include "common.h"
__noinline int gf_plain(int a, int b)
{
	return a * 3 + b;
}
__noinline int gf_ptr(__u64 *p __arg_nonnull)
{
	return *p & 0xff;
}
__noinline int gf_ctx(void *ctx __arg_ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	return e->id & 1;
}
TP_WRITE int prog(void *ctx)
{
	__u64 x = bpf_get_prandom_u32();
	return gf_plain(x & 7, 2) + gf_ptr(&x) + gf_ctx(ctx);
}
