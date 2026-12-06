#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
/* the callee has data-dependent branches; as static it is verified once per call site with the caller's argument state */
__attribute__((noinline)) static int f(int x, int y)
{
	int r = 0;
	if (x & 1) r += y;
	if (x & 2) r ^= y;
	if (x & 4) r += 3;
	if (x & 8) r ^= 5;
	return r;
}
SEC("xdp") int prog(struct xdp_md *ctx)
{
	return f(1, ctx->rx_queue_index) + f(2, ctx->rx_queue_index) + f(3, ctx->rx_queue_index) + f(ctx->ingress_ifindex, 7);
}
char _license[] SEC("license") = "GPL";
