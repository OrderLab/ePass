#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
static long cb1(__u32 i, void *ctx) { *(int *)ctx += i; return 0; }
long gcb(__u32 i, void *ctx) { *(int *)ctx += i * 3; return 0; }
SEC("xdp") int prog(struct xdp_md *ctx)
{
	int s = 0;
	bpf_loop(4, cb1, &s, 0);
	bpf_loop(4, gcb, &s, 0);
	return s;
}
SEC("xdp") int prog2(struct xdp_md *ctx)
{
	int s = 0;
	bpf_loop(8, cb1, &s, 0);
	return s;
}
char _license[] SEC("license") = "GPL";
