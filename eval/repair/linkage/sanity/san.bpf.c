#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
__attribute__((noinline)) static int sfn(int x) { return x + 1; }
__attribute__((noinline)) int gfn(int x) { return x + 2; }
__attribute__((noinline, visibility("hidden"))) int hfn(int x) { return x + 3; }
SEC("xdp") int prog(struct xdp_md *ctx) { return sfn(ctx->ingress_ifindex) + gfn(ctx->rx_queue_index) + hfn(ctx->rx_queue_index); }
char _license[] SEC("license") = "GPL";
