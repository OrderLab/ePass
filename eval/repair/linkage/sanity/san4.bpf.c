#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
/* the branch (x == 5) is infeasible at both call sites: as a static function the verifier hard-wires it, as a global function it cannot */
__attribute__((noinline, optnone)) static int f(int x, int y) { if (x == 5) return y * 7 + 100; return y; }
SEC("xdp") int prog(struct xdp_md *ctx) { return f(1, ctx->rx_queue_index) + f(2, ctx->ingress_ifindex); }
char _license[] SEC("license") = "GPL";
