/* Counted loop writing arr[i] (the l1 program of hints/progs) with the bound re-checked at the top of the body through an opaque copy of i. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
char LICENSE[] SEC("license") = "GPL";
unsigned char arr[1 << 20];
#define L1H(N)								\
SEC("xdp") int l1h_##N(struct xdp_md *ctx)				\
{									\
	_Pragma("clang loop unroll(disable) vectorize(disable) interleave(disable)") \
	for (unsigned i = 0; i < N; i++) {				\
		asm volatile("" : "+r"(i));				\
		if (i >= N) break;					\
		arr[i] = (unsigned char)i;				\
	}								\
	return 0;							\
}
L1H(100) L1H(150000) L1H(200000) L1H(1000000)
