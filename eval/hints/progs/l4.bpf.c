/* L4: the same loops with open-coded numeric iterators (bpf_for). */
#include "common.h"

u8 arr[1 << 20];
u8 grid[1000][1000];

extern int bpf_iter_num_new(struct bpf_iter_num *it, int start, int end) __weak __ksym;
extern int *bpf_iter_num_next(struct bpf_iter_num *it) __weak __ksym;
extern void bpf_iter_num_destroy(struct bpf_iter_num *it) __weak __ksym;

#define L4(N)							\
SEC("xdp") int l4_##N(struct xdp_md *ctx)			\
{								\
	int i;							\
	bpf_for(i, 0, N)					\
		arr[i] = (u8)i;					\
	return 0;						\
}
#define L4N(N, M)						\
SEC("xdp") int l4n_##N##x##M(struct xdp_md *ctx)		\
{								\
	int i, j;						\
	bpf_for(i, 0, N)					\
		bpf_for(j, 0, M)				\
			grid[i][j] = (u8)(i + j);		\
	return 0;						\
}
L4(100) L4(1000) L4(10000) L4(100000) L4(1000000)
L4N(10, 10) L4N(100, 100) L4N(1000, 1000)
