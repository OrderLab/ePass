/* L1/L2: plain bounded loops whose induction variable indexes memory
 * (so the verifier marks it precise and must unroll). */
#include "common.h"

u8 arr[1 << 20];		/* .bss map value, 1 MiB */
u8 grid[1000][1000];		/* .bss, 1e6 bytes */

/* L1: for (i = 0; i < N; i++) arr[i] = i; */
#define L1(N)							\
SEC("xdp") int l1_##N(struct xdp_md *ctx)			\
{								\
	NOUNROLL for (u32 i = 0; i < N; i++)			\
		arr[i] = (u8)i;					\
	return 0;						\
}
L1(100)
L1(1000)
L1(10000)
L1(100000)
L1(1000000)
/* finer grid around the limit */
L1(150000)
L1(200000)
L1(250000)

/* L2: nested N x M, grid[i][j] */
#define L2(N, M)						\
SEC("xdp") int l2_##N##x##M(struct xdp_md *ctx)		\
{								\
	NOUNROLL for (u32 i = 0; i < N; i++)			\
		NOUNROLL for (u32 j = 0; j < M; j++)		\
			grid[i][j] = (u8)(i + j);		\
	return 0;						\
}
L2(10, 10)
L2(30, 30)
L2(100, 100)
L2(200, 200)
L2(300, 300)
L2(1000, 1000)
L2(1000, 10)
L2(10, 1000)
