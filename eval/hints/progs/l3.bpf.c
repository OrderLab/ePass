/* L3: the L1/L2 loops with may_goto (can_loop / cond_break). */
#include "common.h"

u8 arr[1 << 20];
u8 grid[1000][1000];

/* L3a: for (i = 0; i < N && can_loop; i++) arr[i] = i; */
#define L3A(N)							\
SEC("xdp") int l3a_##N(struct xdp_md *ctx)			\
{								\
	NOUNROLL for (u32 i = 0; i < N && can_loop; i++)	\
		arr[i] = (u8)i;					\
	return 0;						\
}
/* L3b: may_goto on the back edge: { body; cond_break; } */
#define L3B(N)							\
SEC("xdp") int l3b_##N(struct xdp_md *ctx)			\
{								\
	NOUNROLL for (u32 i = 0; i < N; i++) {			\
		arr[i] = (u8)i;					\
		cond_break;					\
	}							\
	return 0;						\
}
/* L3c: imprecise counter: i is only compared, never used as an index */
u32 sink;
#define L3C(N)							\
SEC("xdp") int l3c_##N(struct xdp_md *ctx)			\
{								\
	u32 s = 0;						\
	NOUNROLL for (u32 i = 0; i < N && can_loop; i++)	\
		s += i;						\
	sink = s;						\
	return 0;						\
}
/* L3d: counter not even compared (bounded only by may_goto) */
#define L3D(N)							\
SEC("xdp") int l3d_##N(struct xdp_md *ctx)			\
{								\
	u32 i = 0;						\
	NOUNROLL while (can_loop) {				\
		sink = i;					\
		i++;						\
	}							\
	return 0;						\
}
/* L3e: nested, may_goto in both loops */
#define L3E(N, M)						\
SEC("xdp") int l3e_##N##x##M(struct xdp_md *ctx)		\
{								\
	NOUNROLL for (u32 i = 0; i < N && can_loop; i++)	\
		NOUNROLL for (u32 j = 0; j < M && can_loop; j++)\
			grid[i][j] = (u8)(i + j);		\
	return 0;						\
}

L3A(100) L3A(1000) L3A(10000) L3A(100000) L3A(1000000)
L3B(100) L3B(1000) L3B(10000) L3B(100000) L3B(1000000)
L3C(100) L3C(1000) L3C(100000)
L3D(1)
L3E(10, 10) L3E(100, 100) L3E(1000, 1000)
