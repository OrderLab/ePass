/* L2h: nested may_goto loops written so that clang cannot strength-reduce the
 * address into a pointer induction variable (the outer index goes through an
 * opaque asm), so every loop-carried value is a SCALAR the hint can cover. */
#include "common.h"

u8 grid[1000][1000];

#define L3F(N, M)							\
SEC("xdp") int l3f_##N##x##M(struct xdp_md *ctx)			\
{									\
	NOUNROLL for (u32 i = 0; i < N && can_loop; i++) {		\
		u32 ii = opaque(i);					\
		NOUNROLL for (u32 j = 0; j < M && can_loop; j++)	\
			grid[ii][j] = (u8)(i + j);			\
	}								\
	return 0;							\
}
L3F(10, 10) L3F(100, 100) L3F(1000, 1000)
