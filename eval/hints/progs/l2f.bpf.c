/* L2f: nested counted loops, IN-BAND (stock verifier) forgetting at the loop
 * headers: each counter starts from an unknown zero (z = u - u on two copies
 * of an unknown u, loaded once) and the loop test re-bounds it; may_goto in
 * both loops. Same loop shapes as l3f (hint) for a direct comparison. */
#include "common.h"

u8 grid[1000][1000];

#define UZ(u, z) asm volatile("%0 = %1\n\t%0 -= %1" : "=&r"(z) : "r"(u));
#define L2F(N, M)							\
SEC("xdp") int l2f_##N##x##M(struct xdp_md *ctx)			\
{									\
	u64 u = bpf_get_prandom_u32(), z;				\
	UZ(u, z)							\
	NOUNROLL for (u64 i = z; i < N && can_loop; i++) {		\
		u64 ii = opaque(i), z2;					\
		UZ(u, z2)						\
		NOUNROLL for (u64 j = z2; j < M && can_loop; j++)	\
			grid[ii][j] = (u8)(i + j);			\
	}								\
	return 0;							\
}
L2F(10, 10) L2F(100, 100) L2F(1000, 1000)
