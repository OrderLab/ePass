/* L6: a loop carrying a second bounded variable (an offset advanced by an
 * unknown length, re-checked against MAX, used as an index). */
#include "common.h"

u8 buf[1 << 19];
u8 lens[256];

/* No counter: the loop is bounded only by may_goto and off > MAX. */
#define L6A(MAX)						\
SEC("xdp") int l6a_##MAX(struct xdp_md *ctx)			\
{								\
	u32 off = 0;						\
	NOUNROLL while (can_loop) {				\
		u32 len = lens[off & 255];			\
		if (len > 16)					\
			break;					\
		off += len;					\
		if (off > MAX)					\
			break;					\
		buf[off] = 1;					\
	}							\
	return 0;						\
}
/* With a counted outer bound: for (i = 0; i < N && can_loop; i++) */
#define L6B(MAX, N)						\
SEC("xdp") int l6b_##MAX##_##N(struct xdp_md *ctx)		\
{								\
	u32 off = 0;						\
	NOUNROLL for (u32 i = 0; i < N && can_loop; i++) {	\
		u32 len = lens[i & 255];			\
		if (len > 16)					\
			break;					\
		off += len;					\
		if (off > MAX)					\
			break;					\
		buf[off] = 1;					\
	}							\
	return 0;						\
}
/* Same without may_goto */
#define L6C(MAX, N)						\
SEC("xdp") int l6c_##MAX##_##N(struct xdp_md *ctx)		\
{								\
	u32 off = 0;						\
	NOUNROLL for (u32 i = 0; i < N; i++) {			\
		u32 len = lens[i & 255];			\
		if (len > 16)					\
			break;					\
		off += len;					\
		if (off > MAX)					\
			break;					\
		buf[off] = 1;					\
	}							\
	return 0;						\
}
L6A(256) L6A(1024) L6A(4096) L6A(16384) L6A(65535)
L6B(4096, 100) L6B(4096, 1000) L6B(4096, 10000)
L6C(4096, 100) L6C(4096, 1000) L6C(4096, 10000)

/* L6A with bigger MAX: more than 8192 iterations of the early-exit loop */
L6A(131072) L6A(262144)
/* L6D: the carried offset flows through a half stack slot (STACK_MISC) and is
 * re-checked: off is an unknown scalar at the loop head, O(body). */
#define L6D(MAX)						\
SEC("xdp") int l6d_##MAX(struct xdp_md *ctx)			\
{								\
	u32 off = 0;						\
	NOUNROLL while (can_loop) {				\
		u32 len = lens[off & 255];			\
		if (len > 16)					\
			break;					\
		off += len;					\
		asm volatile("*(u32 *)(r10 - 500) = %[x]\n\t"	\
			     "%[y] = *(u32 *)(r10 - 500)"	\
			     : [y] "=w"(off) : [x] "w"(off) : "memory");	\
		if (off > MAX)					\
			break;					\
		buf[off] = 1;					\
	}							\
	return 0;						\
}
L6D(4096) L6D(65535) L6D(262144)
