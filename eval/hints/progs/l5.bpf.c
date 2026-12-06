/* L5: "index laundering" idioms that keep the loop counter imprecise,
 * combined with may_goto. */
#include "common.h"

u8 arr[1 << 20];
u32 gi;			/* laundering slot in .bss */
volatile u32 zero;	/* always 0 at run time, unknown to the verifier */

/* a1: launder through a global, but keep the i < N loop test */
#define L5A1(N)							\
SEC("xdp") int l5a1_##N(struct xdp_md *ctx)			\
{								\
	NOUNROLL for (u32 i = 0; i < N && can_loop; i++) {	\
		gi = i;						\
		u32 j = *(volatile u32 *)&gi;			\
		if (j >= N)					\
			break;					\
		arr[j] = (u8)j;					\
	}							\
	return 0;						\
}
/* a2: launder through a global; the only exit test is on the copy */
#define L5A2(N)							\
SEC("xdp") int l5a2_##N(struct xdp_md *ctx)			\
{								\
	u32 i = 0;						\
	NOUNROLL while (can_loop) {				\
		gi = i;						\
		u32 j = *(volatile u32 *)&gi;			\
		if (j >= N)					\
			break;					\
		arr[j] = (u8)j;					\
		i++;						\
	}							\
	return 0;						\
}
/* b2: launder through a stack slot that is not 8-byte aligned (fp-500):
 * the 4-byte store makes it STACK_MISC, the fill is an unknown scalar. */
#define LAUNDER_STACK(i) ({					\
	u32 __j;						\
	asm volatile("*(u32 *)(r10 - 500) = %[x]\n\t"		\
		     "%[y] = *(u32 *)(r10 - 500)"		\
		     : [y] "=w"(__j) : [x] "w"(i) : "memory");	\
	__j; })
#define L5B2(N)							\
SEC("xdp") int l5b2_##N(struct xdp_md *ctx)			\
{								\
	u32 i = 0;						\
	NOUNROLL while (can_loop) {				\
		u32 j = LAUNDER_STACK(i);			\
		if (j >= N)					\
			break;					\
		arr[j] = (u8)j;					\
		i++;						\
	}							\
	return 0;						\
}
/* b1: stack laundering but keep the i < N loop test */
#define L5B1(N)							\
SEC("xdp") int l5b1_##N(struct xdp_md *ctx)			\
{								\
	NOUNROLL for (u32 i = 0; i < N && can_loop; i++) {	\
		u32 j = LAUNDER_STACK(i);			\
		if (j >= N)					\
			break;					\
		arr[j] = (u8)j;					\
	}							\
	return 0;						\
}
/* c1: launder only the initial value (i = zero): the classic selftest trick */
#define L5C1(N)							\
SEC("xdp") int l5c1_##N(struct xdp_md *ctx)			\
{								\
	NOUNROLL for (u32 i = zero; i < N && can_loop; i++)	\
		arr[i] = (u8)i;					\
	return 0;						\
}
/* c0: same without may_goto */
#define L5C0(N)							\
SEC("xdp") int l5c0_##N(struct xdp_md *ctx)			\
{								\
	NOUNROLL for (u32 i = zero; i < N; i++)			\
		arr[i] = (u8)i;					\
	return 0;						\
}

/* d1: sound "unknown zero": z = u - u on two copies of an unknown value (the
 * verifier does not link the copies for BPF_SUB); i starts as an unknown
 * scalar, the loop test re-bounds it. No memory, no map, no semantic change. */
#define UNKNOWN_ZERO() ({						\
	u64 __u = bpf_get_prandom_u32(), __z;				\
	asm volatile("%[z] = %[u]\n\t%[z] -= %[u]" : [z] "=&r"(__z) : [u] "r"(__u)); \
	__z; })
#define L5D1(N)							\
SEC("xdp") int l5d1_##N(struct xdp_md *ctx)			\
{								\
	NOUNROLL for (u64 i = UNKNOWN_ZERO(); i < N && can_loop; i++)	\
		arr[i] = (u8)i;					\
	return 0;						\
}
/* d0: same without may_goto */
#define L5D0(N)							\
SEC("xdp") int l5d0_##N(struct xdp_md *ctx)			\
{								\
	NOUNROLL for (u64 i = UNKNOWN_ZERO(); i < N; i++)	\
		arr[i] = (u8)i;					\
	return 0;						\
}
L5D1(100) L5D1(1000) L5D1(100000) L5D1(1000000)
L5D0(100) L5D0(1000) L5D0(100000)

L5A1(100) L5A1(1000) L5A1(100000)
L5A2(100) L5A2(1000) L5A2(100000) L5A2(1000000)
L5B1(100) L5B1(1000) L5B1(100000)
L5B2(100) L5B2(1000) L5B2(100000) L5B2(1000000)
L5C1(100) L5C1(1000) L5C1(100000) L5C1(1000000)
L5C0(100) L5C0(1000) L5C0(10000) L5C0(100000)
