/* P2n: nested call chains. c_k(x) calls c_{k+1} twice. A static callee is
 * re-verified once per call path (2^D times, pruning cannot share states
 * between different call chains); a global callee is verified once. */
#include "common.h"

u32 tbl[64];
u64 sink;

#define DECL(attr, sfx, k) attr int c_##sfx##_##k(u32 x);
#define BODY(attr, sfx, k, nxt)						\
	attr int c_##sfx##_##k(u32 x)					\
	{								\
		u32 s = x;						\
		if (x & 1)						\
			asm volatile("%0 += %1" : "+r"(s) : "r"(x));	\
		else							\
			asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));	\
		return c_##sfx##_##nxt(s) + c_##sfx##_##nxt(s + 1);	\
	}
#define ALL(attr, sfx)							\
	DECL(attr, sfx, 1) DECL(attr, sfx, 2) DECL(attr, sfx, 3)	\
	DECL(attr, sfx, 4) DECL(attr, sfx, 5) DECL(attr, sfx, 6)	\
	DECL(attr, sfx, 7) DECL(attr, sfx, 8) DECL(attr, sfx, 9)	\
	DECL(attr, sfx, 10) DECL(attr, sfx, 11) DECL(attr, sfx, 12)	\
	attr int c_##sfx##_12(u32 x) { return tbl[x & 63]; }		\
	BODY(attr, sfx, 11, 12) BODY(attr, sfx, 10, 11)			\
	BODY(attr, sfx, 9, 10) BODY(attr, sfx, 8, 9)			\
	BODY(attr, sfx, 7, 8) BODY(attr, sfx, 6, 7)			\
	BODY(attr, sfx, 5, 6) BODY(attr, sfx, 4, 5)			\
	BODY(attr, sfx, 3, 4) BODY(attr, sfx, 2, 3)			\
	BODY(attr, sfx, 1, 2)

#define STATIC static __noinline
#define GLOBAL __noinline
ALL(STATIC, s)
ALL(GLOBAL, g)

/* depth D entry: call chain starting at level 12-D */
#define ENTRY(D, st)							\
SEC("xdp") int p2n_##st##_##D(struct xdp_md *ctx)			\
{ sink = c_##st##_##D(bpf_get_prandom_u32()); return 0; }
#define ENTRIES(st) ENTRY(1, st) ENTRY(2, st) ENTRY(4, st) ENTRY(6, st) \
	ENTRY(8, st) ENTRY(10, st) ENTRY(11, st) ENTRY(12, st)
/* ENTRY(k): starts at level k, i.e. 12-k nested double calls remain */
ENTRIES(s)
ENTRIES(g)
