/* P1a: negative controls for the stack idiom on 6.12. The same diamonds as P1f, but the
 * round trip goes through an 8-byte ALIGNED stack position. An aligned store of a scalar
 * is a register spill (the verifier keeps the register state, narrow spills of values that
 * fit included), so the reload is NOT unknown and nothing is forgotten.
 *   sa4 : u32 store/load at fp-504 (aligned narrow spill)
 *   sa8 : u64 store/load at fp-512 (full spill)
 *   su4 : u32 at fp-500 (unaligned, STACK_MISC) = the working idiom, for reference */
#include "common.h"

u8 tab[1024];
u64 sink;

#define D_POW(k)							\
	if (rnd & (1u << (k)))						\
		asm volatile("%0 += %1" : "+r"(acc) : "i"(1 << (k)));	\
	else								\
		asm volatile("%0 += 0" : "+r"(acc));
#define F_SA4(k) asm volatile("*(u32 *)(r10 - 504) = %[x]\n\t"		\
			      "%[y] = *(u32 *)(r10 - 504)"		\
			      : [y] "=w"(acc) : [x] "w"(acc) : "memory");
#define F_SA8(k) asm volatile("*(u64 *)(r10 - 512) = %[x]\n\t"		\
			      "%[y] = *(u64 *)(r10 - 512)"		\
			      : [y] "=r"(acc) : [x] "r"(acc) : "memory");
#define F_SU4(k) asm volatile("*(u32 *)(r10 - 500) = %[x]\n\t"		\
			      "%[y] = *(u32 *)(r10 - 500)"		\
			      : [y] "=w"(acc) : [x] "w"(acc) : "memory");
#define REP4(D, b) D(b) D(b + 1) D(b + 2) D(b + 3)
#define DIAMONDS_8(D)  REP4(D, 0) REP4(D, 4)
#define DIAMONDS_16(D) DIAMONDS_8(D) REP4(D, 8) REP4(D, 12)
#define DIAMONDS_24(D) DIAMONDS_16(D) REP4(D, 16) REP4(D, 20)
#define D_sa4(k) D_POW(k) F_SA4(k)
#define D_sa8(k) D_POW(k) F_SA8(k)
#define D_su4(k) D_POW(k) F_SU4(k)

#define P1A(name, K, DEF)						\
SEC("xdp") int name##_##K(struct xdp_md *ctx)				\
{									\
	u64 rnd = bpf_get_prandom_u32(), acc = 0;			\
	DIAMONDS_##K(DEF)						\
	tab[acc & 1023] = 1;						\
	return 0;							\
}
#define ALLK(name, DEF) P1A(name, 8, DEF) P1A(name, 16, DEF) P1A(name, 24, DEF)
ALLK(pfa4, D_sa4) ALLK(pfa8, D_sa8) ALLK(pfu4, D_su4)
