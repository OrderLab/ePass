/* P1: path explosion without loops. K sequential if/else diamonds on
 * independent random bits; each diamond adds one of two constants to an
 * accumulator. */
#include "common.h"

u8 tab[1024];
u64 sink;

/* acc += bit k set ? 2^k : 0. All 2^K accumulator values are distinct. */
#define D_POW(k)							\
	if (rnd & (1u << (k)))						\
		asm volatile("%0 += %1" : "+r"(acc) : "i"(1 << (k)));	\
	else								\
		asm volatile("%0 += 0" : "+r"(acc));
/* acc += bit k set ? 1 : 0. Only k+1 distinct accumulator values. */
#define D_ONE(k)							\
	if (rnd & (1u << (k)))						\
		asm volatile("%0 += 1" : "+r"(acc));			\
	else								\
		asm volatile("%0 += 0" : "+r"(acc));

#define REP4(D, b) D(b) D(b + 1) D(b + 2) D(b + 3)
#define DIAMONDS_4(D)  REP4(D, 0)
#define DIAMONDS_8(D)  DIAMONDS_4(D) REP4(D, 4)
#define DIAMONDS_12(D) DIAMONDS_8(D) REP4(D, 8)
#define DIAMONDS_16(D) DIAMONDS_12(D) REP4(D, 12)
#define DIAMONDS_20(D) DIAMONDS_16(D) REP4(D, 16)
#define DIAMONDS_24(D) DIAMONDS_20(D) REP4(D, 20)
#define DIAMONDS_28(D) DIAMONDS_24(D) REP4(D, 24)
#define DIAMONDS_6(D)  DIAMONDS_4(D) D(4) D(5)
#define DIAMONDS_10(D) DIAMONDS_8(D) D(8) D(9)
#define DIAMONDS_14(D) DIAMONDS_12(D) D(12) D(13)
#define DIAMONDS_15(D) DIAMONDS_14(D) D(14)
#define DIAMONDS_17(D) DIAMONDS_16(D) D(16)
#define DIAMONDS_18(D) DIAMONDS_16(D) D(16) D(17)

/* x: accumulator used as an array index (precise) */
#define P1X(K)								\
SEC("xdp") int p1x_##K(struct xdp_md *ctx)				\
{									\
	u64 rnd = bpf_get_prandom_u32(), acc = 0;			\
	DIAMONDS_##K(D_POW)						\
	tab[acc & 1023] = 1;						\
	return 0;							\
}
/* u: accumulator only stored (never precise) */
#define P1U(K)								\
SEC("xdp") int p1u_##K(struct xdp_md *ctx)				\
{									\
	u64 rnd = bpf_get_prandom_u32(), acc = 0;			\
	DIAMONDS_##K(D_POW)						\
	sink = acc;							\
	return 0;							\
}
/* s: precise, but values collide (acc += 0/1) */
#define P1S(K)								\
SEC("xdp") int p1s_##K(struct xdp_md *ctx)				\
{									\
	u64 rnd = bpf_get_prandom_u32(), acc = 0;			\
	DIAMONDS_##K(D_ONE)						\
	tab[acc & 1023] = 1;						\
	return 0;							\
}

P1X(4) P1X(6) P1X(8) P1X(10) P1X(12) P1X(14) P1X(15) P1X(16) P1X(17) P1X(18) P1X(20) P1X(24)
P1U(4) P1U(8) P1U(12) P1U(16) P1U(20) P1U(24)
P1S(4) P1S(8) P1S(12) P1S(16) P1S(20) P1S(24)

/* l: like x, but the accumulator is laundered through a half stack slot after
 * every diamond (bytecode-only fix; acc & 1023 keeps the access safe). */
#define D_POW_L(k) D_POW(k)						\
	asm volatile("*(u32 *)(r10 - 500) = %[x]\n\t"			\
		     "%[y] = *(u32 *)(r10 - 500)"			\
		     : [y] "=w"(acc) : [x] "w"(acc) : "memory");
#define P1L(K)								\
SEC("xdp") int p1l_##K(struct xdp_md *ctx)				\
{									\
	u64 rnd = bpf_get_prandom_u32(), acc = 0;			\
	DIAMONDS_##K(D_POW_L)						\
	tab[acc & 1023] = 1;						\
	return 0;							\
}
P1L(4) P1L(8) P1L(12) P1L(16) P1L(20) P1L(24) P1L(28)
