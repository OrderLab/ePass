/* macros shared by p1f.bpf.c and p1v.bpf.c */
#pragma once
#define D_POW(k)							\
	if (rnd & (1u << (k)))						\
		asm volatile("%0 += %1" : "+r"(acc) : "i"(1 << (k)));	\
	else								\
		asm volatile("%0 += 0" : "+r"(acc));

#define F_S(k) asm volatile("*(u32 *)(r10 - 500) = %[x]\n\t"		\
			    "%[y] = *(u32 *)(r10 - 500)"		\
			    : [y] "=w"(acc) : [x] "w"(acc) : "memory");
#define F_G(k) do { gl = acc; acc = gl; } while (0);
#define F_X(k) asm volatile("%0 ^= %1\n\t%0 ^= %1" : "+r"(acc) : "r"(u));
#define F_M(k) asm volatile("%0 &= %1" : "+r"(acc) : "i"((1ull << ((k) + 1)) - 1));
#define F_C(k) if (acc > ((1ull << ((k) + 1)) - 1)) return 0;

#define REP4(D, b) D(b) D(b + 1) D(b + 2) D(b + 3)
#define DIAMONDS_8(D)  REP4(D, 0) REP4(D, 4)
#define DIAMONDS_16(D) DIAMONDS_8(D) REP4(D, 8) REP4(D, 12)
#define DIAMONDS_24(D) DIAMONDS_16(D) REP4(D, 16) REP4(D, 20)
#define DIAMONDS_28(D) DIAMONDS_24(D) REP4(D, 24)

#define D_none(k) D_POW(k)
#define D_s(k)    D_POW(k) F_S(k)
#define D_sm(k)   D_POW(k) F_S(k) F_M(k)
#define D_sc(k)   D_POW(k) F_S(k) F_C(k)
#define D_g(k)    D_POW(k) F_G(k)
#define D_gm(k)   D_POW(k) F_G(k) F_M(k)
#define D_gc(k)   D_POW(k) F_G(k) F_C(k)
#define D_x(k)    D_POW(k) F_X(k)
#define D_xm(k)   D_POW(k) F_X(k) F_M(k)
#define D_xc(k)   D_POW(k) F_X(k) F_C(k)
#define D_m(k)    D_POW(k) F_M(k)

