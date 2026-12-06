/* P2: a static (verifier-inlined) subprogram vs. a global (separately
 * verified) one, called from M call sites. */
#include "common.h"

u32 tbl[64];
u64 sink;

/* Some work: 8 data-dependent diamonds on imprecise values + one lookup. */
#define WORK(x)								\
	u32 h = (x) * 2654435761u, s = 0;				\
	for (int k = 0; k < 8; k++) {					\
		if (h & (1u << k))					\
			asm volatile("%0 += %1" : "+r"(s) : "r"(h));	\
		else							\
			asm volatile("%0 ^= %1" : "+r"(s) : "r"(h));	\
	}								\
	s += tbl[(x) & 63];

static __noinline int f_static(u32 x)
{
	WORK(x)
	return s;
}

__noinline int f_global(u32 x)
{
	WORK(x)
	return s;
}

/* Index used without a check inside the callee. */
static __noinline int g_static(u32 idx)
{
	return tbl[idx];
}

__noinline int g_global(u32 idx)
{
	return tbl[idx];
}

/* Bytecode-only fix: re-check inside the global function. */
__noinline int g_global_chk(u32 idx)
{
	if (idx >= 64)
		return 0;
	return tbl[idx];
}

#define CALLS1(f)  r += f(opaque(1u));
#define CALLS2(f)  CALLS1(f) r += f(opaque(2u));
#define CALLS4(f)  CALLS2(f) r += f(opaque(3u)); r += f(opaque(4u));
#define CALLS8(f)  CALLS4(f) CALLS4(f)
#define CALLS16(f) CALLS8(f) CALLS8(f)
#define CALLS32(f) CALLS16(f) CALLS16(f)
#define CALLS64(f) CALLS32(f) CALLS32(f)

#define P2(M)								\
SEC("xdp") int p2s_##M(struct xdp_md *ctx)				\
{ int r = 0; CALLS##M(f_static) sink = r; return 0; }			\
SEC("xdp") int p2g_##M(struct xdp_md *ctx)				\
{ int r = 0; CALLS##M(f_global) sink = r; return 0; }
P2(1) P2(2) P2(4) P2(8) P2(16) P2(32) P2(64)

/* callers pass a bounded index (0..63) computed at run time */
SEC("xdp") int p2_idx_static(struct xdp_md *ctx)
{
	u32 i = bpf_get_prandom_u32() & 63;

	sink = g_static(i);
	return 0;
}

SEC("xdp") int p2_idx_global(struct xdp_md *ctx)
{
	u32 i = bpf_get_prandom_u32() & 63;

	sink = g_global(i);
	return 0;
}

SEC("xdp") int p2_idx_global_chk(struct xdp_md *ctx)
{
	u32 i = bpf_get_prandom_u32() & 63;

	sink = g_global_chk(i);
	return 0;
}
