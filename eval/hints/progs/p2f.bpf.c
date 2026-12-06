/* P2f: call chains of depth 7 below the entry (8 frames in total = the 6.12 limit), fan-out F per level.
 * static callees are verified once per call path (F^6 leaf visits), global callees once. */
#include "common.h"

u32 tbl[64];
u64 sink;

static __noinline int cs2_1(u32 x);
static __noinline int cs2_2(u32 x);
static __noinline int cs2_3(u32 x);
static __noinline int cs2_4(u32 x);
static __noinline int cs2_5(u32 x);
static __noinline int cs2_6(u32 x);
static __noinline int cs2_7(u32 x);
static __noinline int cs2_7(u32 x) { return tbl[x & 63]; }
static __noinline int cs2_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs2_7(s + 0) + cs2_7(s + 1);
}
static __noinline int cs2_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs2_6(s + 0) + cs2_6(s + 1);
}
static __noinline int cs2_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs2_5(s + 0) + cs2_5(s + 1);
}
static __noinline int cs2_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs2_4(s + 0) + cs2_4(s + 1);
}
static __noinline int cs2_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs2_3(s + 0) + cs2_3(s + 1);
}
static __noinline int cs2_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs2_2(s + 0) + cs2_2(s + 1);
}
SEC("xdp") int p2f_s2(struct xdp_md *ctx)
{ sink = cs2_1(bpf_get_prandom_u32()); return 0; }

__noinline int cg2_1(u32 x);
__noinline int cg2_2(u32 x);
__noinline int cg2_3(u32 x);
__noinline int cg2_4(u32 x);
__noinline int cg2_5(u32 x);
__noinline int cg2_6(u32 x);
__noinline int cg2_7(u32 x);
__noinline int cg2_7(u32 x) { return tbl[x & 63]; }
__noinline int cg2_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg2_7(s + 0) + cg2_7(s + 1);
}
__noinline int cg2_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg2_6(s + 0) + cg2_6(s + 1);
}
__noinline int cg2_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg2_5(s + 0) + cg2_5(s + 1);
}
__noinline int cg2_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg2_4(s + 0) + cg2_4(s + 1);
}
__noinline int cg2_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg2_3(s + 0) + cg2_3(s + 1);
}
__noinline int cg2_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg2_2(s + 0) + cg2_2(s + 1);
}
SEC("xdp") int p2f_g2(struct xdp_md *ctx)
{ sink = cg2_1(bpf_get_prandom_u32()); return 0; }

static __noinline int cs3_1(u32 x);
static __noinline int cs3_2(u32 x);
static __noinline int cs3_3(u32 x);
static __noinline int cs3_4(u32 x);
static __noinline int cs3_5(u32 x);
static __noinline int cs3_6(u32 x);
static __noinline int cs3_7(u32 x);
static __noinline int cs3_7(u32 x) { return tbl[x & 63]; }
static __noinline int cs3_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs3_7(s + 0) + cs3_7(s + 1) + cs3_7(s + 2);
}
static __noinline int cs3_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs3_6(s + 0) + cs3_6(s + 1) + cs3_6(s + 2);
}
static __noinline int cs3_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs3_5(s + 0) + cs3_5(s + 1) + cs3_5(s + 2);
}
static __noinline int cs3_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs3_4(s + 0) + cs3_4(s + 1) + cs3_4(s + 2);
}
static __noinline int cs3_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs3_3(s + 0) + cs3_3(s + 1) + cs3_3(s + 2);
}
static __noinline int cs3_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs3_2(s + 0) + cs3_2(s + 1) + cs3_2(s + 2);
}
SEC("xdp") int p2f_s3(struct xdp_md *ctx)
{ sink = cs3_1(bpf_get_prandom_u32()); return 0; }

__noinline int cg3_1(u32 x);
__noinline int cg3_2(u32 x);
__noinline int cg3_3(u32 x);
__noinline int cg3_4(u32 x);
__noinline int cg3_5(u32 x);
__noinline int cg3_6(u32 x);
__noinline int cg3_7(u32 x);
__noinline int cg3_7(u32 x) { return tbl[x & 63]; }
__noinline int cg3_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg3_7(s + 0) + cg3_7(s + 1) + cg3_7(s + 2);
}
__noinline int cg3_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg3_6(s + 0) + cg3_6(s + 1) + cg3_6(s + 2);
}
__noinline int cg3_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg3_5(s + 0) + cg3_5(s + 1) + cg3_5(s + 2);
}
__noinline int cg3_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg3_4(s + 0) + cg3_4(s + 1) + cg3_4(s + 2);
}
__noinline int cg3_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg3_3(s + 0) + cg3_3(s + 1) + cg3_3(s + 2);
}
__noinline int cg3_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg3_2(s + 0) + cg3_2(s + 1) + cg3_2(s + 2);
}
SEC("xdp") int p2f_g3(struct xdp_md *ctx)
{ sink = cg3_1(bpf_get_prandom_u32()); return 0; }

static __noinline int cs4_1(u32 x);
static __noinline int cs4_2(u32 x);
static __noinline int cs4_3(u32 x);
static __noinline int cs4_4(u32 x);
static __noinline int cs4_5(u32 x);
static __noinline int cs4_6(u32 x);
static __noinline int cs4_7(u32 x);
static __noinline int cs4_7(u32 x) { return tbl[x & 63]; }
static __noinline int cs4_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs4_7(s + 0) + cs4_7(s + 1) + cs4_7(s + 2) + cs4_7(s + 3);
}
static __noinline int cs4_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs4_6(s + 0) + cs4_6(s + 1) + cs4_6(s + 2) + cs4_6(s + 3);
}
static __noinline int cs4_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs4_5(s + 0) + cs4_5(s + 1) + cs4_5(s + 2) + cs4_5(s + 3);
}
static __noinline int cs4_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs4_4(s + 0) + cs4_4(s + 1) + cs4_4(s + 2) + cs4_4(s + 3);
}
static __noinline int cs4_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs4_3(s + 0) + cs4_3(s + 1) + cs4_3(s + 2) + cs4_3(s + 3);
}
static __noinline int cs4_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs4_2(s + 0) + cs4_2(s + 1) + cs4_2(s + 2) + cs4_2(s + 3);
}
SEC("xdp") int p2f_s4(struct xdp_md *ctx)
{ sink = cs4_1(bpf_get_prandom_u32()); return 0; }

__noinline int cg4_1(u32 x);
__noinline int cg4_2(u32 x);
__noinline int cg4_3(u32 x);
__noinline int cg4_4(u32 x);
__noinline int cg4_5(u32 x);
__noinline int cg4_6(u32 x);
__noinline int cg4_7(u32 x);
__noinline int cg4_7(u32 x) { return tbl[x & 63]; }
__noinline int cg4_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg4_7(s + 0) + cg4_7(s + 1) + cg4_7(s + 2) + cg4_7(s + 3);
}
__noinline int cg4_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg4_6(s + 0) + cg4_6(s + 1) + cg4_6(s + 2) + cg4_6(s + 3);
}
__noinline int cg4_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg4_5(s + 0) + cg4_5(s + 1) + cg4_5(s + 2) + cg4_5(s + 3);
}
__noinline int cg4_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg4_4(s + 0) + cg4_4(s + 1) + cg4_4(s + 2) + cg4_4(s + 3);
}
__noinline int cg4_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg4_3(s + 0) + cg4_3(s + 1) + cg4_3(s + 2) + cg4_3(s + 3);
}
__noinline int cg4_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg4_2(s + 0) + cg4_2(s + 1) + cg4_2(s + 2) + cg4_2(s + 3);
}
SEC("xdp") int p2f_g4(struct xdp_md *ctx)
{ sink = cg4_1(bpf_get_prandom_u32()); return 0; }

static __noinline int cs6_1(u32 x);
static __noinline int cs6_2(u32 x);
static __noinline int cs6_3(u32 x);
static __noinline int cs6_4(u32 x);
static __noinline int cs6_5(u32 x);
static __noinline int cs6_6(u32 x);
static __noinline int cs6_7(u32 x);
static __noinline int cs6_7(u32 x) { return tbl[x & 63]; }
static __noinline int cs6_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs6_7(s + 0) + cs6_7(s + 1) + cs6_7(s + 2) + cs6_7(s + 3) + cs6_7(s + 4) + cs6_7(s + 5);
}
static __noinline int cs6_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs6_6(s + 0) + cs6_6(s + 1) + cs6_6(s + 2) + cs6_6(s + 3) + cs6_6(s + 4) + cs6_6(s + 5);
}
static __noinline int cs6_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs6_5(s + 0) + cs6_5(s + 1) + cs6_5(s + 2) + cs6_5(s + 3) + cs6_5(s + 4) + cs6_5(s + 5);
}
static __noinline int cs6_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs6_4(s + 0) + cs6_4(s + 1) + cs6_4(s + 2) + cs6_4(s + 3) + cs6_4(s + 4) + cs6_4(s + 5);
}
static __noinline int cs6_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs6_3(s + 0) + cs6_3(s + 1) + cs6_3(s + 2) + cs6_3(s + 3) + cs6_3(s + 4) + cs6_3(s + 5);
}
static __noinline int cs6_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs6_2(s + 0) + cs6_2(s + 1) + cs6_2(s + 2) + cs6_2(s + 3) + cs6_2(s + 4) + cs6_2(s + 5);
}
SEC("xdp") int p2f_s6(struct xdp_md *ctx)
{ sink = cs6_1(bpf_get_prandom_u32()); return 0; }

__noinline int cg6_1(u32 x);
__noinline int cg6_2(u32 x);
__noinline int cg6_3(u32 x);
__noinline int cg6_4(u32 x);
__noinline int cg6_5(u32 x);
__noinline int cg6_6(u32 x);
__noinline int cg6_7(u32 x);
__noinline int cg6_7(u32 x) { return tbl[x & 63]; }
__noinline int cg6_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg6_7(s + 0) + cg6_7(s + 1) + cg6_7(s + 2) + cg6_7(s + 3) + cg6_7(s + 4) + cg6_7(s + 5);
}
__noinline int cg6_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg6_6(s + 0) + cg6_6(s + 1) + cg6_6(s + 2) + cg6_6(s + 3) + cg6_6(s + 4) + cg6_6(s + 5);
}
__noinline int cg6_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg6_5(s + 0) + cg6_5(s + 1) + cg6_5(s + 2) + cg6_5(s + 3) + cg6_5(s + 4) + cg6_5(s + 5);
}
__noinline int cg6_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg6_4(s + 0) + cg6_4(s + 1) + cg6_4(s + 2) + cg6_4(s + 3) + cg6_4(s + 4) + cg6_4(s + 5);
}
__noinline int cg6_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg6_3(s + 0) + cg6_3(s + 1) + cg6_3(s + 2) + cg6_3(s + 3) + cg6_3(s + 4) + cg6_3(s + 5);
}
__noinline int cg6_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg6_2(s + 0) + cg6_2(s + 1) + cg6_2(s + 2) + cg6_2(s + 3) + cg6_2(s + 4) + cg6_2(s + 5);
}
SEC("xdp") int p2f_g6(struct xdp_md *ctx)
{ sink = cg6_1(bpf_get_prandom_u32()); return 0; }

static __noinline int cs8_1(u32 x);
static __noinline int cs8_2(u32 x);
static __noinline int cs8_3(u32 x);
static __noinline int cs8_4(u32 x);
static __noinline int cs8_5(u32 x);
static __noinline int cs8_6(u32 x);
static __noinline int cs8_7(u32 x);
static __noinline int cs8_7(u32 x) { return tbl[x & 63]; }
static __noinline int cs8_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs8_7(s + 0) + cs8_7(s + 1) + cs8_7(s + 2) + cs8_7(s + 3) + cs8_7(s + 4) + cs8_7(s + 5) + cs8_7(s + 6) + cs8_7(s + 7);
}
static __noinline int cs8_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs8_6(s + 0) + cs8_6(s + 1) + cs8_6(s + 2) + cs8_6(s + 3) + cs8_6(s + 4) + cs8_6(s + 5) + cs8_6(s + 6) + cs8_6(s + 7);
}
static __noinline int cs8_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs8_5(s + 0) + cs8_5(s + 1) + cs8_5(s + 2) + cs8_5(s + 3) + cs8_5(s + 4) + cs8_5(s + 5) + cs8_5(s + 6) + cs8_5(s + 7);
}
static __noinline int cs8_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs8_4(s + 0) + cs8_4(s + 1) + cs8_4(s + 2) + cs8_4(s + 3) + cs8_4(s + 4) + cs8_4(s + 5) + cs8_4(s + 6) + cs8_4(s + 7);
}
static __noinline int cs8_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs8_3(s + 0) + cs8_3(s + 1) + cs8_3(s + 2) + cs8_3(s + 3) + cs8_3(s + 4) + cs8_3(s + 5) + cs8_3(s + 6) + cs8_3(s + 7);
}
static __noinline int cs8_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cs8_2(s + 0) + cs8_2(s + 1) + cs8_2(s + 2) + cs8_2(s + 3) + cs8_2(s + 4) + cs8_2(s + 5) + cs8_2(s + 6) + cs8_2(s + 7);
}
SEC("xdp") int p2f_s8(struct xdp_md *ctx)
{ sink = cs8_1(bpf_get_prandom_u32()); return 0; }

__noinline int cg8_1(u32 x);
__noinline int cg8_2(u32 x);
__noinline int cg8_3(u32 x);
__noinline int cg8_4(u32 x);
__noinline int cg8_5(u32 x);
__noinline int cg8_6(u32 x);
__noinline int cg8_7(u32 x);
__noinline int cg8_7(u32 x) { return tbl[x & 63]; }
__noinline int cg8_6(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg8_7(s + 0) + cg8_7(s + 1) + cg8_7(s + 2) + cg8_7(s + 3) + cg8_7(s + 4) + cg8_7(s + 5) + cg8_7(s + 6) + cg8_7(s + 7);
}
__noinline int cg8_5(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg8_6(s + 0) + cg8_6(s + 1) + cg8_6(s + 2) + cg8_6(s + 3) + cg8_6(s + 4) + cg8_6(s + 5) + cg8_6(s + 6) + cg8_6(s + 7);
}
__noinline int cg8_4(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg8_5(s + 0) + cg8_5(s + 1) + cg8_5(s + 2) + cg8_5(s + 3) + cg8_5(s + 4) + cg8_5(s + 5) + cg8_5(s + 6) + cg8_5(s + 7);
}
__noinline int cg8_3(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg8_4(s + 0) + cg8_4(s + 1) + cg8_4(s + 2) + cg8_4(s + 3) + cg8_4(s + 4) + cg8_4(s + 5) + cg8_4(s + 6) + cg8_4(s + 7);
}
__noinline int cg8_2(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg8_3(s + 0) + cg8_3(s + 1) + cg8_3(s + 2) + cg8_3(s + 3) + cg8_3(s + 4) + cg8_3(s + 5) + cg8_3(s + 6) + cg8_3(s + 7);
}
__noinline int cg8_1(u32 x)
{
	u32 s = x;
	if (x & 1)
		asm volatile("%0 += %1" : "+r"(s) : "r"(x));
	else
		asm volatile("%0 ^= %1" : "+r"(s) : "r"(x));
	return cg8_2(s + 0) + cg8_2(s + 1) + cg8_2(s + 2) + cg8_2(s + 3) + cg8_2(s + 4) + cg8_2(s + 5) + cg8_2(s + 6) + cg8_2(s + 7);
}
SEC("xdp") int p2f_g8(struct xdp_md *ctx)
{ sink = cg8_1(bpf_get_prandom_u32()); return 0; }

