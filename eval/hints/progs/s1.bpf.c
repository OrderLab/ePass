/* S1: CONTRACT hints for global subprograms. tab is the only global: the map
 * value is exactly 64 bytes. Stock verdicts in the comments. */
#include "common.h"

u8 tab[64];

/* global callee, argument range unknown to the verifier */
__noinline int g_pre(u32 idx)
{
	return tab[idx];
}

/* s1_pre_ok: all call sites pass idx < 64. Stock: REJECT (R2 unbounded
 * memory access inside g_pre). PRE [0,63] on r1: ACCEPT. */
SEC("xdp") int s1_pre_ok(struct xdp_md *ctx)
{
	u32 i = bpf_get_prandom_u32() & 63;

	return g_pre(i) + g_pre(7);
}

/* s1_pre_bad_site: one call site passes an unbounded value. Stock: REJECT.
 * PRE [0,63]: REJECT at the call site (contract violated). */
SEC("xdp") int s1_pre_bad_site(struct xdp_md *ctx)
{
	u32 i = bpf_get_prandom_u32() & 63;

	return g_pre(i) + g_pre(bpf_get_prandom_u32());
}

/* returns x & 63 / x & 255 */
__noinline u32 g_post_ok(u32 x)
{
	return x & 0x3f;
}

__noinline u32 g_post_bad(u32 x)
{
	return x & 0xff;
}

/* s1_post_ok: caller indexes tab with the result. Stock: REJECT (result is an
 * unknown scalar). POST [0,63] on r0: ACCEPT (checked at the callee exit). */
SEC("xdp") int s1_post_ok(struct xdp_md *ctx)
{
	return tab[g_post_ok(bpf_get_prandom_u32())];
}

/* s1_post_bad: callee returns up to 255. POST [0,63]: REJECT at the exit. */
SEC("xdp") int s1_post_bad(struct xdp_md *ctx)
{
	return tab[g_post_bad(bpf_get_prandom_u32())];
}

/* s1_both: PRE and POST on the same function: idx & 63 -> result 0..63 */
__noinline u32 g_both(u32 idx)
{
	return tab[idx] & 0x3f;
}

SEC("xdp") int s1_both(struct xdp_md *ctx)
{
	u32 a = bpf_get_prandom_u32() & 63;

	return tab[g_both(a)] + tab[g_both(3)];
}

/* s1_pre_prune: the argument is 5 on one path and 500 on the other, merged
 * right before the call. PRE [0,63] must reject the 500 path even if the
 * checkpoint at the merge was created while verifying the 5 path (the
 * contract check is a precise use of the argument). Stock: REJECT. */
SEC("xdp") int s1_pre_prune(struct xdp_md *ctx)
{
	u64 r = bpf_get_prandom_u32(), x;

	asm volatile(
	"%[x] = 500;\n"
	"if %[r] & 1 goto l0_%=;\n"
	"%[x] = 5;\n"
	"l0_%=:\n"
	: [x] "=&r"(x) : [r] "r"(r));
	return g_pre(x);
}
