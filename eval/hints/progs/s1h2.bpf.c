/* S1h2: contract holes (exception callback, tail call, freplace). The branch
 * "r > 63" has its own instruction (the store to sink), so a POST contract
 * [0,63] on the callee makes it dead and the verifier hard-wires it away. */
#include "common.h"

u8 tab[64];
volatile u64 sink;

/* ---- (c) exception callback that is also called directly -------------------
 * g_exc is the exception callback of s1h_exc (verified ONCE, in exception-cb
 * mode, where neither the PRE assumption nor the POST check run) and is also
 * called directly. It returns up to 255. With CONTRACT_POST [0,63] the caller
 * assumes <= 63 and the branch below is dead. The POST range must not be
 * accepted for this function. */
#define __exception_cb(name) __attribute__((btf_decl_tag("exception_callback:" #name)))

__noinline int g_exc(u64 c)
{
	return c & 0xff;
}

SEC("xdp") __exception_cb(g_exc) int s1h_exc(struct xdp_md *ctx)
{
	u64 r = g_exc(bpf_get_prandom_u32());

	asm volatile("" : "+r"(r));
	if ((u32)r > 63)
		{ sink = 7; return 111; }
	return 222;
}

/* ---- (b) tail call inside a global subprogram -----------------------------
 * A successful tail call from a subprogram does not return to the next insn
 * of the subprogram: the target program's return value comes back as the
 * subprogram's result. g_tc itself returns rx_queue_index & 63 on every
 * path the verifier sees; CONTRACT_POST [0,63] holds there. */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, 4);
	__uint(value_size, 4);
} jmp SEC(".maps");

__noinline int g_tc(struct xdp_md *ctx)
{
	bpf_tail_call(ctx, &jmp, 0);
	return ctx->rx_queue_index & 0x3f;
}

SEC("xdp") int s1h_tc(struct xdp_md *ctx)
{
	u64 r = g_tc(ctx);

	asm volatile("" : "+r"(r));
	if ((u32)r > 63)
		{ sink = 7; return 111; }
	return 222;
}

SEC("xdp") int tc_target(struct xdp_md *ctx)
{
	return 1000;
}

/* ---- (d) freplace of a function with a POST contract ----------------------- */
__noinline int g_fr(u64 x)
{
	return x & 0x3f;
}

SEC("xdp") int s1h_frep(struct xdp_md *ctx)
{
	u64 r = g_fr(bpf_get_prandom_u32());

	asm volatile("" : "+r"(r));
	if ((u32)r > 63)
		{ sink = 7; return 111; }
	return 222;
}

/* exception callback that indexes with its cookie: a PRE contract on it would
 * be an assumption no call site checks (the runtime passes the cookie).
 * Note: the verifier refuses direct calls of an exception callback ("cannot
 * call exception cb directly"), so POST on it is never assumed by a caller. */
__noinline int g_exc2(u64 c)
{
	return tab[c];
}

SEC("xdp") __exception_cb(g_exc2) int s1h_exc2(struct xdp_md *ctx)
{
	return 0;
}

/* ---- (a) GENERALIZE at the first insn of a callback / a global subprogram ---
 * static callback of bpf_loop: the index register is an unknown scalar. A
 * GENERALIZE hint at its first insn that is narrower must be ignored. */
static int cb_idx(u64 i, void *ctx)
{
	return tab[i];
}

SEC("xdp") int s1h_cb(struct xdp_md *ctx)
{
	u64 x = 0;

	bpf_loop(1000, cb_idx, &x, 0);
	return 0;
}

/* ---- (c) a global function used both as a sync callback and called directly */
__noinline int g_cb(u64 i, void *ctx)
{
	return tab[i];
}

SEC("xdp") int s1h_gcb(struct xdp_md *ctx)
{
	u64 x = 0;

	bpf_loop(1000, g_cb, &x, 0);
	return g_cb(3, &x);
}
