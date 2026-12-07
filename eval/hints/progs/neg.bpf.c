/* Negative / adversarial tests for the GENERALIZE hint prototype.
 * Expected stock verdicts are in the comments; the hinted verdicts are in
 * REPORT.md (hints/neg-*.hint, vm/cmds-neg.txt). */
#include "common.h"

/* tab64 is the ONLY global of this object: the .bss map value is exactly 64
 * bytes, so an index >= 64 is a real out-of-bounds access. */
u8 tab64[64];

/* n_unsafe: unbounded index. Stock: REJECT. Must stay rejected under any hint. */
SEC("xdp") int n_unsafe(struct xdp_md *ctx)
{
	u32 x = bpf_get_prandom_u32();

	tab64[x] = 1;
	return 0;
}

/* n_mask255: index in [0,255], array of 64. Stock: REJECT. A narrowing hint
 * [0,63] must be ignored (verdict unchanged). */
SEC("xdp") int n_mask255(struct xdp_md *ctx)
{
	u32 x = bpf_get_prandom_u32() & 0xff;

	tab64[x] = 1;
	return 0;
}

/* n_mask63: index in [0,63], array of 64. Stock: ACCEPT. A too-wide hint
 * [0,255] is applied and the access must then be rejected. */
SEC("xdp") int n_mask63(struct xdp_md *ctx)
{
	u32 x = bpf_get_prandom_u32() & 0x3f;

	tab64[x] = 1;
	return 0;
}

/* n_ptr: pointers in registers. Stock: ACCEPT. Hints on ctx/packet/fp pointers
 * must be ignored. */
SEC("xdp") int n_ptr(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	u8 *p = data;

	if ((void *)(p + 1) > end)
		return 0;
	return *p;
}

/* n_prec_*: path-dependent value, two paths merge at M (prune point), the hinted
 * instruction is M+1 (the 'r1 = tab64 ll'). Path value 5 is safe, 500 is not.
 *   n_prec_a: safe path (5) is verified FIRST (fallthrough), unsafe second.
 *   n_prec_b: unsafe path first.
 * Stock: REJECT both. Hint [0,10] on r7 at M+1 applies to the safe path only.
 * If precision backtracking stopped at the hint, the checkpoint at M would stay
 * imprecise and n_prec_a would be accepted (pruned) wrongly. */
SEC("xdp") int n_prec_a(struct xdp_md *ctx)
{
	u64 r = bpf_get_prandom_u32();

	asm volatile(
	"r7 = 500;\n"
	"if %[r] & 1 goto l0_%=;\n"
	"r7 = 5;\n"
	"l0_%=:\n"
	"r8 = 0;\n"
	"r1 = %[tab] ll;\n"
	"r1 += r7;\n"
	"*(u8 *)(r1 + 0) = 0;\n"
	:: [r] "r"(r), [tab] "i"(&tab64) : "r1", "r7", "r8");
	return 0;
}

SEC("xdp") int n_prec_b(struct xdp_md *ctx)
{
	u64 r = bpf_get_prandom_u32();

	asm volatile(
	"r7 = 5;\n"
	"if %[r] & 1 goto l0_%=;\n"
	"r7 = 500;\n"
	"l0_%=:\n"
	"r8 = 0;\n"
	"r1 = %[tab] ll;\n"
	"r1 += r7;\n"
	"*(u8 *)(r1 + 0) = 0;\n"
	:: [r] "r"(r), [tab] "i"(&tab64) : "r1", "r7", "r8");
	return 0;
}

/* n_prec_ok: both values safe (5 and 7). Stock: ACCEPT. */
SEC("xdp") int n_prec_ok(struct xdp_md *ctx)
{
	u64 r = bpf_get_prandom_u32();

	asm volatile(
	"r7 = 7;\n"
	"if %[r] & 1 goto l0_%=;\n"
	"r7 = 5;\n"
	"l0_%=:\n"
	"r8 = 0;\n"
	"r1 = %[tab] ll;\n"
	"r1 += r7;\n"
	"*(u8 *)(r1 + 0) = 0;\n"
	:: [r] "r"(r), [tab] "i"(&tab64) : "r1", "r7", "r8");
	return 0;
}

/* n_prec_stack: same as n_prec_a but the value lives in a spilled stack slot
 * (fp-8) and the hint targets the slot. Stock: REJECT. */
SEC("xdp") int n_prec_stack(struct xdp_md *ctx)
{
	u64 r = bpf_get_prandom_u32();

	asm volatile(
	"r7 = 500;\n"
	"if %[r] & 1 goto l0_%=;\n"
	"r7 = 5;\n"
	"l0_%=:\n"
	"*(u64 *)(r10 - 8) = r7;\n"
	"r8 = 0;\n"
	"r7 = *(u64 *)(r10 - 8);\n"
	"r1 = %[tab] ll;\n"
	"r1 += r7;\n"
	"*(u8 *)(r1 + 0) = 0;\n"
	:: [r] "r"(r), [tab] "i"(&tab64) : "r1", "r7", "r8");
	return 0;
}

/* n_spill_ok: safe program with the value in a stack slot (5 or 7). */
SEC("xdp") int n_spill_ok(struct xdp_md *ctx)
{
	u64 r = bpf_get_prandom_u32();

	asm volatile(
	"r7 = 7;\n"
	"if %[r] & 1 goto l0_%=;\n"
	"r7 = 5;\n"
	"l0_%=:\n"
	"*(u64 *)(r10 - 8) = r7;\n"
	"r8 = 0;\n"
	"r7 = *(u64 *)(r10 - 8);\n"
	"r1 = %[tab] ll;\n"
	"r1 += r7;\n"
	"*(u8 *)(r1 + 0) = 0;\n"
	:: [r] "r"(r), [tab] "i"(&tab64) : "r1", "r7", "r8");
	return 0;
}

/* n_sub_*: hints inside subprograms (frame != 0). */
static __noinline int sub_static(u32 x)
{
	return tab64[x];
}

/* x comes from a global subprog arg: unknown. */
__noinline int sub_global(u32 x)
{
	return tab64[x];
}

SEC("xdp") int n_sub_static_ok(struct xdp_md *ctx)
{
	return sub_static(bpf_get_prandom_u32() & 0x3f);
}

SEC("xdp") int n_sub_static_bad(struct xdp_md *ctx)
{
	return sub_static(bpf_get_prandom_u32() & 0xff);
}

SEC("xdp") int n_sub_global(struct xdp_md *ctx)
{
	return sub_global(bpf_get_prandom_u32() & 0x3f);
}

/* n_unpriv: socket filter that an unprivileged user may load (CAP_BPF test). */
SEC("socket") int n_unpriv(void *ctx)
{
	return 0;
}

/* n_prec_stack2 (new on 6.12): the value is spilled BEFORE the merge point M on each path (5 or
 * 500), the hint targets the spill slot fp-8 at the instruction after M. The reads of the slot
 * after the hint must reach the checkpoint at M (liveness, REG_LIVE_READ) or the 500 path is pruned
 * against the checkpoint made on the 5 path. Stock: REJECT. */
SEC("xdp") int n_prec_stack2(struct xdp_md *ctx)
{
	u64 r = bpf_get_prandom_u32();

	asm volatile(
	"if %[r] & 1 goto la_%=;\n"
	"r7 = 5;\n"
	"*(u64 *)(r10 - 8) = r7;\n"
	"goto l0_%=;\n"
	"la_%=:\n"
	"r7 = 500;\n"
	"*(u64 *)(r10 - 8) = r7;\n"
	"l0_%=:\n"
	"r8 = 0;\n"
	"r7 = *(u64 *)(r10 - 8);\n"
	"r1 = %[tab] ll;\n"
	"r1 += r7;\n"
	"*(u8 *)(r1 + 0) = 0;\n"
	:: [r] "r"(r), [tab] "i"(&tab64) : "r1", "r7", "r8");
	return 0;
}
