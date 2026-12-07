/* S1h: adversarial programs for CONTRACT hints on global subprograms.
 * tab is the only global (64-byte map value). The global callees are naked
 * asm functions so that the first instruction of the function is a loop
 * header (a back edge targets the callee's insn 0). */
#include "common.h"

u8 tab[64];

#define __naked __attribute__((naked))
#define __imm(name) [name] "i"(BPF_FUNC_##name)

/* g_loop_mg: first insn = may_goto = loop header. r1 (arg) is narrowed by
 * CONTRACT_PRE [0,63] on entry; the back edge re-enters with an UNKNOWN r1
 * (prandom). Callers pass 5. If the hint is applied at every visit of insn 0
 * the unknown r1 is narrowed without any check: out-of-bounds store accepted. */
__noinline int g_loop_mg(u64 idx)
{
	register u64 r1_ asm("r1") = idx;

	asm volatile(
	"l0_%=:\n"
	"may_goto l1_%=;\n"
	"r2 = %[tab] ll;\n"
	"r2 += r1;\n"
	"*(u8 *)(r2 + 0) = 0;\n"
	"call %[get_prandom_u32];\n"
	"r1 = r0;\n"
	"goto l0_%=;\n"
	"l1_%=:\n"
	:: "r"(r1_), [tab] "i"(&tab), __imm(get_prandom_u32) : "memory");
	return 0;
}

/* g_loop_nomg: same without may_goto: a stack flag makes the second arrival at
 * insn 0 differ from the first (so "infinite loop detected" does not fire):
 * pass 1: flag is uninitialised stack (privileged: unknown scalar), set to 1,
 * r1 = prandom, jump back to insn 0; pass 2: flag == 1 -> exit. */
__noinline int g_loop_nomg(u64 idx)
{
	register u64 r1_ asm("r1") = idx;

	asm volatile(
	"l0_%=:\n"
	"r2 = %[tab] ll;\n"
	"r2 += r1;\n"
	"*(u8 *)(r2 + 0) = 0;\n"
	"r3 = *(u64 *)(r10 - 8);\n"
	"if r3 != 0 goto l1_%=;\n"
	"r3 = 1;\n"
	"*(u64 *)(r10 - 8) = r3;\n"
	"call %[get_prandom_u32];\n"
	"r1 = r0;\n"
	"goto l0_%=;\n"
	"l1_%=:\n"
	:: "r"(r1_), [tab] "i"(&tab), __imm(get_prandom_u32) : "memory");
	return 0;
}

SEC("xdp") int s1h_loop_mg(struct xdp_md *ctx)
{
	return g_loop_mg(5);
}

SEC("xdp") int s1h_loop_nomg(struct xdp_md *ctx)
{
	return g_loop_nomg(5);
}
