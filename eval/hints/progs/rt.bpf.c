/* RT: run-time cost per iteration. Every program does N iterations of the
 * same body (one byte store into a global array) and returns the number of
 * iterations it really executed (XDP test_run retval), so truncation of the
 * loop (may_goto timeout) would be visible. */
#include "common.h"

u8 arr[1 << 20];
volatile u32 zero;
u32 gi;

extern int bpf_iter_num_new(struct bpf_iter_num *it, int start, int end) __weak __ksym;
extern int *bpf_iter_num_next(struct bpf_iter_num *it) __weak __ksym;
extern void bpf_iter_num_destroy(struct bpf_iter_num *it) __weak __ksym;

/* plain bounded loop, precise counter (stock verifier unrolls it) */
#define RT_PLAIN(N)							\
SEC("xdp") int rt_plain_##N(struct xdp_md *ctx)			\
{ u32 i; NOUNROLL for (i = 0; i < N; i++) arr[i] = (u8)i; return opaque(i); }
/* may_goto on the back edge, precise counter */
#define RT_MG(N)							\
SEC("xdp") int rt_mg_##N(struct xdp_md *ctx)				\
{ u32 i; NOUNROLL for (i = 0; i < N; i++) { arr[i] = (u8)i; cond_break; } return opaque(i); }
/* numeric iterator */
#define RT_ITER(N)							\
SEC("xdp") int rt_iter_##N(struct xdp_md *ctx)				\
{ int i, n = 0; bpf_for(i, 0, N) { arr[i] = (u8)i; n++; } return opaque(n); }
/* L5a2: counter laundered through a global, exit test on the copy */
#define RT_A2(N)							\
SEC("xdp") int rt_a2_##N(struct xdp_md *ctx)				\
{ u32 i = 0;								\
  NOUNROLL while (can_loop) {						\
	gi = i; u32 j = *(volatile u32 *)&gi;				\
	if (j >= N) break;						\
	arr[j] = (u8)j; i++; }						\
  return opaque(i); }
/* L5c1: only the start value laundered */
#define RT_C1(N)							\
SEC("xdp") int rt_c1_##N(struct xdp_md *ctx)				\
{ u32 i; NOUNROLL for (i = zero; i < N && can_loop; i++) arr[i] = (u8)i; return opaque(i); }
/* L5b2: stack-slot (STACK_MISC) laundering */
#define RT_B2(N)							\
SEC("xdp") int rt_b2_##N(struct xdp_md *ctx)				\
{ u32 i = 0;								\
  NOUNROLL while (can_loop) {						\
	u32 j;								\
	asm volatile("*(u32 *)(r10 - 500) = %[x]\n\t"			\
		     "%[y] = *(u32 *)(r10 - 500)"			\
		     : [y] "=w"(j) : [x] "w"(i) : "memory");		\
	if (j >= N) break;						\
	arr[j] = (u8)j; i++; }						\
  return opaque(i); }

RT_PLAIN(100000) RT_MG(100000) RT_ITER(100000) RT_A2(100000) RT_C1(100000) RT_B2(100000)
RT_PLAIN(50000) RT_MG(50000) RT_ITER(50000) RT_A2(50000) RT_C1(50000) RT_B2(50000)
RT_MG(1000000) RT_PLAIN(150000) RT_ITER(1000000) RT_A2(1000000) RT_C1(1000000) RT_B2(1000000)

/* d1: start value is an unknown zero (u - u, distinct registers) + may_goto: pure in-band */
#define RT_D1(N)							\
SEC("xdp") int rt_d1_##N(struct xdp_md *ctx)				\
{ u64 u = bpf_get_prandom_u32(), z, i;					\
  asm volatile("%0 = %1\n\t%0 -= %1" : "=&r"(z) : "r"(u));		\
  NOUNROLL for (i = z; i < N && can_loop; i++) arr[i] = (u8)i;		\
  return opaque(i); }
RT_D1(50000) RT_D1(1000000)
