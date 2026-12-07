/* L5x: more in-band forgetting idioms for loops, on 6.12 (not measured in C):
 *   al4 : counter round-trips through an ALIGNED u32 stack slot (fp-504): narrow spill, bounds kept
 *   al8 : counter round-trips through an ALIGNED u64 stack slot (fp-512): full spill, bounds kept
 *   xo  : j = i ^ u ^ u (u unknown, loaded once), exit test on j only, may_goto on the back edge
 *   xo0 : same without may_goto
 * (compare with l5b2 = unaligned fp-500, STACK_MISC, which forgets) */
#include "common.h"

u8 arr[1 << 20];

#define L5AL4(N)							\
SEC("xdp") int l5al4_##N(struct xdp_md *ctx)				\
{ u32 i = 0;								\
  NOUNROLL while (can_loop) {						\
	u32 j;								\
	asm volatile("*(u32 *)(r10 - 504) = %[x]\n\t"			\
		     "%[y] = *(u32 *)(r10 - 504)"			\
		     : [y] "=w"(j) : [x] "w"(i) : "memory");		\
	if (j >= N) break;						\
	arr[j] = (u8)j; i++; }						\
  return 0; }
#define L5AL8(N)							\
SEC("xdp") int l5al8_##N(struct xdp_md *ctx)				\
{ u64 i = 0;								\
  NOUNROLL while (can_loop) {						\
	u64 j;								\
	asm volatile("*(u64 *)(r10 - 512) = %[x]\n\t"			\
		     "%[y] = *(u64 *)(r10 - 512)"			\
		     : [y] "=r"(j) : [x] "r"(i) : "memory");		\
	if (j >= N) break;						\
	arr[j] = (u8)j; i++; }						\
  return 0; }
#define L5XO(N)								\
SEC("xdp") int l5xo_##N(struct xdp_md *ctx)				\
{ u64 u = bpf_get_prandom_u32() | ((u64)bpf_get_prandom_u32() << 32);	\
  u64 i = 0;								\
  NOUNROLL while (can_loop) {						\
	u64 j = i;							\
	asm volatile("%0 ^= %1\n\t%0 ^= %1" : "+r"(j) : "r"(u));	\
	if (j >= N) break;						\
	arr[j] = (u8)j; i++; }						\
  return 0; }
#define L5XO0(N)							\
SEC("xdp") int l5xo0_##N(struct xdp_md *ctx)				\
{ u64 u = bpf_get_prandom_u32() | ((u64)bpf_get_prandom_u32() << 32);	\
  u64 i = 0;								\
  NOUNROLL while (1) {							\
	u64 j = i;							\
	asm volatile("%0 ^= %1\n\t%0 ^= %1" : "+r"(j) : "r"(u));	\
	if (j >= N) break;						\
	arr[j] = (u8)j; i++; }						\
  return 0; }
L5AL4(100) L5AL4(1000) L5AL4(100000)
L5AL8(100) L5AL8(1000) L5AL8(100000)
L5XO(100) L5XO(1000) L5XO(100000) L5XO(1000000)
L5XO0(100) L5XO0(1000) L5XO0(100000)
