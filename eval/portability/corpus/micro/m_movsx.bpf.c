/* sign-extending register moves: movsx in -mcpu=v4 (kernel 6.6) */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	__u64 x = bpf_get_prandom_u32();
	long a = (signed char)x;
	long b = (short)(x >> 8);
	long c = (int)(x >> 16);
	return (a ^ b ^ c) < 0;
}
