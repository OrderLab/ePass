/* unconditional byte swaps: bswap in -mcpu=v4 (kernel 6.6) */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	__u64 x = bpf_get_prandom_u32();
	return __builtin_bswap64(x) ^ __builtin_bswap32(x) ^ __builtin_bswap16(x);
}
