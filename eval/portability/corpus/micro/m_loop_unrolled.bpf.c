/* constant-bound loop that clang fully unrolls: no back edge, ~1000 insns */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	__u64 sum = 0;
#pragma unroll
	for (__u32 i = 0; i < 64; i++) {
		__u64 *v = bpf_map_lookup_elem(&arr, &i);
		if (v)
			sum += *v;
	}
	return sum & 1;
}
