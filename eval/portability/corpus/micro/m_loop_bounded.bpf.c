/* real back-edge loop with a constant bound (bounded loops: kernel 5.3) */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	__u64 sum = 0;
#pragma nounroll
	for (__u32 i = 0; i < 64; i++) {
		__u64 *v = bpf_map_lookup_elem(&arr, &i);
		if (v)
			sum += *v;
	}
	return sum & 1;
}
