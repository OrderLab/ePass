/* loop whose trip count comes from a map value, clamped by a compare */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	__u32 k = 0;
	__u64 *n = bpf_map_lookup_elem(&arr, &k);
	__u64 sum = 0;
	if (!n || *n > 200)
		return 0;
#pragma nounroll
	for (__u32 i = 0; i < *n; i++) {
		__u32 kk = i;
		__u64 *v = bpf_map_lookup_elem(&arr, &kk);
		if (v)
			sum += *v;
	}
	return sum & 1;
}
