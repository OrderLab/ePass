/* open-coded numeric iterator (bpf_for -> bpf_iter_num_* kfuncs, kernel 6.4) */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	__u64 sum = 0;
	int i;
	bpf_for(i, 0, 1000) {
		__u32 k = i & 1023;
		__u64 *v = bpf_map_lookup_elem(&arr, &k);
		if (v)
			sum += *v;
	}
	return sum & 1;
}
