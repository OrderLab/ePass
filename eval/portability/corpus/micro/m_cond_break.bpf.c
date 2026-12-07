/* unbounded loop made safe by cond_break (may_goto, kernel 6.9) */
#include "common.h"
#include "bpf_experimental.h"
TP_WRITE int prog(void *ctx)
{
	__u64 sum = 0;
	__u32 k = 0;
	__u64 *n = bpf_map_lookup_elem(&arr, &k);
	if (!n)
		return 0;
	for (__u64 i = 0; i < *n; i++) {
		__u32 kk = i & 1023;
		__u64 *v = bpf_map_lookup_elem(&arr, &kk);
		if (v)
			sum += *v;
		cond_break;
	}
	return sum & 1;
}
