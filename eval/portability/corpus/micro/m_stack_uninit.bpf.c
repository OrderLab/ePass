/* map key with padding: privileged programs may read uninit stack since 5.12 */
#include "common.h"
struct pkey { __u32 a; __u64 b; };
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, struct pkey);
	__type(value, __u64);
} kh SEC(".maps");
TP_WRITE int prog(void *ctx)
{
	struct pkey k;
	k.a = 1;
	k.b = 2;
	__u64 *v = bpf_map_lookup_elem(&kh, &k);
	return v ? *v : 0;
}
