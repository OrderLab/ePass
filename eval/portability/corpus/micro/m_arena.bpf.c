/* BPF arena map + address_space cast (kernel 6.9, -mcpu=v4 only) */
#include "common.h"
#include <bpf_arena_common.h>
#include "bpf_experimental.h"
struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, 10);
} ar SEC(".maps");
#if defined(__BPF_FEATURE_ADDR_SPACE_CAST)
int __arena counter;
__u64 __arena table[128];
SEC("syscall")
int prog(void *ctx)
{
	__u64 s = 0;
	counter++;
	for (int i = 0; i < 128 && can_loop; i++) {
		table[i] = i * 3 + counter;
		s += table[i];
	}
	return s & 1;
}
#endif
