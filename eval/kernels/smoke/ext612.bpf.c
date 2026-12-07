// SPDX-License-Identifier: GPL-2.0
// 6.12-only features: BPF_MAP_TYPE_ARENA, bpf_arena_alloc_pages from a non-sleepable program, may_goto.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define __arena __attribute__((address_space(1)))
struct { __uint(type, BPF_MAP_TYPE_ARENA); __uint(map_flags, BPF_F_MMAPABLE); __uint(max_entries, 4); } arena SEC(".maps");

void __arena *bpf_arena_alloc_pages(void *map, void __arena *addr, __u32 page_cnt, int node_id, __u64 flags) __ksym __weak;

// (a) arena alloc from a NON-sleepable program (xdp). On 6.12 the kfunc is KF_SLEEPABLE: expect a verifier reject.
SEC("xdp") int ev_arena_nonsleepable(struct xdp_md *ctx)
{
	char __arena *p = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);
	if (!p) return XDP_ABORTED;
	*p = 1;
	return XDP_PASS;
}

// (b) same call from a sleepable program (syscall): expect accept.
SEC("syscall") int ev_arena_sleepable(void *ctx)
{
	char __arena *p = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);
	if (!p) return 1;
	*p = 5;
	return *p == 5 ? 0 : 2;
}

// (c) may_goto: an endless loop that the verifier accepts because may_goto bounds it (runtime budget 65535 iterations).
SEC("xdp") int ev_may_goto(struct xdp_md *ctx)
{
	volatile int sum = 0;
	for (;;) {
		asm volatile goto("may_goto %l[done]" :::: done);
		sum += 1;
	}
done:
	return XDP_PASS;
}
