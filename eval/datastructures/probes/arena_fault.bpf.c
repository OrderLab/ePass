// SPDX-License-Identifier: GPL-2.0
// arena runtime behaviour on 6.12.120: unpopulated/freed pages, fixed-address alloc, limits.  Output: out[0..7]
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
char _license[] SEC("license") = "GPL";
#define __arena __attribute__((address_space(1)))
struct { __uint(type, BPF_MAP_TYPE_ARENA); __uint(map_flags, BPF_F_MMAPABLE); __uint(max_entries, 64); __ulong(map_extra, 1ull << 44); } arena SEC(".maps");
void __arena *bpf_arena_alloc_pages(void *map, void __arena *addr, __u32 page_cnt, int node_id, __u64 flags) __ksym __weak;
void bpf_arena_free_pages(void *map, void __arena *ptr, __u32 page_cnt) __ksym __weak;
struct ctx { __u64 out[8]; };
#define BASE ((char __arena *)(1ull << 44))

SEC("syscall") int t_freed_read(struct ctx *c)       /* write, free, read: stale value, 0, or fault? */
{
	asm volatile("" :: "r"(&arena));
	char __arena *p = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);
	if (!p) { c->out[0] = 1; return 0; }
	*(volatile __u64 __arena *)p = 0x1111;
	c->out[1] = *(volatile __u64 __arena *)p;
	bpf_arena_free_pages(&arena, p, 1);
	c->out[2] = *(volatile __u64 __arena *)p;          /* read after free */
	*(volatile __u64 __arena *)p = 0x2222;              /* write after free (dropped?) */
	char __arena *q = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);
	c->out[3] = (q == p);                               /* same page handed back? */
	c->out[4] = q ? *(volatile __u64 __arena *)q : 99;  /* fresh page content: zero? */
	return 0;
}
SEC("syscall") int t_unpopulated(struct ctx *c)       /* page never allocated, inside the 64-page window and in the 4 GiB window */
{
	asm volatile("" :: "r"(&arena));
	c->out[0] = *(volatile __u64 __arena *)(BASE + 32 * 4096);           /* in-window, unallocated */
	*(volatile __u64 __arena *)(BASE + 33 * 4096) = 0x3333;              /* store to unallocated page */
	c->out[1] = *(volatile __u64 __arena *)(BASE + 33 * 4096);
	c->out[2] = *(volatile __u64 __arena *)(BASE + (1ull << 31));       /* inside the 4 GiB window, beyond max_entries */
	c->out[3] = *(volatile __u64 __arena *)(BASE + (1ull << 32) + 8);   /* alias: same low 32 bits as BASE+8 */
	return 0;
}
SEC("syscall") int t_fixed_addr(struct ctx *c)
{
	asm volatile("" :: "r"(&arena));
	char __arena *a = bpf_arena_alloc_pages(&arena, BASE + 5 * 4096, 1, -1, 0);   /* fixed address */
	char __arena *b = bpf_arena_alloc_pages(&arena, BASE + 5 * 4096, 1, -1, 0);   /* same again */
	char __arena *d = bpf_arena_alloc_pages(&arena, BASE + 70 * 4096, 1, -1, 0);  /* beyond max_entries */
	char __arena *e = bpf_arena_alloc_pages(&arena, NULL, 65, -1, 0);             /* more pages than exist */
	char __arena *f = bpf_arena_alloc_pages(&arena, NULL, 0, -1, 0);              /* zero pages */
	c->out[0] = (__u64)a; c->out[1] = (__u64)b; c->out[2] = (__u64)d; c->out[3] = (__u64)e; c->out[4] = (__u64)f;
	bpf_arena_free_pages(&arena, BASE + 5 * 4096, 1);
	bpf_arena_free_pages(&arena, BASE + 40 * 4096, 3);                           /* never allocated: ignored? */
	char __arena *g = bpf_arena_alloc_pages(&arena, NULL, 64, -1, 0);            /* all pages at once */
	c->out[5] = (__u64)g;
	char __arena *h = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);             /* none left */
	c->out[6] = (__u64)h;
	return 0;
}

SEC("syscall") int t_alloc_seq(struct ctx *c)         /* fresh arena: addresses of 1-page allocs, then 64 pages at once is impossible */
{
	asm volatile("" :: "r"(&arena));
	c->out[0] = (__u64)bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);
	c->out[1] = (__u64)bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);
	c->out[2] = (__u64)bpf_arena_alloc_pages(&arena, NULL, 2, -1, 0);
	return 0;
}
SEC("syscall") int t_alloc_all(struct ctx *c)         /* fresh arena: all 64 pages in one call */
{
	asm volatile("" :: "r"(&arena));
	c->out[0] = (__u64)bpf_arena_alloc_pages(&arena, NULL, 64, -1, 0);
	c->out[1] = (__u64)bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);
	return 0;
}
SEC("syscall") int t_range_limit(struct ctx *c)       /* 1 page, then 64 pages in a 64-page arena: must fail (only 63 free) */
{
	asm volatile("" :: "r"(&arena));
	char __arena *a = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);
	char __arena *b = bpf_arena_alloc_pages(&arena, NULL, 64, -1, 0);
	c->out[0] = (__u64)a; c->out[1] = (__u64)b;
	if (b) {                                           /* if it succeeded, touch the last page of the returned range */
		*(volatile __u64 __arena *)(b + 63 * 4096) = 0x4444;
		c->out[2] = *(volatile __u64 __arena *)(b + 63 * 4096);
		c->out[3] = *(volatile __u64 __arena *)(BASE + 64 * 4096);   /* the page just past the arena's 64 pages */
	}
	return 0;
}
/* repro attempt for an odd result in a shared arena: free of a never-allocated range, then a too-large allocation */
SEC("syscall") int t_free_unalloc(struct ctx *c)
{
	asm volatile("" :: "r"(&arena));
	char __arena *a = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);           /* page 0 */
	bpf_arena_free_pages(&arena, BASE + 40 * 4096, 3);                          /* never allocated */
	char __arena *g = bpf_arena_alloc_pages(&arena, NULL, 64, -1, 0);          /* only 63 pages are free: must fail */
	char __arena *h = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);
	c->out[0] = (__u64)a; c->out[1] = (__u64)g; c->out[2] = (__u64)h;
	return 0;
}
SEC("syscall") int t_free_alloc_fixed(struct ctx *c)
{
	asm volatile("" :: "r"(&arena));
	char __arena *a = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0);           /* page 0 */
	char __arena *f = bpf_arena_alloc_pages(&arena, BASE + 5 * 4096, 1, -1, 0);
	bpf_arena_free_pages(&arena, f, 1);
	char __arena *g = bpf_arena_alloc_pages(&arena, NULL, 64, -1, 0);          /* only 63 pages are free: must fail */
	c->out[0] = (__u64)a; c->out[1] = (__u64)f; c->out[2] = (__u64)g;
	return 0;
}
