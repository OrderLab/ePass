// SPDX-License-Identifier: GPL-2.0
// Which program types may call bpf_arena_alloc_pages on 6.12.120?  Same call in every program type.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

#define __arena __attribute__((address_space(1)))
struct { __uint(type, BPF_MAP_TYPE_ARENA); __uint(map_flags, BPF_F_MMAPABLE); __uint(max_entries, 16); __ulong(map_extra, 1ull << 44); } arena SEC(".maps");
void __arena *bpf_arena_alloc_pages(void *map, void __arena *addr, __u32 page_cnt, int node_id, __u64 flags) __ksym __weak;
void bpf_arena_free_pages(void *map, void __arena *ptr, __u32 page_cnt) __ksym __weak;

#define BODY do { char __arena *p = bpf_arena_alloc_pages(&arena, NULL, 1, -1, 0); if (p) { *p = 1; bpf_arena_free_pages(&arena, p, 1); } } while (0)

SEC("syscall") int t_syscall(void *ctx) { BODY; return 0; }
SEC("xdp") int t_xdp(struct xdp_md *ctx) { BODY; return 0; }
SEC("tc") int t_tc(struct __sk_buff *ctx) { BODY; return 0; }
SEC("kprobe/do_unlinkat") int t_kprobe(void *ctx) { BODY; return 0; }
SEC("raw_tp/sys_enter") int t_raw_tp(void *ctx) { BODY; return 0; }
SEC("fentry/bpf_fentry_test1") int t_fentry(void *ctx) { BODY; return 0; }
SEC("lsm/file_open") int t_lsm(void *ctx) { BODY; return 0; }
SEC("lsm.s/file_open") int t_lsm_s(void *ctx) { BODY; return 0; }
SEC("uprobe.s//bin/true:main") int t_uprobe_s(void *ctx) { BODY; return 0; }
SEC("fentry.s/security_file_open") int t_fentry_s(void *ctx) { BODY; return 0; }
SEC("iter.s/task") int t_iter_s(void *ctx) { BODY; return 0; }
SEC("iter/task") int t_iter(void *ctx) { BODY; return 0; }
SEC("struct_ops.s/test") int t_structops_s(void *ctx) { BODY; return 0; }
