// SPDX-License-Identifier: GPL-2.0
// Smoke programs: one per program type (portable between 6.6, 6.12 and 7.x: no CO-RE type use).
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 4); __type(key, __u32); __type(value, __u64); } cnt SEC(".maps");

static __always_inline void bump(__u32 k) { __u64 *v = bpf_map_lookup_elem(&cnt, &k); if (v) __sync_fetch_and_add(v, 1); }

SEC("xdp") int ev_xdp(struct xdp_md *ctx) { bump(0); return XDP_PASS; }                       // retval 2

SEC("socket") int ev_sockfilter(struct __sk_buff *skb) { bump(1); return 42; }                 // retval 42

SEC("cgroup_skb/egress") int ev_cgroup_skb(struct __sk_buff *skb) { bump(2); return 1; }       // retval 1

SEC("fentry/bpf_fentry_test1") int BPF_PROG(ev_fentry, int a) { bump(3); return 0; }

SEC("lsm/socket_create") int BPF_PROG(ev_lsm, int family, int type, int protocol, int kern, int ret) { bump(0); return 0; }

struct sys_args { __u64 in; __u64 out; };
SEC("syscall") int ev_syscall(struct sys_args *ctx) { ctx->out = ctx->in * 2 + 1; return 7; }
