// SPDX-License-Identifier: GPL-2.0
// struct_ops smoke: a do-nothing TCP congestion control. Build per kernel against art/<ver>/vmlinux.h.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
char _license[] SEC("license") = "GPL";
SEC("struct_ops/ev_ssthresh") __u32 BPF_PROG(ev_ssthresh, struct sock *sk) { return 10; }
SEC("struct_ops/ev_cong_avoid") void BPF_PROG(ev_cong_avoid, struct sock *sk, __u32 ack, __u32 acked) { }
SEC("struct_ops/ev_undo") __u32 BPF_PROG(ev_undo, struct sock *sk) { return 2; }
SEC(".struct_ops") struct tcp_congestion_ops ev_cc = {
	.ssthresh = (void *)ev_ssthresh, .cong_avoid = (void *)ev_cong_avoid, .undo_cwnd = (void *)ev_undo, .name = "ev_cc",
};
