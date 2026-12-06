// SPDX-License-Identifier: GPL-2.0
// Attach-only checks of the tracing machinery (evsmoke trace trace.bpf.o): kprobe, kretprobe, kprobe.multi (FPROBE),
// uprobe (UPROBES), syscall tracepoint (FTRACE_SYSCALLS), raw_tp, fexit + fmod_ret (BPF trampolines, DIRECT_CALLS), kprobe override.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
char LICENSE[] SEC("license") = "GPL";

SEC("kprobe/do_unlinkat") int ev_kprobe(void *ctx) { return 0; }
SEC("kretprobe/do_unlinkat") int ev_kretprobe(void *ctx) { return 0; }
SEC("kprobe.multi/vfs_read*") int ev_kprobe_multi(void *ctx) { return 0; }
SEC("uprobe") int ev_uprobe(void *ctx) { return 0; }              /* attached manually to libc malloc */
SEC("tp/syscalls/sys_enter_openat") int ev_tp_syscall(void *ctx) { return 0; }
SEC("raw_tp/sys_enter") int ev_raw_tp(void *ctx) { return 0; }
SEC("fexit/bpf_fentry_test2") int BPF_PROG(ev_fexit, int a, __u64 b, int ret) { return 0; }
SEC("fmod_ret/bpf_modify_return_test") int BPF_PROG(ev_fmod_ret, int a, int *b, int ret) { return 0; }
SEC("kprobe/__x64_sys_sethostname") int ev_kprobe_override(struct pt_regs *ctx) { bpf_override_return(ctx, -1); return 0; }
