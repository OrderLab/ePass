// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
char LICENSE[] SEC("license") = "GPL";
extern int ev_kfunc_add(int a, int b) __ksym;
SEC("syscall") int ev_call_modkfunc(void *ctx) { return ev_kfunc_add(1, 2); }   // 1003
