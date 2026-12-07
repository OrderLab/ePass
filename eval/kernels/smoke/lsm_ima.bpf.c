// SPDX-License-Identifier: GPL-2.0
// Load-only check that the IMA helper exists (CONFIG_IMA=y): bpf_ima_inode_hash from an LSM program. Per-kernel vmlinux.h.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
char _license[] SEC("license") = "GPL";
SEC("lsm.s/file_open") int BPF_PROG(ev_lsm_ima, struct file *file)
{
	char buf[64];
	bpf_ima_inode_hash(file->f_inode, buf, sizeof(buf));
	return 0;
}
