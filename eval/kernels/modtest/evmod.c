// SPDX-License-Identifier: GPL-2.0
// evmod: minimal out-of-tree module for the evaluation kernels. Registers one kfunc (ev_kfunc_add) for
// BPF_PROG_TYPE_SYSCALL so that a BPF program can call it; proves module build + module BTF + kfunc registration.
#include <linux/module.h>
#include <linux/version.h>
#include <linux/init.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/bpf.h>
#include <generated/utsrelease.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
__bpf_kfunc_start_defs();
#else
__diag_push();
__diag_ignore_all("-Wmissing-prototypes", "kfunc is called via BTF id");
#endif
__bpf_kfunc int ev_kfunc_add(int a, int b)
{
	return a + b + 1000;
}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
__bpf_kfunc_end_defs();
BTF_KFUNCS_START(ev_kfunc_ids)
BTF_ID_FLAGS(func, ev_kfunc_add)
BTF_KFUNCS_END(ev_kfunc_ids)
#else
__diag_pop();
BTF_SET8_START(ev_kfunc_ids)
BTF_ID_FLAGS(func, ev_kfunc_add)
BTF_SET8_END(ev_kfunc_ids)
#endif

static const struct btf_kfunc_id_set ev_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &ev_kfunc_ids,
};

static int __init evmod_init(void)
{
	int ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL, &ev_kfunc_set);
	pr_info("evmod: loaded on %s, kfunc registration ret=%d\n", UTS_RELEASE, ret);
	return ret;
}

static void __exit evmod_exit(void)
{
	pr_info("evmod: unloaded\n");
}

module_init(evmod_init);
module_exit(evmod_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("out-of-tree module test");
