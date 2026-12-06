/* referenced-kptr kfuncs: bpf_task_acquire/release (kernel 6.1) */
#include "common.h"
struct task_struct *bpf_task_acquire(struct task_struct *p) __ksym;
void bpf_task_release(struct task_struct *p) __ksym;
SEC("tp_btf/task_newtask")
int BPF_PROG(prog, struct task_struct *task, u64 clone_flags)
{
	struct task_struct *acq = bpf_task_acquire(task);
	if (!acq)
		return 0;
	bpf_task_release(acq);
	return 0;
}
