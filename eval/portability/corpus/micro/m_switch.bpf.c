/* dense switch: clang may lower it to a jump table (gotox) when allowed; plain compare chain otherwise */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	__u32 x = bpf_get_prandom_u32() & 15;
	long r;
	switch (x) {
	case 0: r = bpf_get_current_pid_tgid(); break;
	case 1: r = bpf_ktime_get_ns(); break;
	case 2: r = bpf_get_smp_processor_id(); break;
	case 3: r = bpf_get_current_uid_gid(); break;
	case 4: r = bpf_get_prandom_u32() + 1; break;
	case 5: r = bpf_get_prandom_u32(); break;
	case 6: r = bpf_get_numa_node_id(); break;
	case 7: r = bpf_get_current_pid_tgid() >> 3; break;
	case 8: r = bpf_get_current_task(); break;
	case 9: r = bpf_get_cgroup_classid(ctx); break;
	case 10: r = 77; break;
	case 11: r = 1234; break;
	default: r = -1; break;
	}
	return r & 1;
}
