/* dynptr helper + kfunc: bpf_dynptr_from_mem (5.19) + bpf_dynptr_slice (6.3) */
#include "common.h"
extern void *bpf_dynptr_slice(const struct bpf_dynptr *p, __u32 offset, void *buffer, __u32 buffer__szk) __ksym;
SEC("syscall")
int prog(void *ctx)
{
	char data[16] = {1,2,3,4,5,6,7,8};
	char buf[8] = {};
	struct bpf_dynptr ptr;
	char *s;
	bpf_dynptr_from_mem(data, sizeof(data), 0, &ptr);
	s = bpf_dynptr_slice(&ptr, 0, buf, sizeof(buf));
	if (!s)
		return 0;
	return s[2];
}
