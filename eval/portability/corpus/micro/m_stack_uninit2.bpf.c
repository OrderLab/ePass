/* helper fills only part of a stack buffer that is then passed on whole (uninit stack read) */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	char buf[32];
	char out[32];
	long n = bpf_probe_read_kernel_str(buf, 16, (void *)bpf_get_current_task());
	if (n < 0)
		return 0;
	bpf_probe_read_kernel(out, sizeof(out), buf);
	return out[0];
}
