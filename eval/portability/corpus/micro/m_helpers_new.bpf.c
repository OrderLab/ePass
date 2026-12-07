/* one tiny program per newer helper, to show the helper availability boundary (not a verifier-dialect issue) */
#include "common.h"
#define H(name, expr) TP_WRITE int h_##name(void *ctx) { return (expr) & 1; }
H(probe_read_kernel, ({ char b[8]; bpf_probe_read_kernel(b, 8, (void *)bpf_get_current_task()); b[0]; }))      /* 5.5 */
H(jiffies64, bpf_jiffies64())                                                                                   /* 5.5 */
H(ktime_boot, bpf_ktime_get_boot_ns())                                                                          /* 5.8 */
H(get_task_btf, (long)bpf_get_current_task_btf())                                                               /* 5.11 */
H(ktime_coarse, bpf_ktime_get_coarse_ns())                                                                      /* 5.11 */
H(get_func_ip, (long)bpf_get_func_ip(ctx))                                                                      /* 5.15 */
H(get_attach_cookie, bpf_get_attach_cookie(ctx))                                                                /* 5.15 */
H(ktime_tai, bpf_ktime_get_tai_ns())                                                                            /* 6.1 */
