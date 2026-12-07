/* atomics returning the old value / cmpxchg (kernel 5.12) */
#include "common.h"
__u64 counter;
__u32 flag;
TP_WRITE int prog(void *ctx)
{
	__u64 old = __sync_fetch_and_add(&counter, 1);
	__u32 prev = __sync_val_compare_and_swap(&flag, 0, 1);
	return old + prev;
}
