/* plain xadd (no return value used): works on every kernel */
#include "common.h"
__u64 counter;
TP_WRITE int prog(void *ctx)
{
	__sync_fetch_and_add(&counter, 1);
	return 0;
}
