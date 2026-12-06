/* Loop tests with a hint that is wrong for part of the iterations. arr (1 MiB)
 * is the only global. */
#include "common.h"

u8 arr[1 << 20];

/* n_loop_B: the l3a loop with a bound B. The hint [0,999] on the counter is
 * only valid for the first 1000 iterations.
 *   B = 2000: safe (arr is 1 MiB). The hint cannot be applied once i >= 1000;
 *             the verifier falls back to unrolling: ACCEPT, just slower.
 *   B = 3000000: unsafe (arr is 1 MiB): must be rejected under any hint. */
#define NLOOP(B)							\
SEC("xdp") int n_loop_##B(struct xdp_md *ctx)				\
{									\
	NOUNROLL for (u32 i = 0; i < B && can_loop; i++)		\
		arr[i] = (u8)i;						\
	return 0;							\
}
NLOOP(2000)
NLOOP(3000000)

