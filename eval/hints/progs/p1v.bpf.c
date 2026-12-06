/* P1v: same variants as p1f, but deterministic: rnd/u come from the packet bytes
 * (test_run data_in) and the program returns acc, so the run-time result of
 * every in-band idiom can be compared with the baseline pf0. */
#include "common.h"
#include "p1f.h"

u8 tab[1024];
volatile u64 gl;

#define P1V(name, K, DEF)						\
SEC("xdp") int name##_##K(struct xdp_md *ctx)				\
{									\
	void *d = (void *)(long)ctx->data, *e = (void *)(long)ctx->data_end; \
	u64 rnd, acc = 0, u;						\
	if (d + 16 > e)							\
		return -1;						\
	rnd = *(u32 *)d;						\
	u = *(u64 *)(d + 8);						\
	DIAMONDS_##K(DEF)						\
	tab[acc & 1023] = 1;						\
	return (u32)acc;						\
}
#define ALLV(name, DEF) P1V(name, 8, DEF) P1V(name, 16, DEF) P1V(name, 24, DEF) P1V(name, 28, DEF)
ALLV(pv0, D_none)
ALLV(pvs, D_s) ALLV(pvsm, D_sm) ALLV(pvsc, D_sc)
ALLV(pvg, D_g) ALLV(pvgm, D_gm) ALLV(pvgc, D_gc)
ALLV(pvx, D_x) ALLV(pvxm, D_xm) ALLV(pvxc, D_xc)
ALLV(pvm, D_m)
