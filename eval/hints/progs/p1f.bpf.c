/* P1f: in-band "forget" idioms at every merge point of the P1 diamonds, for an
 * UNMODIFIED verifier. acc after diamond k lies in [0, 2^(k+1)-1]; the later
 * use is tab[acc & 1023] (safe whatever acc is, so "forget alone" is allowed
 * here; the +mask / +cmp variants re-establish the true range).
 *   s : acc round-trips through a half stack slot (u32 store, u32 load):
 *       STACK_MISC, the reload is an unknown scalar. Private, 2 insns; exact
 *       only for acc < 2^32.
 *   g : acc round-trips through a global (u64 store/load, map value): the load
 *       is unknown. 8 bytes exact, but the global can be written by others.
 *   x : acc ^= u; acc ^= u with u an unknown scalar (loaded once): exact,
 *       no memory, 2 insns, one live register.
 *   m : acc &= 2^(k+1)-1 (re-establishes the range; identity here)
 *   c : if (acc > 2^(k+1)-1) return 0; (guard never fires; adds a branch)
 */
#include "common.h"

u8 tab[1024];
u64 sink;
volatile u64 gl;

#include "p1f.h"

#define P1F(name, K, DEF)						\
SEC("xdp") int name##_##K(struct xdp_md *ctx)				\
{									\
	u64 rnd = bpf_get_prandom_u32(), acc = 0;			\
	u64 u = bpf_get_prandom_u32() | ((u64)bpf_get_prandom_u32() << 32); \
	DIAMONDS_##K(DEF)						\
	tab[acc & 1023] = 1;						\
	return 0;							\
}

#define ALLK(name, DEF) P1F(name, 8, DEF) P1F(name, 16, DEF) P1F(name, 24, DEF) P1F(name, 28, DEF)
ALLK(pf0, D_none)
ALLK(pfs, D_s) ALLK(pfsm, D_sm) ALLK(pfsc, D_sc)
ALLK(pfg, D_g) ALLK(pfgm, D_gm) ALLK(pfgc, D_gc)
ALLK(pfx, D_x) ALLK(pfxm, D_xm) ALLK(pfxc, D_xc)
ALLK(pfm, D_m)
