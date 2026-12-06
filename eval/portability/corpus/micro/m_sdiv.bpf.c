/* signed division and modulo: sdiv/smod in -mcpu=v4 (kernel 6.6) */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	long a = (long)bpf_get_prandom_u32() - 0x40000000;
	long b = (long)(bpf_get_prandom_u32() & 0xff) - 100;
	if (b == 0)
		return 0;
	return (a / b) + (a % b);
}
