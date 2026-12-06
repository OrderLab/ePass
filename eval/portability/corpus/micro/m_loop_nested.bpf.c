/* nested bounded loops over a small stack buffer: state-explosion probe */
#include "common.h"
TP_WRITE int prog(void *ctx)
{
	char buf[64] = {};
	__u64 h = 0;
	bpf_get_current_comm(buf, sizeof(buf));
#pragma nounroll
	for (int i = 0; i < 16; i++) {
#pragma nounroll
		for (int j = 0; j < 16; j++) {
			char c = buf[(i * 4 + j) & 63];
			if (c == 0)
				break;
			h = h * 31 + c;
			if ((h & 0xff) == 7)
				h ^= j;
		}
	}
	return h & 1;
}
