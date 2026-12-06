/* freplace extension for g_fr in s1h.o: returns a value outside the POST
 * contract [0,63] that the target program's hints promise to its callers. */
#include "common.h"

SEC("freplace/g_fr") int ext_g_fr(u64 x)
{
	return 1000;
}
