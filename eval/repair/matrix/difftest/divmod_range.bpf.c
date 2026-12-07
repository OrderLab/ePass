// Division/remainder-shaped XDP programs (cluster K19 of the compiler matrix) whose result depends on the packet, for the differential test of divmod_range.
// (Linux 6.12 does not track the range of BPF_DIV/BPF_MOD; 7.2.8 does.)
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

static __always_inline __u64 pick(__u64 *a, int i) { return a[i]; }

/* mem2 shape: 64-bit modulo, then a 32-bit signed compare, then an indexed access into a stack array */
SEC("xdp")
int mod64_stack(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	if (data + 16 > end)
		return XDP_PASS;
	int id = *(__u64 *)data % 20;
	__u64 arr[10] = {};
	for (__u32 i = 0; i < 10; ++i)
		arr[i] = i * 37 + 5;
	if (id > 9 || id < 0)
		return XDP_PASS;
	__u64 res = pick(arr, id);
	*(__u8 *)(data + 8) = (__u8)res;
	*(__u8 *)(data + 9) = (__u8)id;
	return XDP_TX;
}

/* cpufreq shape: the dividend is checked first, the quotient indexes a map-free stack table */
SEC("xdp")
int div32_stack(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	if (data + 16 > end)
		return XDP_PASS;
	__u32 w = *(__u32 *)data;
	__u32 tab[26] = {};
	for (__u32 i = 0; i < 26; ++i)
		tab[i] = i * 11 + 1;
	if (w == 0 || w > 5199)
		return XDP_DROP;
	__u32 q = w / 200;
	*(__u32 *)(data + 8) = tab[q];
	*(__u8 *)(data + 12) = (__u8)q;
	return XDP_TX;
}

/* msan/test_spill shape: modulo by a constant, stored index into a stack buffer */
SEC("xdp")
int mod32_stack(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	if (data + 16 > end)
		return XDP_PASS;
	__u32 x = *(__u32 *)(data + 4);
	char buf[16] = {};
	__u32 k = x % 10;
	int kk = k;
	if (kk > 9 || kk < 0)
		return XDP_DROP;
	buf[kk] = 1;
	*(__u8 *)(data + 8) = buf[(k + 1) % 10] + buf[kk] * 7;
	*(__u8 *)(data + 9) = (__u8)kk;
	return XDP_TX;
}

char _license[] SEC("license") = "GPL";
