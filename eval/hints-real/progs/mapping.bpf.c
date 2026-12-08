// SPDX-License-Identifier: GPL-2.0
/* Offset test for verifier hints carried in the object: three programs share
 * subprograms that libbpf appends in a different order for each of them, so
 * the same function lands at a different instruction index in every program.
 * Every function has joins whose registers carry two scalar values (the
 * candidates of the record search) and a map lookup (ld_imm64) before them.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u64);
} vals SEC(".maps");

static __always_inline __u64 get(__u32 k)
{
	__u64 *v = bpf_map_lookup_elem(&vals, &k);

	return v ? *v : 7;
}

static __noinline __u64 leaf(__u64 x)
{
	__u64 a = get(x & 63);

	if (a > 10)
		a = 3;
	else
		a = 5;
	return a + x;
}

static __noinline __u64 shared_a(__u64 x)
{
	__u64 y = get(1);

	if (y & 1)
		x += 9;
	else
		x += 2;
	return leaf(x) + y;
}

static __noinline __u64 shared_b(__u64 x)
{
	__u64 y = get(2), z = 0;

	if (x > 100)
		z = 11;
	else
		z = 4;
	if (y > 5)
		y = 1;
	return leaf(z + y);
}

static __noinline __u64 solo(__u64 x)
{
	return x > 3 ? get(3) : get(4);
}

__noinline int glob(int x)
{
	int r = 1;

	if (x > 0)
		r = 2;
	return r;
}

SEC("xdp")
int p1(struct xdp_md *c)
{
	__u64 n = c->data_end - c->data;

	return (shared_a(n) + shared_b(n) + glob(n)) & 1 ? XDP_PASS : XDP_DROP;
}

SEC("xdp")
int p2(struct xdp_md *c)
{
	__u64 n = c->data_end - c->data;

	return (shared_b(n) + shared_a(n)) & 1 ? XDP_PASS : XDP_DROP;
}

SEC("xdp")
int p3(struct xdp_md *c)
{
	__u64 n = c->data_end - c->data;

	return (solo(n) + leaf(n) + glob(n)) & 1 ? XDP_PASS : XDP_DROP;
}

char _license[] SEC("license") = "GPL";
