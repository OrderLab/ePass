// Audit probe: a static subprogram verified at two call sites with different argument states.
// cp() passes its own argument `dst` (never rewritten in cp) to a helper; the second call site has an unbounded size.
// Site 1: dst = 16-byte map value, n <= 15, flag unknown (the verifier explores both arms of `if (flag)`: a "from A to B:"
// full state of frame 1 is printed). Site 2: dst = 64-byte map value, n unbounded, flag = 0 (one arm only): rejected in cp.
// Question: which state of `dst` does the repair planner use for the bound at site 2?
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
struct v16 { char b[16]; };
struct v64 { char b[64]; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct v16); } m16 SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct v64); } m64 SEC(".maps");
static __attribute__((noinline)) int cp(char *dst, __u32 n, __u32 flag)
{
	if (flag)
		n &= 7;
	return bpf_probe_read_kernel(dst, n, (void *)0);
}
SEC("tc")
int twosite(struct __sk_buff *skb)
{
	__u32 k = 0;
	char *a = bpf_map_lookup_elem(&m16, &k);
	char *b = bpf_map_lookup_elem(&m64, &k);
	if (!a || !b)
		return 0;
	int r = cp(a, skb->len & 15, skb->mark);
	r += cp(b, skb->len, 0);
	return r;
}
// The same with the sites swapped: the stale state is the looser one (64), the failing site's object is 16 bytes.
static __attribute__((noinline)) int cp2(char *dst, __u32 n, __u32 flag)
{
	if (flag)
		n &= 7;
	return bpf_probe_read_kernel(dst, n, (void *)0);
}
SEC("tc")
int twosite_swapped(struct __sk_buff *skb)
{
	__u32 k = 0;
	char *a = bpf_map_lookup_elem(&m16, &k);
	char *b = bpf_map_lookup_elem(&m64, &k);
	if (!a || !b)
		return 0;
	int r = cp2(b, skb->len & 63, skb->mark);
	r += cp2(a, skb->len, 0);
	return r;
}
char LICENSE[] SEC("license") = "GPL";
