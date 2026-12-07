/* Benchmark programs, shared by the BPF object (bench.bpf.c) and the kernel module (kmod/).
 * In the module SEC() expands to "static noinline", bpf_for to a plain loop, can_loop to 1. */
#pragma once
/* loop forms: 6.12 uses may_goto (can_loop); the KV66 build (Linux 6.6 probe, no may_goto) uses open-coded iterators */
#ifdef KV66
#define FORN(i, n)     bpf_for(i, 0, (int)(n))
#define FORN2(i, n, m) bpf_for(i, 0, (int)((n) < (m) ? (n) : (m)))
#else
#define FORN(i, n)     for (i = zero; (i) < (n) && can_loop; (i)++)
#define FORN2(i, n, m) for (i = zero; (i) < (n) && (i) < (m) && can_loop; (i)++)
#endif

/* inputs shared by every backend */
KB_GLOBAL __u32 keys[NKEYS] DATA_SEC(".bss.keys");
KB_GLOBAL hptr ptrs[NKEYS] DATA_SEC(".bss.ptrs");  /* allocator microbenchmark */
KB_GLOBAL hptr g_list, g_tree, g_buckets;     /* roots (live in .bss, point into the heap) */

/* array index the verifier can bound: the barrier stops clang from strength-reducing
 * the masked index into a pointer induction variable (whose range the verifier loses) */
#ifdef WA_NO_AIDX               /* probe: workaround removed */
#define AIDX(i) ((__u32)(i) & (NKEYS - 1))
#else
#define AIDX(i) ({ __u32 __i = (__u32)(i); barrier_var(__i); __i & (NKEYS - 1); })
#endif
#define KEY(i)        ((__u64)keys[AIDX(i)])
#define KEY_LOOKUP(i) KEY((i) * 40503u)          /* another permutation */
#define KEY_DELETE(i) KEY((i) * 40503u + 12345u)

/* the stored zero comes from a global so that clang cannot merge the four stores into a
 * memset (LLVM 21 lowers a memset on an address_space(1) pointer without the cast the
 * verifier needs: "R3 invalid mem access 'scalar'") */
/* A: the verifier only accepts addr_space_cast in programs that reference the arena map */
#if defined(BACKEND_A) && !defined(WA_NO_PROLOGUE)
#define PROLOGUE() asm volatile("" :: "r"(&arena))
#else
#define PROLOGUE() do { } while (0)
#endif

static __always_inline int zero_blk(hptr p)
{
#ifdef WA_NO_ZERO
	__u64 z = 0;
#else
	__u64 z = zero;
#endif

	STF(p, struct ds_tnode, left, HZERO);
	STF(p, struct ds_tnode, right, HZERO);
	STF(p, struct ds_tnode, key, z);
	STF(p, struct ds_tnode, val, z);
	return 0;
	TRAP_EXIT(-ERR_FAULT);
}

SEC("syscall")
int p_reset(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 t0 = bpf_ktime_get_ns();

	heap_reset();
	g_list = alloc_blk();
	g_tree = alloc_blk();
	g_buckets = alloc_region(HT_NB * 8);
	if (g_list == HNULL || g_tree == HNULL || g_buckets == HNULL) {
		CTX(c)->err = 1;
		return 0;
	}
	CTX(c)->err = zero_blk(g_list) + zero_blk(g_tree);
#if !defined(BACKEND_A)
	{	/* arena pages are zeroed by the kernel; map heaps are reused */
		int i;

		bpf_for(i, 0, HT_NB)
			HSTORE(hptr, HADD(g_buckets, (__u64)i * 8), 0, HNULL);
	}
#endif
	CTX(c)->ns = bpf_ktime_get_ns() - t0;
	return 0;
	TRAP_EXIT(-ERR_FAULT);
}

/* arg = 0: alloc n -> ptrs[], 1: free ptrs[0..n), 2: n alloc/free pairs, 3: free in permuted order */
SEC("syscall")
int p_alloc(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 n = c->n, t0, t1, err = 0, sum = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	if (c->arg == 0) {
		FORN2(i, n, NKEYS) {
			hptr p = alloc_blk();
			err += p == HNULL;
			ptrs[AIDX(i)] = p;
		}
	} else if (c->arg == 1) {
		FORN2(i, n, NKEYS)
			err += free_blk(ptrs[AIDX(i)]) != 0;
	} else if (c->arg == 3) {      /* free in key-permuted order: scatters the free list */
		FORN2(i, n, NKEYS)
			err += free_blk(ptrs[AIDX(KEY(i) - 1)]) != 0;
	} else {
		FORN(i, n) {
			hptr p = alloc_blk();
			if (p == HNULL) {
				err++;
				continue;
			}
			sum += (__u64)p & 0xff;
			err += free_blk(p) != 0;
		}
	}
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->err = err;
	CTX(c)->sum = sum;
	return 0;
}

SEC("syscall")
int p_list_ins(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 n = c->n, t0, t1, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	FORN(i, n)
		err += list_insert(g_list, KEY(i)) != 0;
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->err = err;
	return 0;
}

/* reps full traversals: look up the first-inserted key (= the tail) */
SEC("syscall")
int p_list_find(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 reps = c->reps, t0, t1, sum = 0, visited = 0, err = 0;
	__u64 key = KEY(c->arg);
	__u32 r;

	t0 = bpf_ktime_get_ns();
	FORN(r, reps) {
		__s64 v = list_find(g_list, key, &visited);
		if (v < 0)
			err++;
		else
			sum += v;
	}
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->sum = sum;
	CTX(c)->aux = visited;
	CTX(c)->err = err;
	return 0;
}

SEC("syscall")
int p_list_del(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 n = c->n, t0, t1, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	FORN(i, n)
		err += list_del_head(g_list) != 0;
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->err = err;
	return 0;
}

SEC("syscall")
int p_bst_ins(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 n = c->n, t0, t1, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	FORN(i, n) {
		__u64 k = KEY(i);
		err += bst_insert(g_tree, k, k * 3) != 0;
	}
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->err = err;
	return 0;
}

SEC("syscall")
int p_bst_find(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 n = c->n, t0, t1, err = 0, sum = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	FORN(i, n) {
		__s64 v = bst_find(g_tree, KEY_LOOKUP(i));
		if (v < 0)
			err++;
		else
			sum += v;
	}
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->err = err;
	CTX(c)->sum = sum;
	return 0;
}

SEC("syscall")
int p_bst_del(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 n = c->n, t0, t1, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	FORN(i, n)
		err += bst_delete(g_tree, KEY_DELETE(i)) != 0;
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->err = err;
	return 0;
}

SEC("syscall")
int p_ht_ins(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 n = c->n, t0, t1, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	FORN(i, n) {
		__u64 k = KEY(i);
		err += ht_insert(g_buckets, k, k * 3) != 0;
	}
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->err = err;
	return 0;
}

SEC("syscall")
int p_ht_find(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 n = c->n, t0, t1, err = 0, sum = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	FORN(i, n) {
		__s64 v = ht_find(g_buckets, KEY_LOOKUP(i));
		if (v < 0)
			err++;
		else
			sum += v;
	}
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->err = err;
	CTX(c)->sum = sum;
	return 0;
}

SEC("syscall")
int p_ht_del(struct bench_ctx *c)
{
	PROLOGUE();
	__u64 n = c->n, t0, t1, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	FORN(i, n)
		err += ht_delete(g_buckets, KEY_DELETE(i)) != 0;
	t1 = bpf_ktime_get_ns();
	CTX(c)->ns = t1 - t0;
	CTX(c)->err = err;
	return 0;
}

#ifndef KMOD
/* arg: 1 UAF read, 2 OOB read into the neighbour object, 3 double free, 4 wild pointer read,
 * 5 NULL read, 6 UAF write over the free-list link, 7 pointer aliased by +2^32.
 * retval: 0 = no check fired; -ERR_FAULT = the backend trapped the access. */
SEC("syscall")
int p_safety(struct bench_ctx *c)
{
	PROLOGUE();
	hptr n, m, a, b;
	__u64 v = 0;

	n = alloc_blk();
	m = alloc_blk();
	if (n == HNULL || m == HNULL)
		return 1;
	STF(n, struct ds_tnode, key, 0x1234);
	STF(m, struct ds_tnode, key, 0x5678);
	CTX(c)->aux = 0;
	CTX(c)->sum = 0;
	switch (c->arg) {
	case 1:
		free_blk(n);
		v = LDF(n, struct ds_tnode, key);
		break;
	case 2:                        /* n's object is BLK bytes: read at n + BLK + 16 */
		v = HLOAD(__u64, n, BLK + FOFF(struct ds_tnode, key));
		break;
	case 3:
		if (free_blk(n) || free_blk(n))   /* a checking backend reports the second free */
			return -ERR_FAULT;
		a = alloc_blk();
		b = alloc_blk();
		CTX(c)->sum = (a == b);       /* 1: two live objects alias */
		v = (__u64)a;
		break;
	case 4:
		v = HLOAD(__u64, WILD_PTR, 0);
		break;
	case 5:
		v = HLOAD(__u64, HNULL, FOFF(struct ds_tnode, key));
		break;
	case 6:
		free_blk(n);
		STF(n, struct ds_tnode, left, (hptr)0x1000);   /* overwrite the free-list link (word 0) */
		a = alloc_blk();
		b = alloc_blk();
		CTX(c)->sum = ((__u64)b & 0xffffffff) == 0x1000;  /* 1: allocator handed out an attacker-chosen address */
		v = (__u64)b;
		break;
	case 7:
		v = HLOAD(__u64, ALIAS_PTR(n), FOFF(struct ds_tnode, key));
		break;
	}
	CTX(c)->aux = v;
	return 0;
	TRAP_EXIT(-ERR_FAULT);
}

/* single-dereference probes: the bytecode / JITed code of one (and of four) field accesses */
SEC("syscall")
int p_deref1(struct bench_ctx *c)
{
	hptr p = (hptr)c->arg;

	PROLOGUE();
	CTX(c)->sum = LDF(p, struct ds_tnode, key);
	return 0;
	TRAP_EXIT(-ERR_FAULT);
}

SEC("syscall")
int p_deref4(struct bench_ctx *c)
{
	hptr p = (hptr)c->arg;

	PROLOGUE();
	CTX(c)->sum = LDF(p, struct ds_tnode, key) + LDF(p, struct ds_tnode, val) +
		 (__u64)LDF(p, struct ds_tnode, left) + (__u64)LDF(p, struct ds_tnode, right);
	return 0;
	TRAP_EXIT(-ERR_FAULT);
}

#endif /* KMOD */
