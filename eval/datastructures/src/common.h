/* Shared definitions for the data-structure benchmark.
 * Included by BPF programs, the user-space driver and the kernel module. */
#pragma once

#define NKEYS     65536u          /* number of keys / nodes */
#define BLK       32u             /* allocator block size (bytes) */
#define LOG_BLK   5
#define HT_LOG    16              /* hash table: 2^16 buckets */
#define HT_NB     (1u << HT_LOG)

/* test_run context: inputs and outputs of one BPF_PROG_TEST_RUN call */
struct bench_ctx {
	unsigned long long n;     /* in: number of operations */
	unsigned long long reps;  /* in: inner repetitions */
	unsigned long long arg;   /* in: op-specific argument */
	unsigned long long ns;    /* out: elapsed ns (bpf_ktime_get_ns) */
	unsigned long long sum;   /* out: checksum */
	long long err;            /* out: error count / code */
	unsigned long long aux;   /* out: extra */
};

/* Deterministic key permutation shared by every backend (and the module). */
static inline unsigned long long xs64(unsigned long long *s)
{
	unsigned long long x = *s;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*s = x;
	return x;
}

/* n must be NKEYS; the masks are no-ops that keep the BPF verifier happy */
#define KMASK (NKEYS - 1)
#ifndef GK_OK
#define GK_OK 1               /* BPF defines it as can_loop */
#endif
static inline void gen_keys(unsigned int *keys, unsigned int n)
{
	unsigned long long s = 0x9E3779B97F4A7C15ull;
	unsigned int i;

	for (i = 0; i < n && GK_OK; i++)
		keys[i & KMASK] = i + 1;            /* keys 1..n (0 is never a key) */
	for (i = n - 1; i > 0 && GK_OK; i--) {   /* Fisher-Yates */
		unsigned int j = (unsigned int)(xs64(&s) % (i + 1));
		unsigned int t = keys[i & KMASK];
		keys[i & KMASK] = keys[j & KMASK];
		keys[j & KMASK] = t;
	}
}

static inline unsigned int ht_hash(unsigned long long key)
{
	return ((unsigned int)key * 2654435761u) >> (32 - HT_LOG);
}
