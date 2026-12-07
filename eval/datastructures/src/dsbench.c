// SPDX-License-Identifier: GPL-2.0
/* User-space driver for the benchmark (runs inside the guest).
 *
 *   dsbench [-r reps] [-c cpu] [-f trav] [-j out.jsonl] [-D dumpdir] obj...      measure (round-robin over objs)
 *   dsbench -L [-D dumpdir] [-v] obj...                                          load only: verifier/JIT stats
 *   dsbench -S obj...                                                            safety tests only
 *
 * Every program is BPF_PROG_TYPE_SYSCALL and is run with BPF_PROG_TEST_RUN; the
 * batch is timed inside the program with bpf_ktime_get_ns().  Output is JSON lines.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <sched.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "common.h"

struct be {
	char name[32];
	const char *path;
	struct bpf_object *obj;
	double load_ms;
	long memfree_before_kb, memfree_after_load_kb;
};

static int verbose;

static double now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

static long memfree_kb(void)
{
	FILE *f = fopen("/proc/meminfo", "r");
	char l[256];
	long v = -1;

	if (!f)
		return -1;
	while (fgets(l, sizeof l, f))
		if (sscanf(l, "MemFree: %ld kB", &v) == 1)
			break;
	fclose(f);
	return v;
}

/* /proc/stat: busy and steal ticks of one cpu (USER_HZ = 100) */
static void cpu_ticks(int cpu, unsigned long *busy, unsigned long *steal)
{
	FILE *f = fopen("/proc/stat", "r");
	char l[512];
	char tag[16];

	snprintf(tag, sizeof tag, "cpu%d ", cpu);
	*busy = *steal = 0;
	if (!f)
		return;
	while (fgets(l, sizeof l, f)) {
		unsigned long u, n, s, id, iw, irq, sirq, st;

		if (strncmp(l, tag, strlen(tag)))
			continue;
		if (sscanf(l + strlen(tag), "%lu %lu %lu %lu %lu %lu %lu %lu",
			   &u, &n, &s, &id, &iw, &irq, &sirq, &st) >= 8) {
			*busy = u + n + s + irq + sirq;
			*steal = st;
		}
		break;
	}
	fclose(f);
}

static double thread_cpu_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
	return ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
}

/* "memlock:" line of /proc/self/fdinfo/<fd> (kernel's map_mem_usage) */
static long map_memlock(int fd)
{
	char path[64], l[256];
	long v = -1;
	FILE *f;

	snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
	f = fopen(path, "r");
	if (!f)
		return -1;
	while (fgets(l, sizeof l, f))
		if (sscanf(l, "memlock:\t%ld", &v) == 1)
			break;
	fclose(f);
	return v;
}

static void print_maps(const char *be, struct bpf_object *o)
{
	struct bpf_map *m;
	long total = 0;

	bpf_object__for_each_map(m, o) {
		long ml = map_memlock(bpf_map__fd(m));

		printf("{\"kind\":\"map\",\"v\":\"%s\",\"map\":\"%s\",\"type\":%d,\"value_size\":%u,\"max_entries\":%u,\"memlock\":%ld}\n",
		       be, bpf_map__name(m), bpf_map__type(m), bpf_map__value_size(m), bpf_map__max_entries(m), ml);
		if (ml > 0)
			total += ml;
	}
	printf("{\"kind\":\"maps_total\",\"v\":\"%s\",\"memlock\":%ld}\n", be, total);
}

static int libbpf_print(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	if (lvl == LIBBPF_DEBUG && !verbose)
		return 0;
	return vfprintf(stderr, fmt, ap);
}

static struct bpf_object *open_obj(const char *path, const char *only_prog)
{
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	struct bpf_program *p;

	if (!obj || libbpf_get_error(obj)) {
		fprintf(stderr, "open %s failed\n", path);
		return NULL;
	}
	bpf_object__for_each_program(p, obj) {
		bpf_program__set_type(p, BPF_PROG_TYPE_SYSCALL);
		bpf_program__set_flags(p, BPF_F_SLEEPABLE);
		if (only_prog)
			bpf_program__set_autoload(p, !strcmp(bpf_program__name(p), only_prog));
	}
	return obj;
}

static int prog_info(struct bpf_program *p, struct bpf_prog_info *info, void *jit, __u32 *jit_len,
		     void *xl, __u32 *xl_len)
{
	__u32 len = sizeof(*info);

	memset(info, 0, sizeof(*info));
	if (jit) {
		info->jited_prog_insns = (__u64)(unsigned long)jit;
		info->jited_prog_len = *jit_len;
	}
	if (xl) {
		info->xlated_prog_insns = (__u64)(unsigned long)xl;
		info->xlated_prog_len = *xl_len;
	}
	return bpf_prog_get_info_by_fd(bpf_program__fd(p), info, &len);
}

static void dump_prog(const char *dir, const char *be, struct bpf_program *p)
{
	struct bpf_prog_info info;
	__u32 jl, xl;
	void *jit, *xlt;
	char path[512];
	FILE *f;

	if (prog_info(p, &info, NULL, NULL, NULL, NULL))
		return;
	jl = info.jited_prog_len;
	xl = info.xlated_prog_len;
	jit = calloc(1, jl ? jl : 1);
	xlt = calloc(1, xl ? xl : 1);
	if (prog_info(p, &info, jit, &jl, xlt, &xl) == 0) {
		snprintf(path, sizeof path, "%s/%s.%s.jit.bin", dir, be, bpf_program__name(p));
		f = fopen(path, "w");
		if (f) {
			fwrite(jit, 1, info.jited_prog_len, f);
			fclose(f);
		}
		snprintf(path, sizeof path, "%s/%s.%s.xlated.bin", dir, be, bpf_program__name(p));
		f = fopen(path, "w");
		if (f) {
			fwrite(xlt, 1, info.xlated_prog_len, f);
			fclose(f);
		}
	}
	free(jit);
	free(xlt);
}

static void print_prog_stats(const char *be, struct bpf_program *p, double load_ms)
{
	struct bpf_prog_info info;

	if (prog_info(p, &info, NULL, NULL, NULL, NULL)) {
		fprintf(stderr, "get_info %s failed\n", bpf_program__name(p));
		return;
	}
	printf("{\"kind\":\"prog\",\"v\":\"%s\",\"prog\":\"%s\",\"xlated_insns\":%u,\"jited_bytes\":%u,"
	       "\"verified_insns\":%u,\"load_ms\":%.2f,\"type\":%u}\n",
	       be, bpf_program__name(p), info.xlated_prog_len / 8, info.jited_prog_len,
	       info.verified_insns, load_ms, info.type);
}

/* load-only mode: per-program verification stats and load time */
static int load_only(struct be *b, const char *dumpdir)
{
	struct bpf_program *p;
	struct bpf_object *obj;
	double t0, base_ms;
	int err;

	/* baseline: maps only (no program autoloaded) */
	obj = open_obj(b->path, "__none__");
	if (!obj)
		return 1;
	t0 = now_ms();
	err = bpf_object__load(obj);
	base_ms = now_ms() - t0;
	bpf_object__close(obj);
	if (err) {
		printf("{\"kind\":\"loadfail\",\"v\":\"%s\",\"stage\":\"maps\",\"err\":%d}\n", b->name, err);
		return 1;
	}
	printf("{\"kind\":\"maps_only\",\"v\":\"%s\",\"load_ms\":%.2f}\n", b->name, base_ms);

	/* all programs together */
	obj = open_obj(b->path, NULL);
	t0 = now_ms();
	err = bpf_object__load(obj);
	printf("{\"kind\":\"object\",\"v\":\"%s\",\"load_ms\":%.2f,\"err\":%d}\n", b->name, now_ms() - t0, err);
	if (!err) {
		bpf_object__for_each_program(p, obj) {
			if (dumpdir)
				dump_prog(dumpdir, b->name, p);
		}
	}
	bpf_object__close(obj);

	/* each program alone */
	{
		struct bpf_object *all = open_obj(b->path, NULL);
		struct bpf_program *q;
		char names[64][64];
		int n = 0, i;

		bpf_object__for_each_program(q, all)
			if (n < 64)
				snprintf(names[n++], 64, "%s", bpf_program__name(q));
		bpf_object__close(all);
		for (i = 0; i < n; i++) {
			obj = open_obj(b->path, names[i]);
			t0 = now_ms();
			err = bpf_object__load(obj);
			double ms = now_ms() - t0;

			if (err) {
				printf("{\"kind\":\"loadfail\",\"v\":\"%s\",\"prog\":\"%s\",\"err\":%d}\n",
				       b->name, names[i], err);
			} else {
				p = bpf_object__find_program_by_name(obj, names[i]);
				print_prog_stats(b->name, p, ms);
			}
			bpf_object__close(obj);
		}
	}
	return 0;
}

struct run_res {
	struct bench_ctx c;
	int rc;
	int retval;
};

static struct run_res run_prog(struct be *b, const char *prog, __u64 n, __u64 reps, __u64 arg)
{
	struct run_res r;
	struct bpf_program *p = bpf_object__find_program_by_name(b->obj, prog);
	DECLARE_LIBBPF_OPTS(bpf_test_run_opts, opts);

	memset(&r, 0, sizeof r);
	r.rc = -ENOENT;
	if (!p)
		return r;
	r.c.n = n;
	r.c.reps = reps;
	r.c.arg = arg;
	opts.ctx_in = &r.c;
	opts.ctx_size_in = sizeof r.c;
	r.rc = bpf_prog_test_run_opts(bpf_program__fd(p), &opts);
	r.retval = opts.retval;
	return r;
}

static int have(struct be *b, const char *prog)
{
	return bpf_object__find_program_by_name(b->obj, prog) != NULL;
}

static void emit(struct be *b, int rep, const char *op, struct run_res *r, double per_div, const char *unit,
		 double extra_busy, double steal_ticks)
{
	if (r->rc) {
		printf("{\"kind\":\"res\",\"v\":\"%s\",\"rep\":%d,\"op\":\"%s\",\"rc\":%d}\n", b->name, rep, op, r->rc);
		return;
	}
	printf("{\"kind\":\"res\",\"v\":\"%s\",\"rep\":%d,\"op\":\"%s\",\"ns\":%llu,\"div\":%.0f,\"nsop\":%.3f,"
	       "\"unit\":\"%s\",\"err\":%lld,\"sum\":%llu,\"aux\":%llu,\"retval\":%d,\"foreign_ms\":%.0f,\"steal\":%.0f}\n",
	       b->name, rep, op, r->c.ns, per_div, per_div > 0 ? (double)r->c.ns / per_div : 0.0, unit,
	       r->c.err, r->c.sum, r->c.aux, r->retval, extra_busy, steal_ticks);
}

#define RUN(opname, prog, nn, rr, aa, divisor, unit)                                              \
	do {                                                                                      \
		if (have(b, prog)) {                                                              \
			unsigned long b0, s0, b1, s1;                                             \
			double t0 = thread_cpu_ms(), t1;                                          \
			cpu_ticks(cpu, &b0, &s0);                                                 \
			struct run_res r_ = run_prog(b, prog, nn, rr, aa);                        \
			cpu_ticks(cpu, &b1, &s1);                                                 \
			t1 = thread_cpu_ms();                                                     \
			emit(b, rep, opname, &r_, divisor, unit, (b1 - b0) * 10.0 - (t1 - t0),     \
			     (double)(s1 - s0));                                                  \
		}                                                                                 \
	} while (0)

static void one_rep(struct be *b, int rep, int cpu, int trav)
{
	const double N = NKEYS;

	/* allocator micro-benchmark */
	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("alloc_fresh", "p_alloc", NKEYS, 0, 0, N, "ns/op");
	RUN("free", "p_alloc", NKEYS, 0, 1, N, "ns/op");
	RUN("alloc_reuse", "p_alloc", NKEYS, 0, 0, N, "ns/op");
	RUN("free2", "p_alloc", NKEYS, 0, 1, N, "ns/op");
	RUN("alloc_free_pair", "p_alloc", NKEYS, 0, 2, N, "ns/pair");

	/* linked list */
	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("list_ins", "p_list_ins", NKEYS, 0, 0, N, "ns/op");
	RUN("list_find", "p_list_find", 0, trav, 0, (double)trav * N, "ns/node");
	RUN("list_del", "p_list_del", NKEYS, 0, 0, N, "ns/op");

	/* linked list on a scattered free list (blocks handed out in random address order) */
	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("prep_alloc", "p_alloc", NKEYS, 0, 0, N, "ns/op");
	RUN("prep_free_shuf", "p_alloc", NKEYS, 0, 3, N, "ns/op");
	RUN("listS_ins", "p_list_ins", NKEYS, 0, 0, N, "ns/op");
	RUN("listS_find", "p_list_find", 0, trav, 0, (double)trav * N, "ns/node");
	RUN("listS_del", "p_list_del", NKEYS, 0, 0, N, "ns/op");

	/* BST (rbtree for native) */
	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("bst_ins", "p_bst_ins", NKEYS, 0, 0, N, "ns/op");
	RUN("bst_find", "p_bst_find", NKEYS, 0, 0, N, "ns/op");
	RUN("bst_first", "p_bst_first", NKEYS, 0, 0, N, "ns/op");   /* native object only (6.12: no keyed rbtree lookup) */
	RUN("bst_del", "p_bst_del", NKEYS, 0, 0, N, "ns/op");
	RUN("bst_delmin", "p_bst_delmin", NKEYS, 0, 0, N, "ns/op"); /* native object only (6.12: no delete-by-key) */

	/* hash table */
	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("ht_ins", "p_ht_ins", NKEYS, 0, 0, N, "ns/op");
	RUN("ht_find", "p_ht_find", NKEYS, 0, 0, N, "ns/op");
	RUN("ht_del", "p_ht_del", NKEYS, 0, 0, N, "ns/op");
	fflush(stdout);
}

static void safety(struct be *b)
{
	static const char *names[] = { "none", "uaf_read", "oob_read_in_heap", "double_free", "wild_ptr_read",
				       "null_read", "uaf_write_corrupts_freelist", "oob_read_far" };
	int t;

	if (!have(b, "p_safety"))
		return;
	for (t = 1; t < 8; t++) {
		struct run_res r;

		run_prog(b, "p_reset", 0, 0, 0);
		r = run_prog(b, "p_safety", 0, 0, t);
		printf("{\"kind\":\"safety\",\"v\":\"%s\",\"test\":\"%s\",\"rc\":%d,\"retval\":%d,\"err\":%lld,\"sum\":%llu,\"aux\":%llu}\n",
		       b->name, names[t], r.rc, r.retval, r.c.err, r.c.sum, r.c.aux);
	}
}

int main(int argc, char **argv)
{
	int reps = 15, cpu = 3, trav = 20, opt, loadonly = 0, safety_only = 0;
	const char *dumpdir = NULL;
	struct be bes[16];
	int nbe = 0, i, r;
	cpu_set_t set;

	int probe = 0;

	while ((opt = getopt(argc, argv, "r:c:f:D:LSvP")) != -1) {
		switch (opt) {
		case 'r': reps = atoi(optarg); break;
		case 'c': cpu = atoi(optarg); break;
		case 'f': trav = atoi(optarg); break;
		case 'D': dumpdir = optarg; break;
		case 'L': loadonly = 1; break;
		case 'S': safety_only = 1; break;
		case 'v': verbose = 1; break;
		case 'P': probe = 1; break;
		default: return 2;
		}
	}
	libbpf_set_print(libbpf_print);
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof set, &set))
		perror("sched_setaffinity");

	for (i = optind; i < argc && nbe < 16; i++) {
		struct be *b = &bes[nbe];
		const char *base = strrchr(argv[i], '/');

		memset(b, 0, sizeof *b);
		b->path = argv[i];
		base = base ? base + 1 : argv[i];
		/* bench_<V>.bpf.o -> <V> */
		if (!strncmp(base, "probe_", 6)) {
			snprintf(b->name, sizeof b->name, "%s", base + 6);
			char *dot = strstr(b->name, ".bpf.o");
			if (dot)
				*dot = 0;
		} else if (!strncmp(base, "bench_", 6)) {
			snprintf(b->name, sizeof b->name, "%s", base + 6);
			char *dot = strstr(b->name, ".bpf.o");
			if (dot)
				*dot = 0;
		} else {
			snprintf(b->name, sizeof b->name, "%s", base);
		}
		if (probe) {	/* single load of everything: does the verifier accept this object? */
			struct bpf_object *o = open_obj(b->path, NULL);
			double t0 = now_ms();
			long m0 = memfree_kb();
			int e = bpf_object__load(o);
			struct bpf_program *p;

			printf("{\"kind\":\"probe\",\"obj\":\"%s\",\"err\":%d,\"load_ms\":%.1f,\"memfree_delta_kb\":%ld}\n", b->name, e,
			       now_ms() - t0, m0 - memfree_kb());
			if (!e)
				bpf_object__for_each_program(p, o) {
					struct bpf_prog_info info;
					if (!prog_info(p, &info, NULL, NULL, NULL, NULL))
						printf("{\"kind\":\"probeprog\",\"obj\":\"%s\",\"prog\":\"%s\",\"verified_insns\":%u}\n", b->name,
						       bpf_program__name(p), info.verified_insns);
				}
			bpf_object__close(o);
			continue;
		}
		if (loadonly) {
			load_only(b, dumpdir);
			continue;
		}
		b->obj = open_obj(b->path, NULL);
		if (!b->obj)
			return 1;
		b->memfree_before_kb = memfree_kb();
		double t0 = now_ms();
		int err = bpf_object__load(b->obj);

		b->load_ms = now_ms() - t0;
		b->memfree_after_load_kb = memfree_kb();
		if (err) {
			fprintf(stderr, "load %s failed: %d\n", b->path, err);
			return 1;
		}
		print_maps(b->name, b->obj);
		printf("{\"kind\":\"loaded\",\"v\":\"%s\",\"load_ms\":%.2f,\"memfree_delta_kb\":%ld}\n", b->name, b->load_ms,
		       b->memfree_before_kb - b->memfree_after_load_kb);
		nbe++;
	}
	if (loadonly || probe)
		return 0;

	{	/* the same key permutation for every backend, written into the .bss.keys map */
		static unsigned int keys[NKEYS];
		unsigned long long cks = 0;

		gen_keys(keys, NKEYS);
		for (i = 0; i < NKEYS; i++)
			cks = cks * 1000003ull + keys[i];
		printf("{\"kind\":\"keys\",\"checksum\":%llu}\n", cks);
		for (i = 0; i < nbe; i++) {
			struct bpf_map *m, *km = NULL;

			bpf_object__for_each_map(m, bes[i].obj)
				if (bpf_map__is_internal(m) && bpf_map__value_size(m) == sizeof(keys))
					km = m;
			if (!km || bpf_map_update_elem(bpf_map__fd(km), &(__u32){0}, keys, 0))
				fprintf(stderr, "cannot write keys for %s\n", bes[i].name);
		}
	}
	if (safety_only) {
		for (i = 0; i < nbe; i++)
			safety(&bes[i]);
		return 0;
	}
	/* one warm-up rep (not reported), then round-robin so that drift hits every backend alike */
	for (r = -1; r < reps; r++) {
		for (i = 0; i < nbe; i++) {
			if (r < 0) {
				FILE *old = stdout;
				stdout = fopen("/dev/null", "w");
				one_rep(&bes[i], r, cpu, trav);
				fclose(stdout);
				stdout = old;
			} else {
				one_rep(&bes[i], r, cpu, trav);
			}
		}
	}
	/* footprint after the run */
	for (i = 0; i < nbe; i++)
		safety(&bes[i]);
	return 0;
}
