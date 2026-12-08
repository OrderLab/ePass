// SPDX-License-Identifier: GPL-2.0
/*
 * hpload: load one program of a BPF object with libbpf the ordinary way
 * (bpf_object__open_file + bpf_object__load, nothing hint-specific is asked
 * for) and report what happened, including what libbpf did with the
 * object's .epass.hints section.
 *
 *   hpload [-E] [-l LEVEL] [-X] [-D DUMP] [-Y XDUMP] [-v] OBJ PROG
 *
 * -E      open the object as epass-tune does (a map with max_entries 0 gets 1,
 *         no pinning), so counts compare with the search's own loads
 * -l      verifier log level (default 4: statistics)
 * -X      after a successful load: xlated/jited length and xlated hash
 * -D DUMP write the instructions and hint records of the first BPF_PROG_LOAD
 *         of PROG that carried records (or of the last one, if none did):
 *         "INSN idx code dst src off imm", "FUNC insn_off name" (func_info
 *         of the call) and "REC insn_off kind loc_kind loc umin umax smin
 *         smax" lines
 * -Y XDUMP after a successful load, the xlated program (ld_imm64 immediates masked),
 *         one "idx code dst src off imm" line per instruction (implies -X)
 * -v      libbpf messages to stderr
 *
 * stdout: one RESULT line. loads = BPF_PROG_LOAD calls for PROG, hinted =
 * those that carried records; attr = FNV-1a of the last call's attributes
 * with pointers replaced by hashes of what they point to and descriptors
 * masked (equal attr = the kernel was asked the same thing).
 *
 * The syscall is observed by wrapping syscall() (-Wl,--wrap=syscall),
 * nothing is changed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>

#define ATTR_SZ 208
#ifndef offsetofend
#define offsetofend(T, m) (offsetof(T, m) + sizeof(((T *)0)->m))
#endif

static const char *g_target;
static const char *g_dump;
static const char *g_xdump;
static const struct btf *g_btf;
static int g_loads, g_hinted;
static uint64_t g_attr_hash, g_insn_hash;
static unsigned g_insn_cnt, g_attr_size, g_nfuncs;
static bool g_dumped;
static bool g_verbose;
static char g_msgs[1 << 16];
static size_t g_msgs_len;

long __real_syscall(long number, ...);

static uint64_t fnv(const void *p, size_t n, uint64_t h)
{
	const unsigned char *c = p;

	while (n--)
		h = (h ^ *c++) * 0x100000001b3ULL;
	return h;
}

/* instructions with process-specific immediates masked: map fds of pseudo
 * ld_imm64, BTF ids of kfunc calls
 */
static uint64_t insns_hash(const struct bpf_insn *in, unsigned cnt)
{
	uint64_t h = 0xcbf29ce484222325ULL;

	for (unsigned i = 0; i < cnt; i++) {
		struct bpf_insn x = in[i];

		if (x.code == (BPF_LD | BPF_IMM | BPF_DW) && x.src_reg && x.src_reg != BPF_PSEUDO_FUNC)
			x.imm = 0;
		if (x.code == (BPF_JMP | BPF_CALL) && x.src_reg == BPF_PSEUDO_KFUNC_CALL)
			x.imm = 0;
		h = fnv(&x, sizeof(x), h);
	}
	return h;
}

static void dump(const union bpf_attr *a, unsigned size)
{
	const struct bpf_insn *in = (const void *)(uintptr_t)a->insns;
	FILE *f = fopen(g_dump, "w");

	if (!f)
		return;
	for (unsigned i = 0; i < a->insn_cnt; i++)
		fprintf(f, "INSN %u %02x %u %u %d %d\n", i, in[i].code, in[i].dst_reg, in[i].src_reg, in[i].off, in[i].imm);
	if (a->func_info && a->func_info_cnt && a->func_info_rec_size >= 8) {
		const char *r = (const void *)(uintptr_t)a->func_info;

		for (unsigned i = 0; i < a->func_info_cnt; i++) {
			const struct bpf_func_info *fi = (const void *)(r + (size_t)i * a->func_info_rec_size);
			const struct btf_type *t = g_btf ? btf__type_by_id(g_btf, fi->type_id) : NULL;

			fprintf(f, "FUNC %u %s\n", fi->insn_off, t ? btf__name_by_offset(g_btf, t->name_off) : "?");
		}
	}
	if (size >= offsetofend(union bpf_attr, hint_info_rec_size) && a->hint_info_cnt) {
		const char *r = (const void *)(uintptr_t)a->hint_info;

		for (unsigned i = 0; i < a->hint_info_cnt; i++) {
			const struct bpf_hint_info *h = (const void *)(r + (size_t)i * a->hint_info_rec_size);

			fprintf(f, "REC %u %u %u %d %llu %llu %lld %lld\n", h->insn_off, h->kind, h->loc_kind, h->loc,
				(unsigned long long)h->umin, (unsigned long long)h->umax, (long long)h->smin,
				(long long)h->smax);
		}
	}
	fclose(f);
}

static void observe(const union bpf_attr *in, unsigned size)
{
	union bpf_attr a;
	uint64_t h = 0xcbf29ce484222325ULL;
	unsigned n = size < sizeof(a) ? size : sizeof(a);
	bool hinted;

	memset(&a, 0, sizeof(a));
	memcpy(&a, in, n);
	hinted = size >= offsetofend(union bpf_attr, hint_info_rec_size) && a.hint_info_cnt;
	g_loads++;
	g_hinted += hinted;
	g_insn_cnt = a.insn_cnt;
	g_attr_size = size;
	g_nfuncs = a.func_info ? a.func_info_cnt : 0;
	g_insn_hash = insns_hash((const void *)(uintptr_t)a.insns, a.insn_cnt);
	h = fnv(&g_insn_hash, 8, h);
	if (a.license)
		h = fnv((const char *)(uintptr_t)a.license, strlen((const char *)(uintptr_t)a.license), h);
	if (a.func_info && a.func_info_cnt)
		h = fnv((const void *)(uintptr_t)a.func_info, (size_t)a.func_info_cnt * a.func_info_rec_size, h);
	if (a.line_info && a.line_info_cnt)
		h = fnv((const void *)(uintptr_t)a.line_info, (size_t)a.line_info_cnt * a.line_info_rec_size, h);
	if (hinted)
		h = fnv((const void *)(uintptr_t)a.hint_info, (size_t)a.hint_info_cnt * a.hint_info_rec_size, h);
	/* pointers and descriptors: masked */
	a.insns = a.license = a.log_buf = a.func_info = a.line_info = a.fd_array = a.core_relos = 0;
	a.prog_btf_fd = 0;
	a.attach_prog_fd = 0;
	a.prog_token_fd = 0;
	if (size >= offsetofend(union bpf_attr, hint_info_rec_size))
		a.hint_info = 0;
	h = fnv(&a, n, h);
	h = fnv(&size, sizeof(size), h);
	g_attr_hash = h;
	if (g_dump && !g_dumped)
		dump(in, size);
	if (hinted)
		g_dumped = true;
}

long __wrap_syscall(long number, ...)
{
	long a[6];
	va_list ap;
	int i;

	va_start(ap, number);
	for (i = 0; i < 6; i++)
		a[i] = va_arg(ap, long);
	va_end(ap);
	if (number == __NR_bpf && a[0] == BPF_PROG_LOAD && g_target) {
		const union bpf_attr *in = (const void *)a[1];

		if ((unsigned)a[2] > offsetof(union bpf_attr, prog_name) &&
		    !strncmp(in->prog_name, g_target, BPF_OBJ_NAME_LEN - 1))
			observe(in, (unsigned)a[2]);
	}
	return __real_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}

static int print(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	char line[1024];
	int n = vsnprintf(line, sizeof(line), fmt, ap);

	if (g_verbose)
		fputs(line, stderr);
	if (n > 0 && strstr(line, "verifier hint") && g_msgs_len + n + 1 < sizeof(g_msgs)) {
		memcpy(g_msgs + g_msgs_len, line, n);
		g_msgs_len += n;
		g_msgs[g_msgs_len] = 0;
	}
	return 0;
}

static void last_error(const char *log, char *out, size_t outsz)
{
	const char *p = log, *best = NULL, *best_end = NULL;

	out[0] = 0;
	while (*p) {
		const char *e = strchr(p, '\n');

		if (!e)
			e = p + strlen(p);
		if (e > p && strncmp(p, "processed ", 10) && strncmp(p, "verification time", 17) &&
		    strncmp(p, "stack depth", 11) && strncmp(p, "hints:", 6) && strncmp(p, "hint[", 5)) {
			best = p;
			best_end = e;
		}
		p = *e ? e + 1 : e;
	}
	if (best) {
		size_t n = best_end - best;

		if (n >= outsz)
			n = outsz - 1;
		memcpy(out, best, n);
		out[n] = 0;
		for (char *c = out; *c; c++)
			if (*c == '"' || *c == '\t')
				*c = '\'';
	}
}

int main(int argc, char **argv)
{
	bool epass_open = false, xinfo = false;
	int level = 4, opt;
	static char log[64 << 20];
	struct bpf_object *obj;
	struct bpf_program *p, *target = NULL;
	long processed = -1, h_cnt = -1, h_app = -1, h_ign = -1, xlated = -1, jited = -1;
	uint64_t xh = 0;
	char msg[300] = "";
	const char *q;
	int err;
	double t0, t1;
	struct timespec ts;

	while ((opt = getopt(argc, argv, "El:XD:Y:v")) != -1) {
		switch (opt) {
		case 'E': epass_open = true; break;
		case 'l': level = atoi(optarg); break;
		case 'X': xinfo = true; break;
		case 'D': g_dump = optarg; break;
		case 'Y': g_xdump = optarg; xinfo = true; break;
		case 'v': g_verbose = true; break;
		default:
			fprintf(stderr, "usage: hpload [-E] [-l LEVEL] [-X] [-D DUMP] [-Y XDUMP] [-v] OBJ PROG\n");
			return 2;
		}
	}
	if (optind + 2 != argc) {
		fprintf(stderr, "usage: hpload [-E] [-l LEVEL] [-X] [-D DUMP] [-Y XDUMP] [-v] OBJ PROG\n");
		return 2;
	}
	libbpf_set_print(print);
	obj = bpf_object__open_file(argv[optind], NULL);
	if (!obj) {
		printf("RESULT prog=%s verdict=OPENFAIL err=%d\n", argv[optind + 1], -errno);
		return 1;
	}
	bpf_object__for_each_program(p, obj) {
		bool me = !strcmp(bpf_program__name(p), argv[optind + 1]);

		bpf_program__set_autoload(p, me);
		if (me)
			target = p;
	}
	if (!target) {
		printf("RESULT prog=%s verdict=NOPROG err=%d\n", argv[optind + 1], -ENOENT);
		bpf_object__close(obj);
		return 1;
	}
	if (epass_open) {
		struct bpf_map *m;

		bpf_object__for_each_map(m, obj) {
			enum bpf_map_type ty = bpf_map__type(m);

			bpf_map__set_pin_path(m, NULL);
			if (ty != BPF_MAP_TYPE_SK_STORAGE && ty != BPF_MAP_TYPE_TASK_STORAGE &&
			    ty != BPF_MAP_TYPE_INODE_STORAGE && ty != BPF_MAP_TYPE_CGROUP_STORAGE &&
			    ty != BPF_MAP_TYPE_CGRP_STORAGE && ty != BPF_MAP_TYPE_STRUCT_OPS &&
			    bpf_map__max_entries(m) == 0)
				bpf_map__set_max_entries(m, 1);
		}
	}
	bpf_program__set_log_level(target, level);
	bpf_program__set_log_buf(target, log, sizeof(log));
	g_target = bpf_program__name(target);
	g_btf = bpf_object__btf(obj);
	clock_gettime(CLOCK_MONOTONIC, &ts);
	t0 = ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
	err = bpf_object__load(obj);
	clock_gettime(CLOCK_MONOTONIC, &ts);
	t1 = ts.tv_sec * 1e3 + ts.tv_nsec / 1e6;
	g_target = NULL;
	if ((q = strstr(log, "processed ")))
		sscanf(q, "processed %ld insns", &processed);
	if ((q = strstr(log, "BPF program is too large. Processed ")))
		sscanf(q, "BPF program is too large. Processed %ld", &processed);
	if ((q = strstr(log, "hints: ")))
		sscanf(q, "hints: %ld records, %ld applied, %ld ignored", &h_cnt, &h_app, &h_ign);
	if (err)
		last_error(log, msg, sizeof(msg));
	if (!err && xinfo) {
		struct bpf_prog_info info = {};
		__u32 len = sizeof(info);
		int fd = bpf_program__fd(target);

		if (!bpf_prog_get_info_by_fd(fd, &info, &len)) {
			struct bpf_insn *buf = calloc(1, info.xlated_prog_len ? info.xlated_prog_len : 8);
			struct bpf_prog_info i2 = {};
			__u32 l2 = sizeof(i2);

			xlated = info.xlated_prog_len / 8;
			jited = info.jited_prog_len;
			i2.xlated_prog_len = info.xlated_prog_len;
			i2.xlated_prog_insns = (uintptr_t)buf;
			if (!bpf_prog_get_info_by_fd(fd, &i2, &l2)) {
				/* kernel addresses and map ids differ between loads */
				for (long k = 0; k < xlated; k++)
					if (buf[k].code == (BPF_LD | BPF_IMM | BPF_DW)) {
						buf[k].imm = 0;
						if (k + 1 < xlated)
							buf[k + 1].imm = 0;
					}
				xh = insns_hash(buf, xlated);
				if (g_xdump) {
					FILE *xf = fopen(g_xdump, "w");

					for (long k = 0; xf && k < xlated; k++)
						fprintf(xf, "%ld %02x %u %u %d %d\n", k, buf[k].code, buf[k].dst_reg,
							buf[k].src_reg, buf[k].off, buf[k].imm);
					if (xf)
						fclose(xf);
				}
			}
			free(buf);
		}
	}
	{
		unsigned sent = 0, failed = 0, rewrote = 0, ignored = 0, placed = 0;

		if ((q = strstr(g_msgs, "loaded with ")))
			sscanf(q, "loaded with %u", &sent);
		if ((q = strstr(g_msgs, "load with ")))
			sscanf(q, "load with %u", &failed);
		if (strstr(g_msgs, "are not sent"))
			rewrote = 1;
		for (q = g_msgs; (q = strstr(q, "; ignored")); q++)
			ignored++;
#ifndef HPLOAD_BASE
		bpf_program__hint_info(target, &placed);
#endif
		printf("RESULT prog=%s verdict=%s err=%d processed=%ld hints=%ld applied=%ld ignored=%ld loads=%d hinted=%d "
		       "placed=%u sent=%u retried=%u rewrote=%u dropped=%u insns=%u funcs=%u insn_hash=%016llx attr=%016llx attr_size=%u "
		       "wall_ms=%.1f",
		       argv[optind + 1], err ? "FAIL" : "OK", err, processed, h_cnt, h_app, h_ign, g_loads, g_hinted, placed,
		       sent, failed, rewrote, ignored, g_insn_cnt, g_nfuncs, (unsigned long long)g_insn_hash,
		       (unsigned long long)g_attr_hash, g_attr_size, t1 - t0);
	}
	if (xinfo && !err)
		printf(" xlated=%ld jited=%ld xlated_hash=%016llx", xlated, jited, (unsigned long long)xh);
	if (err)
		printf(" msg=\"%s\"", msg);
	printf("\n");
	bpf_object__close(obj);
	return err ? 1 : 0;
}
