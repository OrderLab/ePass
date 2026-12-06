// SPDX-License-Identifier: GPL-2.0
/*
 * gload: a static, veristat-like per-program loader for verifier-portability
 * measurements. For each program of each object it reopens the object, loads
 * only that program (veristat's map fixups: max_entries 0 -> 1, no pinning),
 * and prints one CSV row with the verdict, instruction counts, the ISA level
 * and notable features of the bytecode before and after loading (the "after"
 * side is what an ePass-patched libbpf actually submitted), and the first
 * verifier error line. A per-program log file keeps libbpf's messages, the
 * level-4 (stats) verifier log and, for failures, the tail of a level-1 log.
 *
 * Builds against stock libbpf or the ePass-patched libbpf (same API); with the
 * latter, LIBBPF_ENABLE_EPASS=1 LIBBPF_EPASS_GOPT=isa=vN enables ePass.
 *
 * Usage: gload [-R] [-t tag] -o out.csv -d logdir obj.o...
 *   -R  do not retry failures with log_level=1
 *   env GLOAD_BTF=path  custom kernel BTF for CO-RE (bpf_object_open_opts.btf_custom_path)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

#define LOG4_SZ (8u << 20)
#define LOG1_SZ (16u << 20) - 1

static char *log4, *log1;
static int log_level = 4;          /* env GLOAD_LOGLEVEL: verifier log level of the main load */
static size_t log_sz = LOG4_SZ;    /* env GLOAD_LOGMB: its buffer size in MB */
static char *msgbuf; /* captured libbpf messages */
static size_t msglen, msgcap;
static int no_retry;
static const char *tag = "";
static char kernel[128];
static FILE *csv;
static const char *logdir = ".";

static int print_fn(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	char tmp[8192];
	int n;

	if (level == LIBBPF_DEBUG)
		return 0;
	n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
	if (n < 0)
		return 0;
	if ((size_t)n >= sizeof(tmp))
		n = sizeof(tmp) - 1;
	if (msglen + n + 1 > msgcap) {
		size_t nc = (msgcap ? msgcap * 2 : 65536) + n;
		char *p = realloc(msgbuf, nc);
		if (!p)
			return 0;
		msgbuf = p;
		msgcap = nc;
	}
	memcpy(msgbuf + msglen, tmp, n);
	msglen += n;
	msgbuf[msglen] = '\0';
	return 0;
}

static void msg_reset(void)
{
	msglen = 0;
	if (msgbuf)
		msgbuf[0] = '\0';
}

/* ---- instruction features ---- */

struct feat {
	int isa;          /* 1..4 */
	int n_v4[6];      /* ldsx, movsx, sdiv/smod, bswap, gotol, (unused) */
	int may_goto, gotox, addr_cast, subcalls, callbacks, kfuncs, backjmp, atomics_fetch, ld_acq_st_rel;
	int helpers[256]; /* helper ids seen (<256) */
};

static void scan(const struct bpf_insn *in, size_t n, struct feat *f)
{
	memset(f, 0, sizeof(*f));
	f->isa = 1;
	for (size_t i = 0; i < n; i++) {
		const struct bpf_insn *x = &in[i];
		__u8 cls = x->code & 7, op = x->code & 0xf0, mode = x->code & 0xe0;
		int need = 1;

		if (x->code == (BPF_LD | BPF_IMM | BPF_DW)) {
			if (x->src_reg == BPF_PSEUDO_FUNC)
				f->callbacks++;
			i++;
			continue;
		}
		switch (cls) {
		case BPF_LDX:
			if (mode == 0x80) { f->n_v4[0]++; need = 4; }
			break;
		case BPF_ALU:
		case BPF_ALU64:
			if ((op == BPF_DIV || op == BPF_MOD) && x->off == 1) { f->n_v4[2]++; need = 4; }
			if (op == BPF_MOV && x->off != 0) {
				if (cls == BPF_ALU64 && x->off == 1 && (x->code & BPF_X) && x->imm)
					f->addr_cast++;
				else { f->n_v4[1]++; need = 4; }
			}
			if (cls == BPF_ALU64 && op == BPF_END) { f->n_v4[3]++; need = 4; }
			break;
		case BPF_STX:
			if (mode == BPF_ATOMIC) {
				if (x->imm == 0x100 || x->imm == 0x110)
					f->ld_acq_st_rel++;
				else if (x->imm != BPF_ADD)
					f->atomics_fetch++;
			}
			break;
		case BPF_JMP32:
			need = 3;
			if (op == BPF_JA) { f->n_v4[4]++; need = 4; }
			else if (x->off < 0) f->backjmp++;
			break;
		case BPF_JMP:
			if (op == BPF_CALL) {
				if (x->src_reg == BPF_PSEUDO_CALL) f->subcalls++;
				else if (x->src_reg == BPF_PSEUDO_KFUNC_CALL) f->kfuncs++;
				else if (x->imm >= 0 && x->imm < 256) f->helpers[x->imm] = 1;
				break;
			}
			if (op == BPF_EXIT)
				break;
			if (x->code == (BPF_JMP | 0xe0 | BPF_K)) { f->may_goto++; break; }
			if (op == BPF_JA && (x->code & BPF_X)) { f->gotox++; break; }
			if (op == BPF_JLT || op == BPF_JLE || op == BPF_JSLT || op == BPF_JSLE)
				need = 2;
			if (x->off < 0) f->backjmp++;
			break;
		}
		if (need > f->isa)
			f->isa = need;
	}
}

static void feat_str(const struct feat *f, char *b, size_t sz)
{
	b[0] = '\0';
#define ADD(name, v) do { if (v) { size_t l = strlen(b); snprintf(b + l, sz - l, "%s%s=%d", l ? " " : "", name, v); } } while (0)
	ADD("ldsx", f->n_v4[0]);
	ADD("movsx", f->n_v4[1]);
	ADD("sdiv", f->n_v4[2]);
	ADD("bswap", f->n_v4[3]);
	ADD("gotol", f->n_v4[4]);
	ADD("may_goto", f->may_goto);
	ADD("gotox", f->gotox);
	ADD("as_cast", f->addr_cast);
	ADD("subcall", f->subcalls);
	ADD("cb", f->callbacks);
	ADD("kfunc", f->kfuncs);
	ADD("backjmp", f->backjmp);
	ADD("atomic_fetch", f->atomics_fetch);
	ADD("ldacq", f->ld_acq_st_rel);
#undef ADD
}

static void helpers_str(const struct feat *f, char *b, size_t sz)
{
	b[0] = '\0';
	for (int i = 0; i < 256; i++)
		if (f->helpers[i]) {
			size_t l = strlen(b);
			snprintf(b + l, sz - l, "%s%d", l ? " " : "", i);
		}
}

/* ---- log helpers ---- */

static long parse_processed(const char *log)
{
	const char *p = log, *q;
	long v = -1;

	while ((q = strstr(p, "processed "))) {
		long t;
		if (sscanf(q, "processed %ld insns", &t) == 1)
			v = t;
		p = q + 10;
	}
	return v;
}

static int boring(const char *l, size_t n)
{
	static const char *pfx[] = { "processed ", "verification time", "stack depth", "Validating", "func#",
				     "-- END", "mark_precise", "last_idx", "regs=", "parent ", NULL };
	if (n == 0)
		return 1;
	for (int i = 0; pfx[i]; i++)
		if (n >= strlen(pfx[i]) && !strncmp(l, pfx[i], strlen(pfx[i])))
			return 1;
	return 0;
}

/* last interesting line of a verifier log (copied into out) */
static void err_line(const char *log, char *out, size_t sz)
{
	const char *end = log + strlen(log), *e = end;

	out[0] = '\0';
	while (e > log) {
		const char *s = e;
		while (s > log && s[-1] != '\n')
			s--;
		size_t n = e - s;
		while (n && (s[n - 1] == '\n' || s[n - 1] == ' '))
			n--;
		if (!boring(s, n)) {
			if (n >= sz)
				n = sz - 1;
			memcpy(out, s, n);
			out[n] = '\0';
			return;
		}
		e = s > log ? s - 1 : log;
	}
}

static void csv_field(FILE *f, const char *s)
{
	fputc('"', f);
	for (; s && *s; s++) {
		if (*s == '"')
			fputs("\"\"", f);
		else if (*s == '\n' || *s == '\r')
			fputc(' ', f);
		else
			fputc(*s, f);
	}
	fputc('"', f);
}

static void tail_lines(FILE *f, const char *log, int nlines)
{
	const char *e = log + strlen(log), *s = e;
	int k = 0;

	while (s > log && k <= nlines) {
		s--;
		if (*s == '\n')
			k++;
	}
	fputs(s, f);
}

/* ---- per program ---- */

static int have_ringbuf = -1;

static void fixup_maps(struct bpf_object *obj)
{
	struct bpf_map *map;

	if (have_ringbuf < 0)
		have_ringbuf = libbpf_probe_bpf_map_type(BPF_MAP_TYPE_RINGBUF, NULL) > 0;
	bpf_object__for_each_map(map, obj) {
		bpf_map__set_pin_path(map, NULL);
		/* libbpf-tools' compat.c: fall back to a perf buffer without ringbuf */
		if (!have_ringbuf && bpf_map__type(map) == BPF_MAP_TYPE_RINGBUF) {
			bpf_map__set_type(map, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
			bpf_map__set_key_size(map, sizeof(int));
			bpf_map__set_value_size(map, sizeof(int));
			bpf_map__set_max_entries(map, libbpf_num_possible_cpus());
			continue;
		}
		{
			/* maps this kernel cannot create (arena, user_ringbuf, ...): do not create them, so
			 * programs that do not use them still load; libbpf poisons the users of such a map. */
			static signed char mt_ok[64];
			int t = bpf_map__type(map);

			if (t >= 0 && t < 64) {
				if (!mt_ok[t])
					mt_ok[t] = libbpf_probe_bpf_map_type(t, NULL) > 0 ? 1 : -1;
				if (mt_ok[t] < 0) {
					bpf_map__set_autocreate(map, false);
					continue;
				}
			}
		}
		if (bpf_map__type(map) == BPF_MAP_TYPE_STACK_TRACE) {
			/* libbpf-tools set these in their user-space half */
			if (!bpf_map__value_size(map))
				bpf_map__set_value_size(map, 127 * 8);
			if (!bpf_map__max_entries(map))
				bpf_map__set_max_entries(map, 1024);
			continue;
		}
		switch (bpf_map__type(map)) {
		case BPF_MAP_TYPE_SK_STORAGE:
		case BPF_MAP_TYPE_TASK_STORAGE:
		case BPF_MAP_TYPE_INODE_STORAGE:
		case BPF_MAP_TYPE_CGROUP_STORAGE:
		case BPF_MAP_TYPE_CGRP_STORAGE:
		case BPF_MAP_TYPE_STRUCT_OPS:
			break;
		default:
			if (bpf_map__max_entries(map) == 0)
				bpf_map__set_max_entries(map, 1);
		}
	}
}

static struct bpf_object *open_obj(const char *path)
{
	LIBBPF_OPTS(bpf_object_open_opts, opts);
	const char *btf = getenv("GLOAD_BTF");

	if (btf && *btf)
		opts.btf_custom_path = btf;
	return bpf_object__open_file(path, &opts);
}

struct result {
	const char *stage; /* open, prepare, load, ok */
	int err;
	size_t orig_insns, final_insns;
	long processed;
	struct feat fo, ff;
	int have_ff;
	char epass[64];
	char ep_detail[256];
	char misshelp[256];
	int ptype_ok;
	double ms;
};

static void epass_status(const char *prog, struct result *r)
{
	char key[512];
	const char *p;

	strcpy(r->epass, "-");
	r->ep_detail[0] = '\0';
	snprintf(key, sizeof(key), "prog '%s': ePass ", prog);
	if ((p = strstr(msgbuf ? msgbuf : "", key))) {
		size_t a, b;
		p += strlen(key);
		if (sscanf(p, "%zu -> %zu", &a, &b) == 2) {
			strcpy(r->epass, "applied");
			return;
		}
		if (!strncmp(p, "failed", 6))
			strcpy(r->epass, "fallback");
		else if (!strncmp(p, "rejected", 8))
			strcpy(r->epass, "rejected");
		else
			strcpy(r->epass, "other");
	}
	snprintf(key, sizeof(key), "ePass log for '%s':\n", prog);
	if ((p = strstr(msgbuf ? msgbuf : "", key))) {
		const char *q, *best = NULL;
		p += strlen(key);
		/* first line mentioning error/unsupported */
		for (q = p; *q; ) {
			const char *e = strchr(q, '\n');
			size_t n = e ? (size_t)(e - q) : strlen(q);
			if (memmem(q, n, "rror", 4) || memmem(q, n, "nsupported", 10) || memmem(q, n, "reject", 6)) {
				best = q;
				break;
			}
			if (!e || !strncmp(e + 1, "libbpf:", 7))
				break;
			q = e + 1;
		}
		if (!best)
			best = p;
		const char *e = strchr(best, '\n');
		size_t n = e ? (size_t)(e - best) : strlen(best);
		if (n >= sizeof(r->ep_detail))
			n = sizeof(r->ep_detail) - 1;
		memcpy(r->ep_detail, best, n);
		r->ep_detail[n] = '\0';
		if (!strcmp(r->epass, "-"))
			strcpy(r->epass, "logged");
	}
}

static signed char probe_cache[64][256]; /* [prog type][helper]: 0 unknown, 1 yes, -1 no */

static void probe_features(struct bpf_program *prog, struct result *r)
{
	int t = bpf_program__type(prog);

	r->misshelp[0] = '\0';
	r->ptype_ok = libbpf_probe_bpf_prog_type(t, NULL);
	if (t < 0 || t >= 64)
		return;
	for (int h = 1; h < 256; h++) {
		if (!r->fo.helpers[h])
			continue;
		if (!probe_cache[t][h])
			probe_cache[t][h] = libbpf_probe_bpf_helper(t, h, NULL) > 0 ? 1 : -1;
		if (probe_cache[t][h] < 0) {
			size_t l = strlen(r->misshelp);
			snprintf(r->misshelp + l, sizeof(r->misshelp) - l, "%s%d", l ? " " : "", h);
		}
	}
}

static void objid(const char *path, char *out, size_t sz);

/* load program idx of path; level: verifier log level; returns 0/err */
static int load_one(const char *path, const char *pname, int level, char *buf, size_t bufsz, struct result *r)
{
	struct bpf_object *obj;
	struct bpf_program *prog, *p;
	struct timespec t0, t1;
	int err;

	msg_reset();
	buf[0] = '\0';
	obj = open_obj(path);
	if (!obj) {
		r->stage = "open";
		r->err = -errno;
		return r->err;
	}
	prog = bpf_object__find_program_by_name(obj, pname);
	if (!prog) {
		bpf_object__close(obj);
		r->stage = "open";
		r->err = -ENOENT;
		return r->err;
	}
	bpf_object__for_each_program(p, obj)
		bpf_program__set_autoload(p, p == prog);
	fixup_maps(obj);
	bpf_program__set_log_buf(prog, buf, bufsz);
	bpf_program__set_log_level(prog, level);

	err = bpf_object__prepare(obj);
	if (err) {
		r->stage = "prepare";
		r->err = err;
		bpf_object__close(obj);
		return err;
	}
	r->orig_insns = bpf_program__insn_cnt(prog);
	scan(bpf_program__insns(prog), r->orig_insns, &r->fo);
	probe_features(prog, r);

	clock_gettime(CLOCK_MONOTONIC, &t0);
	err = bpf_object__load(obj);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	r->ms = (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
	r->final_insns = bpf_program__insn_cnt(prog);
	if (level == 4 && getenv("GLOAD_DUMP")) {
		/* one decimal u64 per instruction (epasstool "dump" format) */
		char idb[256], dp[PATH_MAX];
		FILE *df;

		objid(path, idb, sizeof(idb));
		for (char *c = idb; *c; c++)
			if (*c == '/')
				*c = '.';
		snprintf(dp, sizeof(dp), "%s/%s__%s.insns", logdir, idb, pname);
		df = fopen(dp, "w");
		if (df) {
			const __u64 *w = (const __u64 *)bpf_program__insns(prog);
			for (size_t i = 0; w && i < r->final_insns; i++)
				fprintf(df, "%llu\n", (unsigned long long)w[i]);
			fclose(df);
		}
	}
	if (bpf_program__insns(prog)) {
		scan(bpf_program__insns(prog), r->final_insns, &r->ff);
		r->have_ff = 1;
	}
	r->err = err;
	r->stage = err ? "load" : "ok";
	r->processed = parse_processed(buf);
	epass_status(pname, r);
	bpf_object__close(obj);
	return err;
}

/* "suite/name.bpf.o": the last two path components identify an object across suites */
static void objid(const char *path, char *out, size_t sz)
{
	const char *b = strrchr(path, '/'), *a = NULL;

	if (b) {
		for (a = b - 1; a > path && *a != '/'; a--)
			;
		a = (a > path || *a == '/') ? a + 1 : a;
	} else {
		a = path;
	}
	snprintf(out, sz, "%s", a);
}

static void do_prog(const char *path, const char *pname, const char *ptype, const char *atype)
{
	struct result r = { 0 };
	char fo[512], ff[512], hl[1024], el[1024], lpath[PATH_MAX], base[256];
	FILE *lf;
	int err;

	objid(path, base, sizeof(base));
	err = load_one(path, pname, log_level, log4, log_sz, &r);

	{
		char lb[256];
		snprintf(lb, sizeof(lb), "%s", base);
		for (char *c = lb; *c; c++)
			if (*c == '/')
				*c = '.';
		snprintf(lpath, sizeof(lpath), "%s/%s__%s.log", logdir, lb, pname);
	}
	lf = fopen(lpath, "w");
	if (lf) {
		fprintf(lf, "== %s %s/%s stage=%s err=%d (%s)\n", tag, base, pname, r.stage, r.err,
			r.err ? strerror(-r.err) : "ok");
		fprintf(lf, "== libbpf messages\n%s\n== verifier log (level 4)\n%s\n", msgbuf ? msgbuf : "", log4);
	}
	err_line(log4, el, sizeof(el));
	if (!strcmp(r.stage, "prepare") || !strcmp(r.stage, "open") || (!el[0] && err)) {
		/* no verifier message: use the first informative libbpf warning (skip the generic wrappers) */
		const char *m = msgbuf ? msgbuf : "", *q = m, *pick = NULL, *last = NULL;
		while (*q) {
			const char *e = strchr(q, '\n');
			size_t n = e ? (size_t)(e - q) : strlen(q);
			if (n > 8 && !strncmp(q, "libbpf: ", 8)) {
				last = q;
				if (!pick && !memmem(q, n, "BPF program load failed", 23) && !memmem(q, n, "failed to load: ", 16) &&
				    !memmem(q, n, "failed to load object", 21) && !memmem(q, n, "failed to prepare", 17))
					pick = q;
			}
			if (!e)
				break;
			q = e + 1;
		}
		if (!pick && !strcmp(r.stage, "load")) {
			snprintf(el, sizeof(el), "NOLOG: kernel rejected the load before verification (%s)", strerror(-r.err));
		} else if (!pick)
			pick = last;
		if (pick) {
			const char *e = strchr(pick, '\n');
			size_t n = e ? (size_t)(e - pick) : strlen(pick);
			if (n >= sizeof(el))
				n = sizeof(el) - 1;
			memcpy(el, pick, n);
			el[n] = '\0';
		}
	}
	if (err && !strcmp(r.stage, "load") && !no_retry && lf) {
		struct result r1 = { 0 };
		load_one(path, pname, 1, log1, LOG1_SZ, &r1);
		fprintf(lf, "== verifier log (level 1, last 80 lines; err=%d)\n", r1.err);
		tail_lines(lf, log1, 80);
		fputc('\n', lf);
	}
	if (lf)
		fclose(lf);

	feat_str(&r.fo, fo, sizeof(fo));
	if (r.have_ff)
		feat_str(&r.ff, ff, sizeof(ff));
	else
		ff[0] = '\0';
	helpers_str(&r.fo, hl, sizeof(hl));
	fprintf(csv, "%s,%s,%s,%s,%s,%s,%s,%d,%zu,%zu,%ld,%.2f,%s,%d,%d,", tag, kernel, base, pname, ptype, atype,
		r.stage, r.err, r.orig_insns, r.final_insns, r.processed, r.ms, r.epass, r.fo.isa,
		r.have_ff ? r.ff.isa : 0);
	csv_field(csv, fo);
	fputc(',', csv);
	csv_field(csv, ff);
	fputc(',', csv);
	csv_field(csv, hl);
	fputc(',', csv);
	csv_field(csv, r.misshelp);
	fprintf(csv, ",%d,", r.ptype_ok);
	csv_field(csv, r.ep_detail);
	fputc(',', csv);
	csv_field(csv, el);
	fputc('\n', csv);
	fflush(csv);
	fprintf(stderr, "%-28s %-32s %-7s %s\n", base, pname, r.stage, r.stage[0] == 'o' && r.stage[1] == 'k' ? "" : el);
}

static void do_obj(const char *path)
{
	struct bpf_object *obj;
	struct bpf_program *p;
	char **names = NULL, **ptypes = NULL, **atypes = NULL;
	int n = 0;

	msg_reset();
	obj = open_obj(path);
	if (!obj) {
		char id[256];
		objid(path, id, sizeof(id));
		fprintf(csv, "%s,%s,%s,*,,,open,%d,0,0,-1,0,-,0,0,\"\",\"\",\"\",\"\",0,\"\",", tag, kernel, id, -errno);
		csv_field(csv, msgbuf);
		fputc('\n', csv);
		return;
	}
	bpf_object__for_each_program(p, obj) {
		names = realloc(names, (n + 1) * sizeof(*names));
		ptypes = realloc(ptypes, (n + 1) * sizeof(*ptypes));
		atypes = realloc(atypes, (n + 1) * sizeof(*atypes));
		names[n] = strdup(bpf_program__name(p));
		const char *pt = libbpf_bpf_prog_type_str(bpf_program__type(p));
		const char *at = libbpf_bpf_attach_type_str(bpf_program__expected_attach_type(p));
		ptypes[n] = strdup(pt ? pt : "?");
		atypes[n] = strdup(at ? at : "?");
		n++;
	}
	bpf_object__close(obj);
	for (int i = 0; i < n; i++) {
		do_prog(path, names[i], ptypes[i], atypes[i]);
		free(names[i]);
		free(ptypes[i]);
		free(atypes[i]);
	}
	free(names);
	free(ptypes);
	free(atypes);
}

int main(int argc, char **argv)
{
	struct rlimit rl = { RLIM_INFINITY, RLIM_INFINITY };
	struct utsname u;
	const char *out = NULL;
	int c;

	while ((c = getopt(argc, argv, "Rt:o:d:")) != -1) {
		switch (c) {
		case 'R': no_retry = 1; break;
		case 't': tag = optarg; break;
		case 'o': out = optarg; break;
		case 'd': logdir = optarg; break;
		default:
			fprintf(stderr, "usage: %s [-R] [-t tag] -o out.csv -d logdir obj.o...\n", argv[0]);
			return 2;
		}
	}
	setrlimit(RLIMIT_MEMLOCK, &rl);
	uname(&u);
	snprintf(kernel, sizeof(kernel), "%s", u.release);
	if (getenv("GLOAD_LOGLEVEL"))
		log_level = atoi(getenv("GLOAD_LOGLEVEL"));
	if (getenv("GLOAD_LOGMB"))
		log_sz = (size_t)atoi(getenv("GLOAD_LOGMB")) << 20;
	log4 = malloc(log_sz);
	log1 = malloc(LOG1_SZ);
	if (!log4 || !log1)
		return 1;
	mkdir(logdir, 0755);
	csv = out ? fopen(out, "a") : stdout;
	if (!csv) {
		perror(out);
		return 1;
	}
	if (out) {
		fseek(csv, 0, SEEK_END);
		if (ftell(csv) == 0)
			fprintf(csv, "tag,kernel,obj,prog,prog_type,attach_type,stage,err,orig_insns,final_insns,processed,load_ms,epass,isa_orig,isa_final,feat_orig,feat_final,helpers,missing_helpers,ptype_ok,epass_detail,errline\n");
	}
	libbpf_set_print(print_fn);
	for (int i = optind; i < argc; i++)
		do_obj(argv[i]);
	if (csv != stdout)
		fclose(csv);
	return 0;
}
