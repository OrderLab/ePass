// SPDX-License-Identifier: GPL-2.0
/*
 * hload: load each BPF program of an object file on its own, print the
 * verifier verdict and statistics, optionally attach untrusted verifier hints
 * (BPF_PROG_LOAD hint_info, see kernel/hints.patch) and optionally
 * BPF_PROG_TEST_RUN the loaded program.
 *
 *   hload [-l LEVEL] [-s LOG_MB] [-o LOGDIR] [-H HINTFILE] [-t REPEAT]
 *         [--rec-size N] [--cnt N] [--bad-ptr] [--state-freq] [--epass] [--cap-bpf] [-v] OBJ [PROG...]
 *
 * Hints are injected by wrapping syscall() (link with -Wl,--wrap=syscall):
 * libbpf's BPF_PROG_LOAD for the selected program gets the hint fields
 * appended; every other bpf() call is passed through unchanged. The offsets
 * of the hint fields come from the uapi header hload is compiled against:
 * the patched header for kernel/hints.patch (offset 148), or the header of
 * the ePass kernel branch linux-6.12-epass (offset 192, after the ePass
 * fields).
 *
 * --epass (linux-6.12-epass only) requests in-kernel ePass (BPF_F_EPASS,
 * verbose=1) for the selected program: if ePass rewrites it, the kernel drops
 * the GENERALIZE records and moves the contracts to the new function starts;
 * RESULT then also reports what ePass did ("epass_insns", "epass_hints").
 *
 * --vinsns adds the kernel's count of verified instructions (bpf_prog_info
 * verified_insns) to RESULT, also when no log is requested (-l 0).
 *
 * --cap-bpf keeps only CAP_BPF and CAP_NET_ADMIN before loading (printed as
 * CAPS lines): the verifier then runs without pointer leaks and with its
 * speculation checks, and program types that need CAP_PERFMON (freplace,
 * tracing) cannot be loaded.
 *
 * HINTFILE lines ('#' comments):
 *   <insn> r<N>      <umin> <umax> [<smin> <smax>]   GENERALIZE register
 *   <insn> fp-<off>  <umin> <umax> [<smin> <smax>]   GENERALIZE 8-byte stack spill
 *   pre  <insn> r<N> <umin> <umax> [<smin> <smax>]   CONTRACT_PRE (global subprog arg)
 *   post <insn> r0   <umin> <umax> [<smin> <smax>]   CONTRACT_POST (global subprog r0)
 *   raw <insn> <kind> <loc_kind> <loc> <umin> <umax> <smin> <smax>
 */
#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <linux/capability.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#ifndef offsetofend
#define offsetofend(T, m) (offsetof(T, m) + sizeof(((T *)0)->m))
#endif

static struct bpf_hint_info *g_hints;
static unsigned g_hint_cnt;
static long g_rec_size = sizeof(struct bpf_hint_info);
static long g_cnt_override = -1;
static bool g_bad_ptr;
static const char *g_target;	/* program name that receives hints */
static int g_hint_loads;	/* number of loads that carried hints */
static bool g_verbose;
static const char *g_also, *g_tcmap, *g_ext;	/* --also PROG, --tcmap MAP, --ext OBJ:PROG:FUNC */
static bool g_quiet;		/* fuzz mode: do not print per-load lines */
static bool g_drop_priv;	/* setuid(nobody) before loading */
static bool g_cap_bpf;		/* --cap-bpf: only CAP_BPF and CAP_NET_ADMIN */
static bool g_vinsns;		/* --vinsns: also the kernel's verified_insns (any log level) */

#ifndef CAP_BPF
#define CAP_BPF 39
#endif

/*
 * --cap-bpf: keep only CAP_BPF and CAP_NET_ADMIN (XDP programs need it), as
 * effective and permitted capabilities: no CAP_SYS_ADMIN, no CAP_PERFMON, so
 * the verifier runs without pointer leaks and with its Spectre checks.
 */
static int keep_cap_bpf(void)
{
	struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct d[_LINUX_CAPABILITY_U32S_3] = {};
	char line[256];
	FILE *f;

	d[CAP_TO_INDEX(CAP_BPF)].effective |= CAP_TO_MASK(CAP_BPF);
	d[CAP_TO_INDEX(CAP_NET_ADMIN)].effective |= CAP_TO_MASK(CAP_NET_ADMIN);
	d[CAP_TO_INDEX(CAP_BPF)].permitted |= CAP_TO_MASK(CAP_BPF);
	d[CAP_TO_INDEX(CAP_NET_ADMIN)].permitted |= CAP_TO_MASK(CAP_NET_ADMIN);
	if (syscall(SYS_capset, &h, d))
		return -errno;
	f = fopen("/proc/self/status", "r");
	while (f && fgets(line, sizeof(line), f))
		if (!strncmp(line, "CapEff:", 7) || !strncmp(line, "CapPrm:", 7))
			printf("CAPS %s", line);
	if (f)
		fclose(f);
	return 0;
}
static long g_last_applied, g_last_ignored, g_last_hints = -1;
static bool g_state_freq;	/* BPF_F_TEST_STATE_FREQ: checkpoint at every prune point */
static bool g_epass;		/* --epass: in-kernel ePass for the selected program */

long __real_syscall(long number, ...);

long __wrap_syscall(long number, ...)
{
	long a[6];
	va_list ap;
	int i;

	va_start(ap, number);
	for (i = 0; i < 6; i++)
		a[i] = va_arg(ap, long);
	va_end(ap);

	if (number == __NR_bpf && a[0] == BPF_PROG_LOAD && (g_hint_cnt || g_epass) && g_target) {
		union bpf_attr *in = (union bpf_attr *)a[1];
		unsigned size = (unsigned)a[2];
		static union bpf_attr ext;
		static char *recbuf;

		/* prog_name is truncated to BPF_OBJ_NAME_LEN - 1 */
		if (size > offsetof(union bpf_attr, prog_name) &&
		    !strncmp(in->prog_name, g_target, BPF_OBJ_NAME_LEN - 1)) {
			size_t rs = g_rec_size > 0 ? (size_t)g_rec_size : 0, n;

			memset(&ext, 0, sizeof(ext));
			memcpy(&ext, in, size < sizeof(ext) ? size : sizeof(ext));
			free(recbuf);
			recbuf = calloc(g_hint_cnt ? g_hint_cnt : 1, rs ? rs : 1);
			for (n = 0; n < g_hint_cnt && rs; n++)
				memcpy(recbuf + n * rs, &g_hints[n],
				       rs < sizeof(g_hints[n]) ? rs : sizeof(g_hints[n]));
			/* --rec-size larger than the struct: garbage tail */
			for (n = 0; n < g_hint_cnt && rs > sizeof(g_hints[0]); n++)
				memset(recbuf + n * rs + sizeof(g_hints[0]), 0xa5,
				       rs - sizeof(g_hints[0]));
			if (g_hint_cnt) {
				ext.hint_info = g_bad_ptr ? 0xdead0000ULL : (uint64_t)(uintptr_t)recbuf;
				ext.hint_info_cnt = g_cnt_override >= 0 ? (uint32_t)g_cnt_override : g_hint_cnt;
				ext.hint_info_rec_size = (uint32_t)rs;
			}
#ifdef BPF_F_EPASS
			if (g_epass) {
				static const char gopt[] = "verbose=1";

				ext.prog_flags |= BPF_F_EPASS;
				ext.epass_gopt = (uint64_t)(uintptr_t)gopt;
				ext.epass_gopt_len = sizeof(gopt) - 1;
			}
#endif
			g_hint_loads++;
			return __real_syscall(number, a[0], (long)&ext,
					      (long)offsetofend(union bpf_attr, hint_info_rec_size),
					      a[3], a[4], a[5]);
		}
	}
	return __real_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
}

static int libbpf_print(enum libbpf_print_level lvl, const char *fmt, va_list args)
{
	if (!g_verbose && lvl != LIBBPF_WARN)
		return 0;
	if (!g_verbose)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static int parse_u64(const char *s, __u64 *v)
{
	char *end;

	errno = 0;
	if (s[0] == '-') {
		long long x = strtoll(s, &end, 0);
		*v = (uint64_t)x;
	} else {
		*v = strtoull(s, &end, 0);
	}
	return errno || *end ? -1 : 0;
}

static int parse_loc(const char *s, struct bpf_hint_info *h)
{
	char *end;
	long v;

	if (s[0] == 'r') {
		v = strtol(s + 1, &end, 10);
		if (*end)
			return -1;
		h->loc_kind = BPF_HINT_LOC_REG;
		h->loc = (int16_t)v;
		return 0;
	}
	if (!strncmp(s, "fp", 2)) {
		v = strtol(s + 2, &end, 10);
		if (*end)
			return -1;
		h->loc_kind = BPF_HINT_LOC_STACK;
		h->loc = (int16_t)v;
		return 0;
	}
	return -1;
}

static int load_hints(const char *path)
{
	char line[512];
	FILE *f = fopen(path, "r");
	unsigned cap = 0;
	int lineno = 0;

	if (!f) {
		perror(path);
		return -1;
	}
	while (fgets(line, sizeof(line), f)) {
		char *tok[16], *p = line, *save;
		struct bpf_hint_info h = {};
		__u64 v[8];
		int n = 0, i, base = 0;

		lineno++;
		if ((save = strchr(line, '#')))
			*save = 0;
		for (char *t = strtok_r(p, " \t\r\n", &save); t && n < 16;
		     t = strtok_r(NULL, " \t\r\n", &save))
			tok[n++] = t;
		if (!n)
			continue;
		h.kind = BPF_HINT_GENERALIZE;
		if (!strcmp(tok[0], "raw")) {
			if (n != 9)
				goto bad;
			for (i = 0; i < 8; i++)
				if (parse_u64(tok[i + 1], &v[i]))
					goto bad;
			h.insn_off = (uint32_t)v[0];
			h.kind = (uint8_t)v[1];
			h.loc_kind = (uint8_t)v[2];
			h.loc = (int16_t)v[3];
			h.umin = v[4];
			h.umax = v[5];
			h.smin = (int64_t)v[6];
			h.smax = (int64_t)v[7];
			goto add;
		}
		if (!strcmp(tok[0], "pre")) {
			h.kind = BPF_HINT_CONTRACT_PRE;
			base = 1;
		} else if (!strcmp(tok[0], "post")) {
			h.kind = BPF_HINT_CONTRACT_POST;
			base = 1;
		}
		if (n - base != 4 && n - base != 6)
			goto bad;
		if (parse_u64(tok[base], &v[0]) || parse_loc(tok[base + 1], &h) ||
		    parse_u64(tok[base + 2], &h.umin) || parse_u64(tok[base + 3], &h.umax))
			goto bad;
		h.insn_off = (uint32_t)v[0];
		if (n - base == 6) {
			if (parse_u64(tok[base + 4], &v[1]) || parse_u64(tok[base + 5], &v[2]))
				goto bad;
			h.smin = (int64_t)v[1];
			h.smax = (int64_t)v[2];
		} else if (h.umax <= (uint64_t)INT64_MAX) {
			h.smin = (int64_t)h.umin;
			h.smax = (int64_t)h.umax;
		} else {
			h.smin = INT64_MIN;
			h.smax = INT64_MAX;
		}
add:
		if (g_hint_cnt == cap) {
			cap = cap ? cap * 2 : 16;
			g_hints = realloc(g_hints, cap * sizeof(*g_hints));
		}
		g_hints[g_hint_cnt++] = h;
		continue;
bad:
		fprintf(stderr, "%s:%d: bad hint line\n", path, lineno);
		fclose(f);
		return -1;
	}
	fclose(f);
	return 0;
}

static double now_us(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

/* Last line of the log that is not a statistics line: the error message. */
static void last_error(const char *log, char *out, size_t outsz)
{
	const char *p = log, *best = NULL, *best_end = NULL;

	out[0] = 0;
	while (*p) {
		const char *e = strchr(p, '\n');

		if (!e)
			e = p + strlen(p);
		if (e > p && strncmp(p, "processed ", 10) && strncmp(p, "verification time", 17) &&
		    strncmp(p, "stack depth", 11) && strncmp(p, "insns processed", 15) &&
		    strncmp(p, "hints:", 6) && strncmp(p, "-- END PROG LOAD LOG --", 23) &&
		    strncmp(p, "cur state:", 10) && strncmp(p, "old state:", 10) &&
		    strncmp(p, "hint[", 5)) {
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
			if (*c == '"')
				*c = '\'';
	}
}

static int load_one(const char *objpath, const char *name, int level, size_t logsz,
		    const char *logdir, int repeat)
{
	struct bpf_object *obj;
	struct bpf_program *prog, *target = NULL;
	char *log = calloc(1, logsz);
	char err_line[400];
	long insns = -1, states = -1, peak = -1, mspi = -1, vtime = -1;
	long h_cnt = -1, h_app = -1, h_ign = -1;
	const char *p;
	double t0, t1;
	int err;

	obj = bpf_object__open_file(objpath, NULL);
	if (!obj) {
		fprintf(stderr, "open %s failed\n", objpath);
		return -1;
	}
	bpf_object__for_each_program(prog, obj) {
		bool me = !strcmp(bpf_program__name(prog), name) ||
			  (g_also && !strcmp(bpf_program__name(prog), g_also));

		bpf_program__set_autoload(prog, me);
		if (me && !strcmp(bpf_program__name(prog), name))
			target = prog;
	}
	if (!target) {
		fprintf(stderr, "no program %s in %s\n", name, objpath);
		bpf_object__close(obj);
		free(log);
		return -1;
	}
	bpf_program__set_log_level(target, level);
	if (g_state_freq)
		bpf_program__set_flags(target, bpf_program__flags(target) | BPF_F_TEST_STATE_FREQ);
	bpf_program__set_log_buf(target, log, logsz);
	g_target = name;
	g_hint_loads = 0;
	t0 = now_us();
	err = bpf_object__load(obj);
	t1 = now_us();
	g_target = NULL;

	for (p = log; (p = strstr(p, "processed ")); p++)
		if (p == log || p[-1] == '\n')
			break;
	if (p)
		sscanf(p, "processed %ld insns (limit %*d) max_states_per_insn %ld total_states %ld peak_states %ld",
		       &insns, &mspi, &states, &peak);
	if ((p = strstr(log, "verification time ")))
		sscanf(p, "verification time %ld usec", &vtime);
	if ((p = strstr(log, "hints: ")))
		sscanf(p, "hints: %ld records, %ld applied, %ld ignored", &h_cnt, &h_app, &h_ign);
	last_error(log, err_line, sizeof(err_line));
	g_last_hints = h_cnt;
	g_last_applied = h_app;
	g_last_ignored = h_ign;
	if (g_quiet)
		goto quiet_out;
	printf("RESULT prog=%s verdict=%s err=%d insns=%ld total_states=%ld peak_states=%ld "
	       "max_states_per_insn=%ld vtime_us=%ld wall_us=%.0f",
	       name, err ? "FAIL" : "OK", err, insns, states, peak, mspi, vtime, t1 - t0);
	if (g_hint_cnt)
		printf(" hint_loads=%d hints=%ld applied=%ld ignored=%ld", g_hint_loads, h_cnt,
		       h_app, h_ign);
	if (g_epass) {
		long e_in = -1, e_out = -1, e_n = -1, e_gen = -1, e_mv = -1, e_dr = -1;

		if ((p = strstr(log, "epass: ")))
			for (; p; p = strstr(p + 1, "epass: "))
				if (sscanf(p, "epass: %ld -> %ld instructions", &e_in, &e_out) == 2)
					break;
		if ((p = strstr(log, "epass: hint_info: ")))
			sscanf(p, "epass: hint_info: %ld records, %ld GENERALIZE dropped, %ld contracts moved "
			       "to the new function starts, %ld dropped with their function",
			       &e_n, &e_gen, &e_mv, &e_dr);
		printf(" epass_insns=%ld epass_hints=%ld/%ld/%ld/%ld%s", e_out, e_n, e_gen, e_mv, e_dr,
		       strstr(log, "loading the original") ? " epass_original=1" : "");
	}
	if (g_vinsns) {
		struct bpf_prog_info info = {};
		__u32 len = sizeof(info);

		printf(" vinsns=%ld", !err && !bpf_prog_get_info_by_fd(bpf_program__fd(target), &info, &len) ?
					(long)info.verified_insns : -1L);
	}
	if (err)
		printf(" msg=\"%s\"", err_line);
	printf("\n");

	if (!err && g_also && g_tcmap) {
		struct bpf_map *m = bpf_object__find_map_by_name(obj, g_tcmap);
		struct bpf_program *ap;
		int key = 0, pfd = -1;

		bpf_object__for_each_program(ap, obj)
			if (!strcmp(bpf_program__name(ap), g_also))
				pfd = bpf_program__fd(ap);
		if (!m || pfd < 0 || bpf_map_update_elem(bpf_map__fd(m), &key, &pfd, 0))
			printf("TCSETUP failed map=%p fd=%d\n", (void *)m, pfd);
		else
			printf("TCSETUP prog_array[0] = %s\n", g_also);
	}
	if (!err && g_ext) {
		char spec[512], *eo, *ep, *ef;
		struct bpf_object *xo;
		struct bpf_program *xp, *p2;
		struct bpf_link *lk;
		int xerr;

		snprintf(spec, sizeof(spec), "%s", g_ext);
		eo = spec;
		ep = strchr(eo, ':');
		ef = ep ? strchr(ep + 1, ':') : NULL;
		if (!ep || !ef) {
			printf("EXT bad spec\n");
		} else {
			*ep++ = 0;
			*ef++ = 0;
			xo = bpf_object__open_file(eo, NULL);
			xp = NULL;
			if (xo)
				bpf_object__for_each_program(p2, xo)
					if (!strcmp(bpf_program__name(p2), ep))
						xp = p2;
			if (!xp) {
				printf("EXT open failed\n");
			} else {
				bpf_program__set_attach_target(xp, bpf_program__fd(target), ef);
				xerr = bpf_object__load(xo);
				if (xerr) {
					printf("EXT load err=%d (%s)\n", xerr, strerror(-xerr));
				} else {
					lk = bpf_program__attach_freplace(xp, bpf_program__fd(target), ef);
					if (!lk || libbpf_get_error(lk))
						printf("EXT attach failed err=%ld\n", lk ? libbpf_get_error(lk) : -1L);
					else
						printf("EXT attached %s over %s\n", ep, ef);
				}
			}
		}
	}
	if (!err && repeat > 0) {
		char data[64];
		int di;

		for (di = 0; di < 64; di++)
			data[di] = (char)(di * 37 + 11);
		LIBBPF_OPTS(bpf_test_run_opts, topts, .data_in = data, .data_size_in = sizeof(data),
			    .repeat = repeat);
		int rerr = bpf_prog_test_run_opts(bpf_program__fd(target), &topts);

		printf("TESTRUN prog=%s err=%d retval=%u repeat=%d duration_ns=%u\n", name, rerr,
		       topts.retval, repeat, topts.duration);
	}
	if (logdir) {
		char path[PATH_MAX];
		FILE *f;

		snprintf(path, sizeof(path), "%s/%s.log", logdir, name);
		f = fopen(path, "w");
		if (f) {
			fputs(log, f);
			fclose(f);
		}
	}
	fflush(stdout);
quiet_out:
	bpf_object__close(obj);
	free(log);
	return err;
}


static uint64_t rng = 88172645463325252ULL;
static uint64_t rnd(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng;
}

static uint64_t pick_val(void)
{
	static const uint64_t v[] = { 0, 1, 2, 3, 7, 8, 15, 16, 31, 63, 64, 65, 127, 255, 256, 1000,
		1023, 1024, 4095, 65535, 65536, 1 << 20, 0x7fffffff, 0x80000000ULL, 0xffffffffULL,
		0x100000000ULL, 0x7fffffffffffffffULL, 0x8000000000000000ULL, ~0ULL };

	if (rnd() % 4 == 0)
		return rnd() % 2048;
	return v[rnd() % (sizeof(v) / sizeof(v[0]))];
}

static void gen_fuzz_hints(unsigned ninsn)
{
	unsigned n = 1 + rnd() % 6, i;

	free(g_hints);
	g_hints = calloc(n, sizeof(*g_hints));
	g_hint_cnt = n;
	for (i = 0; i < n; i++) {
		struct bpf_hint_info *h = &g_hints[i];
		bool valid = rnd() % 100 < 96;
		uint64_t a = pick_val(), b = pick_val(), t;

		h->insn_off = rnd() % 50 ? rnd() % ninsn : rnd() % (ninsn + 8);
		h->kind = BPF_HINT_GENERALIZE;
		h->loc_kind = rnd() % 4 ? BPF_HINT_LOC_REG : BPF_HINT_LOC_STACK;
		h->loc = h->loc_kind == BPF_HINT_LOC_REG ? (int16_t)(rnd() % 11)
							  : (int16_t)(-8 * (int)(1 + rnd() % 64));
		if (a > b) {
			t = a; a = b; b = t;
		}
		h->umin = a;
		h->umax = b;
		if (b <= (uint64_t)INT64_MAX) {
			h->smin = (int64_t)a;
			h->smax = (int64_t)b;
		} else if (rnd() % 2) {
			h->smin = INT64_MIN;
			h->smax = INT64_MAX;
		} else {
			h->smin = -(int64_t)(rnd() % 4096);
			h->smax = (int64_t)(rnd() % 4096);
		}
		if (getenv("HFUZZ_SUBSTART") && rnd() % 3 == 0) {
			/* contract hint at a (probable) global subprogram start */
			h->insn_off = atoi(getenv("HFUZZ_SUBSTART"));
			h->kind = rnd() % 2 ? BPF_HINT_CONTRACT_PRE : BPF_HINT_CONTRACT_POST;
			h->loc_kind = BPF_HINT_LOC_REG;
			h->loc = h->kind == BPF_HINT_CONTRACT_PRE ? 1 + rnd() % 5 : 0;
		}
		if (!valid) {
			switch (rnd() % 6) {
			case 0: h->kind = rnd(); break;
			case 1: h->loc_kind = rnd(); break;
			case 2: h->loc = (int16_t)rnd(); break;
			case 3: h->umin = h->umax + 1 + rnd() % 5; break;
			case 4: h->insn_off = rnd(); break;
			default: h->smin = h->smax + 1 + rnd() % 5; break;
			}
		}
	}
}

/* Load PROG of OBJ COUNT times with random hints. With expect_reject, an
 * accepted load is a violation (the program is unsafe or fails stock). */
static int fuzz(const char *obj, const char *prog, unsigned long count, bool expect_reject,
		size_t logsz)
{
	struct bpf_object *o = bpf_object__open_file(obj, NULL);
	struct bpf_program *p;
	unsigned ninsn = 0;
	unsigned long i, ok = 0, fail = 0, applied_runs = 0, viol = 0, einval = 0;

	if (!o)
		return 1;
	bpf_object__for_each_program(p, o)
		if (!strcmp(bpf_program__name(p), prog))
			ninsn = bpf_program__insn_cnt(p);
	bpf_object__close(o);
	if (!ninsn) {
		fprintf(stderr, "no program %s\n", prog);
		return 1;
	}
	g_quiet = true;
	for (i = 0; i < count; i++) {
		unsigned k;
		int err;

		gen_fuzz_hints(ninsn);
		err = load_one(obj, prog, 4, logsz, NULL, 0);
		if (err)
			fail++;
		else
			ok++;
		if (err == -EINVAL && g_last_hints < 0)
			einval++;
		if (g_last_applied > 0)
			applied_runs++;
		/* HFUZZ_FORBID_POST=N: the program is fine without a CONTRACT_POST record at
		 * insn N; accepting it WITH one is the violation (tail call in the callee) */
		if (!err && getenv("HFUZZ_FORBID_POST")) {
			for (k = 0; k < g_hint_cnt; k++)
				if (g_hints[k].kind == BPF_HINT_CONTRACT_POST &&
				    g_hints[k].insn_off == (unsigned)atoi(getenv("HFUZZ_FORBID_POST")))
					break;
			if (k < g_hint_cnt) {
				viol++;
				printf("VIOLATION %s accepted with a POST record at insn %u\n", prog,
				       g_hints[k].insn_off);
			}
		}
		if (!err && expect_reject) {
			viol++;
			printf("VIOLATION %s accepted with hints:", prog);
			for (k = 0; k < g_hint_cnt; k++)
				printf(" [%u kind%u loc%u/%d u%llu..%llu s%lld..%lld]", g_hints[k].insn_off,
				       g_hints[k].kind, g_hints[k].loc_kind, g_hints[k].loc,
				       (unsigned long long)g_hints[k].umin, (unsigned long long)g_hints[k].umax,
				       (long long)g_hints[k].smin, (long long)g_hints[k].smax);
			printf("\n");
		}
	}
	g_quiet = false;
	printf("FUZZ prog=%s iters=%lu accepted=%lu rejected=%lu runs_with_applied_hint=%lu "
	       "rejected_before_verifier_stats=%lu violations=%lu expect_reject=%d\n",
	       prog, count, ok, fail, applied_runs, einval, viol, expect_reject);
	return viol ? 1 : 0;
}

int main(int argc, char **argv)
{
	static const struct option lopts[] = {
		{ "rec-size", required_argument, NULL, 1 },
		{ "cnt", required_argument, NULL, 2 },
		{ "bad-ptr", no_argument, NULL, 3 },
		{ "state-freq", no_argument, NULL, 4 },
		{ "drop-priv", no_argument, NULL, 5 },
		{ "fuzz", required_argument, NULL, 6 },
		{ "expect-reject", no_argument, NULL, 7 },
		{ "also", required_argument, NULL, 8 },
		{ "tcmap", required_argument, NULL, 9 },
		{ "ext", required_argument, NULL, 10 },
		{ "epass", no_argument, NULL, 11 },
		{ "cap-bpf", no_argument, NULL, 12 },
		{ "vinsns", no_argument, NULL, 13 },
		{}
	};
	const char *logdir = NULL, *hintfile = NULL;
	size_t logsz = 16 << 20;
	int level = 4, repeat = 0, opt, i, rc = 0;
	long fuzz_n = 0;
	bool expect_reject = false;

	while ((opt = getopt_long(argc, argv, "l:s:o:H:t:v", lopts, NULL)) != -1) {
		switch (opt) {
		case 'l': level = atoi(optarg); break;
		case 's': logsz = (size_t)atol(optarg) << 20; break;
		case 'o': logdir = optarg; mkdir(logdir, 0755); break;
		case 'H': hintfile = optarg; break;
		case 't': repeat = atoi(optarg); break;
		case 'v': g_verbose = true; break;
		case 1: g_rec_size = atol(optarg); break;
		case 2: g_cnt_override = atol(optarg); break;
		case 3: g_bad_ptr = true; break;
		case 4: g_state_freq = true; break;
		case 5: g_drop_priv = true; break;
		case 6: fuzz_n = atol(optarg); break;
		case 7: expect_reject = true; break;
		case 8: g_also = optarg; break;
		case 9: g_tcmap = optarg; break;
		case 10: g_ext = optarg; break;
		case 11: g_epass = true; break;
		case 12: g_cap_bpf = true; break;
		case 13: g_vinsns = true; break;
		default:
			fprintf(stderr, "usage: %s [-l LEVEL] [-s LOG_MB] [-o LOGDIR] [-H HINTS] "
				"[-t REPEAT] [--rec-size N] [--cnt N] [--bad-ptr] [--state-freq] [--epass] [--cap-bpf] [-v] "
				"OBJ [PROG...]\n",
				argv[0]);
			return 2;
		}
	}
	if (optind >= argc)
		return 2;
	libbpf_set_print(libbpf_print);
	if (hintfile && load_hints(hintfile))
		return 2;
	if (getenv("HFUZZ_SEED"))
		rng ^= strtoull(getenv("HFUZZ_SEED"), NULL, 0) * 0x9e3779b97f4a7c15ULL;
	if (g_cap_bpf && keep_cap_bpf()) {
		perror("capset");
		return 2;
	}
	if (g_drop_priv && (setgid(65534) || setuid(65534))) {
		perror("setuid");
		return 2;
	}
	if (fuzz_n > 0 && optind + 1 < argc)
		return fuzz(argv[optind], argv[optind + 1], fuzz_n, expect_reject, 1 << 20);

	if (optind + 1 < argc) {
		for (i = optind + 1; i < argc; i++)
			rc |= load_one(argv[optind], argv[i], level, logsz, logdir, repeat) ? 1 : 0;
	} else {
		struct bpf_object *obj = bpf_object__open_file(argv[optind], NULL);
		struct bpf_program *prog;
		char **names = NULL;
		int n = 0;

		if (!obj) {
			fprintf(stderr, "open %s failed\n", argv[optind]);
			return 1;
		}
		bpf_object__for_each_program(prog, obj) {
			names = realloc(names, (n + 1) * sizeof(*names));
			names[n++] = strdup(bpf_program__name(prog));
		}
		bpf_object__close(obj);
		for (i = 0; i < n; i++)
			rc |= load_one(argv[optind], names[i], level, logsz, logdir, repeat) ? 1 : 0;
	}
	return rc;
}
