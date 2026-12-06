// SPDX-License-Identifier: GPL-2.0
/* vload: load every program of a BPF object one at a time with a stock
 * libbpf (no ePass) and report the verifier verdict.
 *
 *   vload [-l LEVEL] [-a] [-t SECNAME] obj.o [prog ...]
 *   -t forces the program type as libbpf would derive it from section name SECNAME
 *
 * For each program prints one machine-readable line
 *   RESULT obj prog OK|FAIL errno=N insns=N vtime_us=N wall_us=N processed=N
 * followed by the verifier log between BEGIN LOG / END LOG markers
 * (only the last 60 lines unless -a). LEVEL defaults to 1; BPF_LOG_STATS (4)
 * is always added so the kernel reports verification time.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#define LOG_SZ (64u << 20)
static char *logbuf;

static int quiet_print(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	if (level == LIBBPF_WARN && getenv("VLOAD_LIBBPF_WARN"))
		return vfprintf(stderr, fmt, ap);
	return 0;
}

static long long now_us(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
}

static long parse_after(const char *log, const char *key)
{
	const char *p = log, *last = NULL;
	while ((p = strstr(p, key))) {
		last = p;
		p += strlen(key);
	}
	if (!last)
		return -1;
	return strtol(last + strlen(key), NULL, 10);
}

static void print_tail(const char *log, int all)
{
	int lines = 0;
	const char *p = log + strlen(log);
	if (!all) {
		while (p > log) {
			p--;
			if (*p == '\n' && ++lines > 60) {
				p++;
				break;
			}
		}
	} else {
		p = log;
	}
	printf("BEGIN LOG\n%s%sEND LOG\n", p, (*p && p[strlen(p) - 1] != '\n') ? "\n" : "");
}

static const char *type_override, *type_override_auto;

static int load_one(const char *path, const char *name, int level, int all)
{
	struct bpf_object *obj;
	struct bpf_program *p, *target = NULL;
	int err;

	type_override_auto = NULL;
	obj = bpf_object__open_file(path, NULL);
	if (!obj) {
		printf("RESULT %s %s OPENFAIL errno=%d\n", path, name, errno);
		return 1;
	}
	bpf_object__for_each_program(p, obj) {
		if (strcmp(bpf_program__name(p), name) == 0) {
			target = p;
			bpf_program__set_autoload(p, true);
		} else {
			bpf_program__set_autoload(p, false);
		}
	}
	if (!target) {
		printf("RESULT %s %s NOPROG\n", path, name);
		bpf_object__close(obj);
		return 1;
	}
	if (!type_override && bpf_program__type(target) == BPF_PROG_TYPE_UNSPEC) {
		/* old samples/bpftrace objects: infer the type the original loader would have set
		 * from the section name (heuristic, reported on the RESULT line as auto=) */
		const char *sn = bpf_program__section_name(target);
		static const struct { const char *sub, *as; } tab[] = {
			{"xdp", "xdp"}, {"tracepoint", "tracepoint/x/y"}, {"kprobe", "kprobe/x"},
			{"hardware", "perf_event"}, {"profile", "perf_event"}, {"software", "perf_event"},
			{"interval", "perf_event"}, {"len_hist", "lwt_xmit"}, {"redirect", "tc"},
			{"filter", "tc"}, {"socket", "socket"}, {"ld_abs", "socket"}, {"parse", "socket"},
			{"sockex", "socket"}, {"classifier", "tc"}, {NULL, NULL}
		};
		for (int k = 0; tab[k].sub; k++) {
			if (strstr(sn, tab[k].sub)) {
				type_override_auto = tab[k].as;
				break;
			}
		}
	}
	if (type_override || type_override_auto) {
		const char *tn = type_override ? type_override : type_override_auto;
		enum bpf_prog_type pt;
		enum bpf_attach_type at;
		if (libbpf_prog_type_by_name(tn, &pt, &at)) {
			printf("RESULT %s %s BADTYPE\n", path, name);
			bpf_object__close(obj);
			return 1;
		}
		bpf_program__set_type(target, pt);
		bpf_program__set_expected_attach_type(target, at);
	}
	logbuf[0] = 0;
	bpf_program__set_log_buf(target, logbuf, LOG_SZ);
	bpf_program__set_log_level(target, level | 4);
	long long t0 = now_us();
	err = bpf_object__load(obj);
	long long t1 = now_us();
	int insns = (int)bpf_program__insn_cnt(target);
	printf("RESULT %s %s %s errno=%d insns=%d vtime_us=%ld wall_us=%lld processed=%ld\n", path, name,
	       err ? "FAIL" : "OK", err ? -err : 0, insns, parse_after(logbuf, "verification time "),
	       t1 - t0, parse_after(logbuf, "processed "));
	print_tail(logbuf, all);
	bpf_object__close(obj);
	return err ? 2 : 0;
}

int main(int argc, char **argv)
{
	int level = 1, all = 0, opt, rc = 0;

	while ((opt = getopt(argc, argv, "l:at:")) != -1) {
		switch (opt) {
		case 'l': level = atoi(optarg); break;
		case 't': type_override = optarg; break;
		case 'a': all = 1; break;
		default:
			fprintf(stderr, "usage: vload [-l level] [-a] obj.o [prog...]\n");
			return 2;
		}
	}
	if (optind >= argc)
		return 2;
	libbpf_set_print(quiet_print);
	logbuf = malloc(LOG_SZ);
	const char *path = argv[optind];
	if (optind + 1 < argc) {
		for (int i = optind + 1; i < argc; i++)
			rc |= load_one(path, argv[i], level, all);
		return rc;
	}
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	if (!obj) {
		printf("RESULT %s - OPENFAIL errno=%d\n", path, errno);
		return 1;
	}
	struct bpf_program *p;
	char names[64][128];
	int n = 0;
	bpf_object__for_each_program(p, obj) {
		if (n < 64)
			snprintf(names[n++], sizeof(names[0]), "%s", bpf_program__name(p));
	}
	bpf_object__close(obj);
	if (!n)
		printf("RESULT %s - NOPROGS\n", path);
	for (int i = 0; i < n; i++)
		rc |= load_one(path, names[i], level, all);
	return rc;
}
