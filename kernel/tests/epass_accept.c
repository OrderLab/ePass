// SPDX-License-Identifier: GPL-2.0-only
/*
 * Acceptance loader: load every program of the given objects on its own
 * (the other programs of each object are not loaded) with ePass-libbpf, and
 * print one tab-separated line per program:
 *
 *   obj prog type verdict errno processed xlated_insns xlated_hash
 *   func_info(n:hash) line_info(n:hash) epass detail
 *
 * verdict ok|fail|openfail; processed = verified_insns; the hashes (FNV-1a
 * 64) are of what the kernel kept (xlated instructions, func_info and
 * line_info records), with map ids and kernel addresses that differ between
 * two loads of the same object normalised: equal hashes of two runs on the
 * same kernel mean that the verifier saw byte-identical programs. epass:
 * compiled:N->M | original | rejected | none, from the ePass lines of the
 * verifier log (kernel mode, with LIBBPF_EPASS_GOPT=verbose=2) or from
 * libbpf's messages (user-space hook). The ePass mode comes from the
 * environment (LIBBPF_ENABLE_EPASS, LIBBPF_EPASS_KERNEL, LIBBPF_EPASS_GOPT,
 * LIBBPF_EPASS_POPT). Diagnostics on stderr: EPASS_ACCEPT_LOG=1 (ePass
 * lines), EPASS_ACCEPT_VLOG=1 (whole verifier log), EPASS_ACCEPT_DEBUG=1
 * (libbpf messages), EPASS_ACCEPT_DUMP=<dir> (xlated instructions).
 *
 *   epass_accept [-f filter] obj.o...      filter: lines "obj.o/prog"
 *
 * Pinned maps that an earlier object left in bpffs can make a later object
 * fail ("couldn't reuse pinned map"): run on a guest whose bpffs is clean.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define LOG_SIZE (16u << 20)

static char *vlog;
static char msgs[1 << 16];
static size_t msgs_len;

static int capture(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	char line[1024];
	int n = vsnprintf(line, sizeof(line), fmt, ap);

	if (getenv("EPASS_ACCEPT_DEBUG"))
		fputs(line, stderr);

	if (n > 0 && strstr(line, "ePass") && !strstr(line, "ePass log for") && msgs_len + n + 1 < sizeof(msgs)) {
		memcpy(msgs + msgs_len, line, n);
		msgs_len += n;
		msgs[msgs_len] = 0;
	}
	return 0;
}

static uint64_t fnv(const void *p, size_t n, uint64_t h)
{
	const unsigned char *c = p;

	while (n--)
		h = (h ^ *c++) * 0x100000001b3ULL;
	return h;
}

static char **filter;
static size_t nfilter;

static int wanted(const char *obj, const char *prog)
{
	char key[512];
	size_t i;

	if (!filter)
		return 1;
	snprintf(key, sizeof(key), "%s/%s", obj, prog);
	for (i = 0; i < nfilter; i++)
		if (!strcmp(filter[i], key))
			return 1;
	return 0;
}

static void load_filter(const char *path)
{
	FILE *f = fopen(path, "r");
	char line[512];

	if (!f) {
		perror(path);
		exit(2);
	}
	while (fgets(line, sizeof(line), f)) {
		line[strcspn(line, "\r\n")] = 0;
		if (!line[0])
			continue;
		filter = realloc(filter, (nfilter + 1) * sizeof(*filter));
		filter[nfilter++] = strdup(line);
	}
	fclose(f);
}

/* The last non-empty line of the verifier log before the statistics. */
static void last_error(const char *log, char *out, size_t n)
{
	const char *p = log, *best = NULL, *nl;
	size_t len = 0;

	out[0] = 0;
	while (*p) {
		nl = strchr(p, '\n');
		size_t l = nl ? (size_t)(nl - p) : strlen(p);

		if (l && strncmp(p, "processed ", 10) && strncmp(p, "epass:", 6) &&
		    strncmp(p, "stack_promote:", 14) && strncmp(p, "verification time", 17) &&
		    strncmp(p, "stack depth", 11)) {
			best = p;
			len = l;
		}
		if (!nl)
			break;
		p = nl + 1;
	}
	if (best)
		snprintf(out, n, "%.*s", (int)(len < 200 ? len : 200), best);
	for (char *c = out; *c; c++)
		if (*c == '\t')
			*c = ' ';
}

static void classify(const char *log, char *out, size_t n)
{
	const char *p;
	int a, b;

	for (p = strstr(log, "epass: "); p; p = strstr(p + 1, "epass: "))
		if (sscanf(p, "epass: %d -> %d instructions", &a, &b) == 2) {
			snprintf(out, n, "compiled:%d->%d", a, b);
			return;
		}
	for (p = strstr(msgs, "ePass "); p; p = strstr(p + 1, "ePass "))
		if (sscanf(p, "ePass %d -> %d instructions", &a, &b) == 2) {
			snprintf(out, n, "compiled:%d->%d", a, b);
			return;
		}
	if (strstr(log, "epass: loading the original"))
		snprintf(out, n, "original");
	else if (strstr(msgs, "loading the original"))
		snprintf(out, n, "original");
	else if (strstr(msgs, "ePass rejected"))
		snprintf(out, n, "rejected");
	else if (strstr(log, "epass: "))
		snprintf(out, n, "epass-error");
	else
		snprintf(out, n, "none");
}

/* Map ids in xlated ld_imm64 (BPF_PSEUDO_MAP_FD/VALUE, as the kernel dumps
 * them) differ between two loads of the same object (new maps): replace each
 * id by its rank among the ids of the program (maps are created in object
 * order, so ranks agree between runs). */
static void normalize_maps(struct bpf_insn *x, __u32 n)
{
	__u32 ids[256], nid = 0, i, k, r;

	for (i = 0; i + 1 < n; i++) {
		if (x[i].code != (BPF_LD | BPF_IMM | BPF_DW))
			continue;
		if (x[i].src_reg == BPF_PSEUDO_MAP_FD || x[i].src_reg == BPF_PSEUDO_MAP_VALUE) {
			for (k = 0; k < nid && ids[k] != (__u32)x[i].imm; k++)
				;
			if (k == nid && nid < 256)
				ids[nid++] = x[i].imm;
		}
		i++;
	}
	for (i = 0; i + 1 < n; i++) {
		if (x[i].code != (BPF_LD | BPF_IMM | BPF_DW))
			continue;
		/* a kernel address the verifier put in (a btf_struct_meta of
		 * bpf_obj_new, prog->aux for a timer callback, ...): per load */
		if (x[i].src_reg == 0 && ((__u32)x[i + 1].imm >> 16) == 0xffff) {
			x[i].imm = 0;
			x[i + 1].imm = 0;
		}
		if (x[i].src_reg == BPF_PSEUDO_MAP_FD || x[i].src_reg == BPF_PSEUDO_MAP_VALUE) {
			for (r = 0, k = 0; k < nid; k++)
				if (ids[k] < (__u32)x[i].imm)
					r++;
			x[i].imm = r;
		}
		i++;
	}
}

static void one(const char *path, const char *pname)
{
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	struct bpf_program *p, *target = NULL;
	const char *base = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
	char err[256] = "", ep[64];
	int r;

	if (!obj) {
		printf("%s\t%s\t-\topenfail\t%d\t0\t0\t0\t0:0\t0:0\tnone\topen\n", base, pname, errno);
		return;
	}
	bpf_object__for_each_program(p, obj) {
		if (!strcmp(bpf_program__name(p), pname)) {
			target = p;
			bpf_program__set_autoload(p, true);
		} else {
			bpf_program__set_autoload(p, false);
		}
	}
	if (!target) {
		bpf_object__close(obj);
		return;
	}
	vlog[0] = 0;
	msgs_len = 0;
	msgs[0] = 0;
	bpf_program__set_log_buf(target, vlog, LOG_SIZE);
	bpf_program__set_log_level(target, 1);
	r = bpf_object__load(obj);
	classify(vlog, ep, sizeof(ep));
	if (getenv("EPASS_ACCEPT_VLOG"))
		fprintf(stderr, "VLOG %s/%s (rc %d):\n%s\nMSGS:\n%s\n", base, pname, r, vlog, msgs);
	if (getenv("EPASS_ACCEPT_LOG")) {
		const char *q;

		for (q = strstr(vlog, "epass: "); q; q = strstr(q + 1, "epass: "))
			fprintf(stderr, "LOG %s/%s: %.*s\n", base, pname, (int)strcspn(q, "\n"), q);
		if (msgs[0])
			fprintf(stderr, "MSG %s/%s: %s", base, pname, msgs);
	}
	if (r) {
		last_error(vlog, err, sizeof(err));
		if (!err[0] && msgs[0]) {
			snprintf(err, sizeof(err), "%.200s", msgs);
			for (char *c = err; *c; c++)
				if (*c == '\n' || *c == '\t')
					*c = ' ';
		}
		printf("%s\t%s\t%d\tfail\t%d\t0\t0\t0\t0:0\t0:0\t%s\t%s\n", base, pname,
		       bpf_program__type(target), -r, ep, err);
	} else {
		struct bpf_prog_info info;
		__u32 len = sizeof(info);
		int fd = bpf_program__fd(target);
		static struct bpf_insn x[1 << 20];
		static struct bpf_func_info fi[1 << 12];
		static struct bpf_line_info li[1 << 16];
		uint64_t xh, fh, lh;
		__u32 nx, nf, nl;

		memset(&info, 0, sizeof(info));
		bpf_prog_get_info_by_fd(fd, &info, &len);
		nx = info.xlated_prog_len / 8;
		nf = info.nr_func_info;
		nl = info.nr_line_info;
		if (nx > (1 << 20) || nf > (1 << 12) || nl > (1 << 16)) {
			nx = nf = nl = 0;
		}
		__u32 verified = info.verified_insns;

		memset(&info, 0, sizeof(info));
		info.xlated_prog_len = nx * 8;
		info.xlated_prog_insns = (uintptr_t)x;
		info.nr_func_info = nf;
		info.func_info_rec_size = sizeof(fi[0]);
		info.func_info = (uintptr_t)fi;
		info.nr_line_info = nl;
		info.line_info_rec_size = sizeof(li[0]);
		info.line_info = (uintptr_t)li;
		len = sizeof(info);
		bpf_prog_get_info_by_fd(fd, &info, &len);
		normalize_maps(x, nx);
		if (getenv("EPASS_ACCEPT_DUMP")) {
			char fn[600];
			FILE *df;

			snprintf(fn, sizeof(fn), "%s/%s__%s.xlated", getenv("EPASS_ACCEPT_DUMP"), base, pname);
			df = fopen(fn, "w");
			for (__u32 q = 0; df && q < nx; q++)
				fprintf(df, "%u %02x %u %u %d %d\n", q, x[q].code, x[q].dst_reg, x[q].src_reg, x[q].off, x[q].imm);
			if (df)
				fclose(df);
		}
		xh = fnv(x, nx * 8, 0xcbf29ce484222325ULL);
		fh = fnv(fi, nf * sizeof(fi[0]), 0xcbf29ce484222325ULL);
		lh = fnv(li, nl * sizeof(li[0]), 0xcbf29ce484222325ULL);
		printf("%s\t%s\t%d\tok\t0\t%u\t%u\t%016llx\t%u:%016llx\t%u:%016llx\t%s\t-\n", base, pname,
		       bpf_program__type(target), verified, nx, (unsigned long long)xh, nf,
		       (unsigned long long)fh, nl, (unsigned long long)lh, ep);
	}
	fflush(stdout);
	bpf_object__close(obj);
}

int main(int argc, char **argv)
{
	int i = 1;

	if (argc > 2 && !strcmp(argv[1], "-f")) {
		load_filter(argv[2]);
		i = 3;
	}
	vlog = malloc(LOG_SIZE);
	libbpf_set_print(capture);
	for (; i < argc; i++) {
		struct bpf_object *obj = bpf_object__open_file(argv[i], NULL);
		const char *base = strrchr(argv[i], '/') ? strrchr(argv[i], '/') + 1 : argv[i];
		struct bpf_program *p;
		char **names = NULL;
		size_t n = 0, k;

		if (!obj) {
			printf("%s\t-\t-\topenfail\t%d\t0\t0\t0\t0:0\t0:0\tnone\topen\n", base, errno);
			continue;
		}
		bpf_object__for_each_program(p, obj) {
			if (!wanted(base, bpf_program__name(p)))
				continue;
			names = realloc(names, (n + 1) * sizeof(*names));
			names[n++] = strdup(bpf_program__name(p));
		}
		bpf_object__close(obj);
		for (k = 0; k < n; k++) {
			one(argv[i], names[k]);
			free(names[k]);
		}
		free(names);
	}
	return 0;
}
