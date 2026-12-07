// ytload: load every program of a BPF object one at a time, the way a libbpf skeleton loader would, with
// the loader-side configuration (rodata fields, map sizes) that tracexec's userspace sets, and report the
// verifier verdict and statistics.  Built twice: against stock libbpf, and against the libbpf copy with the
// ePass hook (then LIBBPF_ENABLE_EPASS=1 turns it on).
//
//   ytload [-p PROG] [-o LOGDIR] [-L LEVEL] [-S var.field=VAL]... [-M map=N]... [-P prog=POPT]... [-v] OBJ
// -P sets LIBBPF_EPASS_POPT for that program only (hook build; each program of an object has its own tuned popt)
//
// -S sets a field of a `const volatile` struct in .rodata (value decimal or 0x hex, size taken from BTF)
// -M map=N sets max_entries of a map before load (the loader of tracexec does this for `cache`)
// -L kernel log level (default 4 = statistics only; errors are still printed)
// stdout: one line per program:
//   RESULT prog=NAME rc=N processed=N max_states_per_insn=N total_states=N peak_states=N mark_read=N usec=N wall_ms=N insns=N err="first error line"
#define _GNU_SOURCE
#include <bpf/libbpf.h>
#include <bpf/btf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

struct setting { char *var, *field; unsigned long long val; };
static struct setting sets[32]; static int nsets;
struct psetting { char *prog; char *popt; };
static struct psetting psets[16]; static int npsets;
struct msetting { char *map; unsigned n; };
static struct msetting msets[8]; static int nmsets;
static int verbose;

static int quiet_print(enum libbpf_print_level l, const char *fmt, va_list ap)
{
	if (!verbose) return 0;
	return vfprintf(stderr, fmt, ap);
}

static int apply_set(struct bpf_object *obj, struct setting *s)
{
	struct bpf_map *m, *ro = NULL;
	bpf_object__for_each_map(m, obj)
		if (strstr(bpf_map__name(m), ".rodata")) { ro = m; break; }
	if (!ro) { fprintf(stderr, "no .rodata map\n"); return -1; }
	size_t vsz; char *data = bpf_map__initial_value(ro, &vsz);
	struct btf *btf = bpf_object__btf(obj);
	if (!btf || !data) { fprintf(stderr, "no btf/data\n"); return -1; }
	const struct btf_type *ds = btf__type_by_id(btf, bpf_map__btf_value_type_id(ro));
	struct btf_var_secinfo *vsi = btf_var_secinfos(ds);
	for (int i = 0; i < btf_vlen(ds); i++) {
		const struct btf_type *vt = btf__type_by_id(btf, vsi[i].type);
		if (strcmp(btf__name_by_offset(btf, vt->name_off), s->var)) continue;
		int rid = btf__resolve_type(btf, vt->type);
		const struct btf_type *st = btf__type_by_id(btf, rid);
		if (!s->field[0]) { /* scalar variable */
			int sz = btf__resolve_size(btf, vt->type);
			memcpy(data + vsi[i].offset, &s->val, sz);
			return 0;
		}
		struct btf_member *mm = btf_members(st);
		for (int j = 0; j < btf_vlen(st); j++) {
			if (strcmp(btf__name_by_offset(btf, mm[j].name_off), s->field)) continue;
			int sz = btf__resolve_size(btf, mm[j].type);
			unsigned off = vsi[i].offset + btf_member_bit_offset(st, j) / 8;
			if (sz <= 0 || sz > 8) { fprintf(stderr, "bad size %d\n", sz); return -1; }
			memcpy(data + off, &s->val, sz); /* little endian host */
			return 0;
		}
	}
	fprintf(stderr, "rodata %s.%s not found\n", s->var, s->field);
	return -1;
}

static long ms_since(struct timespec *a)
{
	struct timespec b; clock_gettime(CLOCK_MONOTONIC, &b);
	return (b.tv_sec - a->tv_sec) * 1000 + (b.tv_nsec - a->tv_nsec) / 1000000;
}

static void parse_log(const char *log, long long *proc, long long *mspi, long long *ts, long long *ps, long long *mr, long long *usec, char *err, size_t errsz)
{
	const char *p = strstr(log, "processed ");
	*proc = *mspi = *ts = *ps = *mr = *usec = -1;
	if (p) {
		/* take the last occurrence */
		const char *q = p;
		while ((q = strstr(q + 1, "processed ")) != NULL) p = q;
		sscanf(p, "processed %lld insns (limit %*d) max_states_per_insn %lld total_states %lld peak_states %lld mark_read %lld", proc, mspi, ts, ps, mr);
	}
	const char *v = strstr(log, "verification time ");
	if (v) sscanf(v, "verification time %lld usec", usec);
	/* first line that looks like an error: the line before "processed" or one containing "BPF program is too large"/"invalid"/"R" */
	err[0] = 0;
	const char *big = strstr(log, "BPF program is too large");
	if (!big) big = strstr(log, "too complex");
	if (!big) big = strstr(log, "jumps is too complex");
	if (big) {
		const char *e = strchr(big, '\n'); size_t n = e ? (size_t)(e - big) : strlen(big); if (n >= errsz) n = errsz - 1;
		memcpy(err, big, n); err[n] = 0; return;
	}
	/* otherwise: the last non-empty line before the final stats block */
	const char *end = p ? p : log + strlen(log);
	const char *s = end;
	while (s > log && (s[-1] == '\n' || s[-1] == ' ')) s--;
	const char *ls = s;
	while (ls > log && ls[-1] != '\n') ls--;
	size_t n = s - ls; if (n >= errsz) n = errsz - 1;
	memcpy(err, ls, n); err[n] = 0;
}

int main(int argc, char **argv)
{
	const char *only = NULL, *logdir = NULL; int level = 4; int c;
	while ((c = getopt(argc, argv, "p:o:L:S:M:P:v")) != -1) {
		switch (c) {
		case 'p': only = optarg; break;
		case 'o': logdir = optarg; break;
		case 'L': level = atoi(optarg); break;
		case 'v': verbose = 1; break;
		case 'S': {
			char *eq = strchr(optarg, '='); if (!eq) return 2;
			*eq = 0; char *dot = strchr(optarg, '.');
			struct setting *s = &sets[nsets++];
			if (dot) { *dot = 0; s->var = strdup(optarg); s->field = strdup(dot + 1); } else { s->var = strdup(optarg); s->field = strdup(""); }
			s->val = strtoull(eq + 1, NULL, 0);
			break; }
		case 'P': {
			char *eq = strchr(optarg, '='); if (!eq) return 2;
			*eq = 0; psets[npsets].prog = strdup(optarg); psets[npsets].popt = strdup(eq + 1); npsets++;
			break; }
		case 'M': {
			char *eq = strchr(optarg, '='); if (!eq) return 2;
			*eq = 0; msets[nmsets].map = strdup(optarg); msets[nmsets].n = strtoul(eq + 1, NULL, 0); nmsets++;
			break; }
		default: return 2;
		}
	}
	if (optind >= argc) { fprintf(stderr, "usage: ytload [-p prog] [-o logdir] [-L level] [-S var.field=val] [-M map=n] obj\n"); return 2; }
	const char *path = argv[optind];
	libbpf_set_print(quiet_print);

	/* list programs */
	struct bpf_object *probe = bpf_object__open_file(path, NULL);
	if (!probe) { printf("RESULT open_failed errno=%d\n", errno); return 1; }
	char *names[256]; int nn = 0; struct bpf_program *pg;
	bpf_object__for_each_program(pg, probe) names[nn++] = strdup(bpf_program__name(pg));
	bpf_object__close(probe);

	size_t logsz = 64u << 20; char *log = malloc(logsz);
	int fails = 0;
	for (int i = 0; i < nn; i++) {
		if (only && strcmp(only, names[i])) continue;
		struct bpf_object *obj = bpf_object__open_file(path, NULL);
		if (!obj) { printf("RESULT prog=%s open_failed\n", names[i]); continue; }
		struct bpf_program *p, *target = NULL;
		bpf_object__for_each_program(p, obj) {
			int sel = !strcmp(bpf_program__name(p), names[i]);
			bpf_program__set_autoload(p, sel);
			if (sel) target = p;
		}
		for (int k = 0; k < nsets; k++) if (apply_set(obj, &sets[k])) { fails++; }
		for (int k = 0; k < nmsets; k++) {
			struct bpf_map *m = bpf_object__find_map_by_name(obj, msets[k].map);
			if (m) bpf_map__set_max_entries(m, msets[k].n);
		}
		log[0] = 0;
		for (int k = 0; k < npsets; k++)
			if (!strcmp(psets[k].prog, names[i])) setenv("LIBBPF_EPASS_POPT", psets[k].popt, 1);
		bpf_program__set_log_level(target, level);
		bpf_program__set_log_buf(target, log, logsz);
		struct timespec t0; clock_gettime(CLOCK_MONOTONIC, &t0);
		int rc = bpf_object__load(obj);
		long wall = ms_since(&t0);
		long long proc, mspi, ts, ps, mr, usec; char err[300];
		parse_log(log, &proc, &mspi, &ts, &ps, &mr, &usec, err, sizeof err);
		if (rc == 0) err[0] = 0;
		for (char *q = err; *q; q++) if (*q == '"') *q = '\'';
		printf("RESULT prog=%s rc=%d processed=%lld max_states_per_insn=%lld total_states=%lld peak_states=%lld mark_read=%lld usec=%lld wall_ms=%ld insns=%zu err=\"%s\"\n",
		       names[i], rc, proc, mspi, ts, ps, mr, usec, wall, bpf_program__insn_cnt(target), err);
		fflush(stdout);
		if (logdir) {
			char fn[512]; snprintf(fn, sizeof fn, "%s/%s.log", logdir, names[i]);
			FILE *f = fopen(fn, "w"); if (f) { fputs(log, f); fclose(f); }
		}
		bpf_object__close(obj);
		unsetenv("LIBBPF_EPASS_POPT");
	}
	return fails ? 3 : 0;
}
