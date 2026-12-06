// difftest: load one program of a BPF object (all other programs are not loaded), run it with
// BPF_PROG_TEST_RUN on a list of inputs and print one line per input:
//   i <n> rc <ret> retval <u32> dlen <n> dhash <hex> clen <n> chash <hex> maps <hex>
// plus "LOAD ok|fail <errno>" first.  Run it inside the guest only.
// usage: difftest <obj.o> <prog> <inputs.txt>      inputs: one hex blob per line (data_in or ctx_in by prog type)
#define _GNU_SOURCE
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static uint64_t fnv(const void *p, size_t n, uint64_t h) {
	const unsigned char *c = p;
	for (size_t i = 0; i < n; i++) { h ^= c[i]; h *= 1099511628211ULL; }
	return h;
}

static int libbpf_print(enum libbpf_print_level l, const char *fmt, va_list ap) {
	if (l == LIBBPF_WARN || getenv("DT_VERBOSE")) return vfprintf(stderr, fmt, ap);
	return 0;
}

// order-independent hash of the contents of all plain maps; internal (.bss/.data) maps are hashed
// separately (internal=1) and their total value size is returned in *gsz: global variable layouts can
// differ between compiler configurations, so the caller compares them only when the sizes agree
static uint64_t maps_hash(struct bpf_object *obj, int internal, size_t *gsz) {
	uint64_t total = 0;
	struct bpf_map *m;
	if (gsz) *gsz = 0;
	bpf_object__for_each_map(m, obj) {
		enum bpf_map_type t = bpf_map__type(m);
		const char *name = bpf_map__name(m);
		if (!!bpf_map__is_internal(m) != internal) continue;
		if (internal && gsz) *gsz += bpf_map__value_size(m);
		if (t != BPF_MAP_TYPE_ARRAY && t != BPF_MAP_TYPE_HASH && t != BPF_MAP_TYPE_LRU_HASH &&
		    t != BPF_MAP_TYPE_PERCPU_ARRAY && t != BPF_MAP_TYPE_PERCPU_HASH)
			continue;
		if (strstr(name, ".rodata") || strstr(name, ".kconfig")) continue;
		size_t ks = bpf_map__key_size(m), vs = bpf_map__value_size(m);
		int ncpu = (t == BPF_MAP_TYPE_PERCPU_ARRAY || t == BPF_MAP_TYPE_PERCPU_HASH) ? libbpf_num_possible_cpus() : 1;
		size_t vbytes = (vs + 7) / 8 * 8 * (ncpu > 0 ? ncpu : 1);
		char *key = calloc(1, ks), *next = calloc(1, ks), *val = calloc(1, vbytes);
		int fd = bpf_map__fd(m);
		uint64_t mh = 0;
		void *cur = NULL;
		int guard = 0;
		while (guard++ < 70000 && bpf_map_get_next_key(fd, cur, next) == 0) {
			memcpy(key, next, ks);
			cur = key;
			if (bpf_map_lookup_elem(fd, key, val) == 0) {
				uint64_t h = fnv(key, ks, 1469598103934665603ULL);
				h = fnv(val, vbytes, h);
				mh += h * 0x9e3779b97f4a7c15ULL; // sum: order independent
			}
		}
		if (internal && getenv("DT_GLOB")) {
			uint32_t k0 = 0; char *v0 = calloc(1, vbytes);
			if (bpf_map_lookup_elem(fd, &k0, v0) == 0) {
				printf("G %s:", name);
				for (size_t q = 0; q < vs && q < 64; q++) printf(" %02x", (unsigned char)v0[q]);
				printf("\n");
			}
			free(v0);
		}
		total += fnv(name, strlen(name), mh);
		free(key); free(next); free(val);
	}
	return total;
}

int main(int argc, char **argv) {
	if (argc < 4) { fprintf(stderr, "usage\n"); return 2; }
	libbpf_set_print(libbpf_print);
	struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
	if (!obj) { printf("LOAD fail open %d\n", errno); return 1; }
	struct bpf_map *pm;
	bpf_object__for_each_map(pm, obj)
		bpf_map__set_pin_path(pm, NULL); /* never pin (as veristat) */
	struct bpf_program *p, *target = NULL;
	bpf_object__for_each_program(p, obj) {
		if (!strcmp(bpf_program__name(p), argv[2])) target = p;
		else bpf_program__set_autoload(p, false);
	}
	if (!target) { printf("LOAD fail noprog\n"); return 1; }
	bpf_program__set_autoload(target, true);
	enum bpf_prog_type pt = bpf_program__type(target);
	int err = bpf_object__load(obj);
	if (err) { printf("LOAD fail %d\n", err); return 1; }
	int fd = bpf_program__fd(target);
	if (fd < 0) { printf("LOAD fail nofd (autoload %d)\n", bpf_program__autoload(target)); return 1; }
	printf("LOAD ok type %d insns %zu\n", pt, bpf_program__insn_cnt(target));
	FILE *f = fopen(argv[3], "r");
	if (!f) { perror("inputs"); return 2; }
	char *line = NULL; size_t cap = 0; ssize_t n; int idx = 0;
	static unsigned char out[1 << 16], cout[1 << 12], in[1 << 16];
	int uses_ctx = (pt == BPF_PROG_TYPE_SYSCALL || pt == BPF_PROG_TYPE_RAW_TRACEPOINT || pt == BPF_PROG_TYPE_SK_LOOKUP);
	/* raw_tp and syscall test runs accept neither ctx_out nor repeat */
	int ctx_only = (pt == BPF_PROG_TYPE_SYSCALL || pt == BPF_PROG_TYPE_RAW_TRACEPOINT);
	while ((n = getline(&line, &cap, f)) > 0) {
		size_t len = 0;
		for (ssize_t i = 0; i + 1 < n && line[i] != '\n' && line[i + 1] != '\n'; i += 2) {
			unsigned v; if (sscanf(line + i, "%2x", &v) != 1) break;
			in[len++] = v;
		}
		memset(out, 0, sizeof out); memset(cout, 0, sizeof cout);
		LIBBPF_OPTS(bpf_test_run_opts, opts);
		if (!ctx_only) opts.repeat = 1;
		if (uses_ctx) { opts.ctx_in = in; opts.ctx_size_in = len; if (!ctx_only) { opts.ctx_out = cout; opts.ctx_size_out = len; } }
		else { opts.data_in = in; opts.data_size_in = len; opts.data_out = out; opts.data_size_out = sizeof out; }
		int rc = bpf_prog_test_run_opts(fd, &opts);
		int e = rc ? errno : 0;
		uint64_t dh = fnv(out, opts.data_size_out < sizeof out ? opts.data_size_out : 0, 1469598103934665603ULL);
		uint64_t ch = fnv(cout, opts.ctx_size_out < sizeof cout ? opts.ctx_size_out : 0, 1469598103934665603ULL);
		size_t gsz;
		uint64_t gh = maps_hash(obj, 1, &gsz);
		uint64_t ih = fnv(in, len, 1469598103934665603ULL);
		printf("i %d rc %d errno %d retval %u dlen %u dhash %016llx clen %u chash %016llx ihash %016llx maps %016llx glob %016llx gsz %zu\n", idx++, rc, e, opts.retval,
		       opts.data_size_out, (unsigned long long)dh, opts.ctx_size_out, (unsigned long long)ch, (unsigned long long)ih,
		       (unsigned long long)maps_hash(obj, 0, NULL), (unsigned long long)gh, gsz);
	}
	return 0;
}
