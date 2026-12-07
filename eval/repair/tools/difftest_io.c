// SPDX-License-Identifier: GPL-2.0
// Differential tester (original versus output): BPF_PROG_TEST_RUN of the original program and
// of the ePass output on the same inputs, inside the guest.
//
//   difftest [-s <prog>] [-n <inputs>] <obj.o> ...
//
// For every program of an object whose type supports BPF_PROG_TEST_RUN the
// program is loaded three times from freshly opened objects: A1 and A2 with
// ePass off (A1 vs A2 detects nondeterminism: ktime, prandom, cpu id, ...)
// and B with ePass on (the libbpf hook, linked with the libepass under
// test). The same input sequence is run on all three; retval, data_out and
// (for skb/xdp) nothing else is compared per run, and the contents of the
// hash/array maps are compared at the end. One line per program:
//
//   RESULT <obj> <prog> <type> <status> <runs> <detail>
//
// status: EQUAL | MISMATCH | NONDET (A1 != A2, inputs after it ignored)
//         | SKIP_LOAD_A | LOAD_B_FAIL (ePass output rejected: a regression)
//         | SKIP_NOEPASS (the hook fell back to the original) | SKIP_TYPE | SKIP_RUN
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

static int mutate_b;   /* -M: flip the first `r0 = imm` of the program given to ePass (harness sensitivity check) */
static char logbuf[1 << 24];
static size_t loglen;

static int print_cb(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	char tmp[4096];
	int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);

	if (n < 0)
		return 0;
	if ((size_t)n >= sizeof(tmp))
		n = sizeof(tmp) - 1;
	if (loglen + n < sizeof(logbuf) - 1) {
		memcpy(logbuf + loglen, tmp, n);
		loglen += n;
		logbuf[loglen] = 0;
	}
	return 0;
}

static uint64_t rng_state;
static uint64_t rnd(void)
{
	rng_state ^= rng_state >> 12;
	rng_state ^= rng_state << 25;
	rng_state ^= rng_state >> 27;
	return rng_state * 0x2545F4914F6CDD1DULL;
}

struct input {
	unsigned char data[1600];
	unsigned len;
};

static void csum_fix_ip(unsigned char *ip)
{
	uint32_t s = 0;
	int i;

	ip[10] = ip[11] = 0;
	for (i = 0; i < 20; i += 2)
		s += (ip[i] << 8) | ip[i + 1];
	while (s >> 16)
		s = (s & 0xffff) + (s >> 16);
	s = ~s;
	ip[10] = s >> 8;
	ip[11] = s & 0xff;
}

/* Ethernet + IPv4/IPv6 + TCP/UDP/ICMP packets with varied fields. */
static void make_packet(struct input *in, int k)
{
	unsigned char *p = in->data;
	unsigned char *ip;
	int proto;
	unsigned plen;

	memset(in, 0, sizeof(*in));
	if (k == 0) {
		in->len = 64; /* all zero */
		return;
	}
	if (k == 1) {
		in->len = 14; /* bare Ethernet header */
		p[12] = 0x08;
		return;
	}
	if (k == 2) {
		in->len = 1200; /* random bytes */
		for (unsigned i = 0; i < in->len; i++)
			p[i] = rnd();
		return;
	}
	memset(p, 0x11, 6);
	memset(p + 6, 0x22, 6);
	for (int i = 0; i < 12; i++)
		p[i] += rnd() & 3;
	proto = (k % 3 == 0) ? 6 : (k % 3 == 1) ? 17 : 1;
	if (k % 5 == 4) {
		/* IPv6 */
		p[12] = 0x86;
		p[13] = 0xdd;
		ip = p + 14;
		ip[0] = 0x60;
		plen = 20 + (rnd() % 100);
		ip[4] = plen >> 8;
		ip[5] = plen & 0xff;
		ip[6] = (proto == 1) ? 58 : proto;
		ip[7] = 64;
		for (int i = 8; i < 40; i++)
			ip[i] = rnd() & 0x0f;
		for (unsigned i = 40; i < 40 + plen; i++)
			p[14 + i] = rnd();
		in->len = 14 + 40 + plen;
		if (proto == 6) {
			ip[40 + 12] = 0x50;
			ip[40 + 13] = 0x02; /* SYN */
		}
		return;
	}
	p[12] = 0x08;
	p[13] = 0x00;
	ip = p + 14;
	ip[0] = 0x45;
	plen = 20 + (rnd() % 120);
	ip[2] = (20 + plen) >> 8;
	ip[3] = (20 + plen) & 0xff;
	ip[8] = 64;
	ip[9] = proto;
	for (int i = 12; i < 20; i++)
		ip[i] = (rnd() & 3) ? (rnd() & 0x3) + 10 : rnd();
	for (unsigned i = 0; i < plen; i++)
		ip[20 + i] = rnd();
	if (proto == 6) {
		unsigned char *t = ip + 20;
		t[12] = 0x50;
		t[13] = (k & 1) ? 0x02 : 0x10; /* SYN or ACK */
		t[0] = 0x1f;
		t[1] = 0x90 + (rnd() & 3);
	} else if (proto == 17) {
		unsigned char *u = ip + 20;
		u[0] = 0x00;
		u[1] = 0x35;
		u[4] = (plen >> 8);
		u[5] = plen & 0xff;
	} else {
		ip[20] = (k & 1) ? 8 : 0; /* echo request / reply */
		ip[21] = 0;
	}
	csum_fix_ip(ip);
	in->len = 14 + 20 + plen;
}

static const char *tname(enum bpf_prog_type t)
{
	switch (t) {
	case BPF_PROG_TYPE_SOCKET_FILTER: return "socket_filter";
	case BPF_PROG_TYPE_SCHED_CLS: return "sched_cls";
	case BPF_PROG_TYPE_SCHED_ACT: return "sched_act";
	case BPF_PROG_TYPE_XDP: return "xdp";
	case BPF_PROG_TYPE_CGROUP_SKB: return "cgroup_skb";
	case BPF_PROG_TYPE_LWT_IN: return "lwt_in";
	case BPF_PROG_TYPE_LWT_OUT: return "lwt_out";
	case BPF_PROG_TYPE_LWT_XMIT: return "lwt_xmit";
	case BPF_PROG_TYPE_SK_SKB: return "sk_skb";
	case BPF_PROG_TYPE_FLOW_DISSECTOR: return "flow_dissector";
	case BPF_PROG_TYPE_SYSCALL: return "syscall";
	case BPF_PROG_TYPE_RAW_TRACEPOINT: return "raw_tp";
	case BPF_PROG_TYPE_TRACING: return "tracing";
	case BPF_PROG_TYPE_SK_LOOKUP: return "sk_lookup";
	case BPF_PROG_TYPE_NETFILTER: return "netfilter";
	default: return "other";
	}
}

enum kind { K_NONE, K_PKT, K_CTX };

static enum kind kind_of(enum bpf_prog_type t)
{
	switch (t) {
	case BPF_PROG_TYPE_SOCKET_FILTER:
	case BPF_PROG_TYPE_SCHED_CLS:
	case BPF_PROG_TYPE_SCHED_ACT:
	case BPF_PROG_TYPE_XDP:
	case BPF_PROG_TYPE_CGROUP_SKB:
	case BPF_PROG_TYPE_LWT_IN:
	case BPF_PROG_TYPE_LWT_OUT:
	case BPF_PROG_TYPE_LWT_XMIT:
	case BPF_PROG_TYPE_SK_SKB:
	case BPF_PROG_TYPE_FLOW_DISSECTOR:
		return K_PKT;
	case BPF_PROG_TYPE_SYSCALL:
	case BPF_PROG_TYPE_RAW_TRACEPOINT:
		return K_CTX;
	default:
		return K_NONE;
	}
}

/* Helpers whose result differs between two runs (time, random, cpu, ...). */
static int nondet_helper(struct bpf_program *p)
{
	const struct bpf_insn *in = bpf_program__insns(p);
	size_t n = bpf_program__insn_cnt(p), i;

	for (i = 0; i < n; i++) {
		if (in[i].code != 0x85 || in[i].src_reg != 0)
			continue;
		switch (in[i].imm) {
		case 5: case 7: case 8: case 42: case 118: case 125: case 160: case 208:
			return 1;
		}
	}
	return 0;
}

struct loaded {
	struct bpf_object *obj;
	struct bpf_program *prog;
	int fd;
	int ein, eout;
	int epass_failed;
};

static int load_prog(const char *path, const char *name, int epass, struct loaded *l)
{
	struct bpf_program *p;
	int err;

	memset(l, 0, sizeof(*l));
	loglen = 0;
	logbuf[0] = 0;
	l->obj = bpf_object__open_file(path, NULL);
	if (!l->obj)
		return -errno ? -errno : -1;
	bpf_object__for_each_program(p, l->obj) {
		int me = strcmp(bpf_program__name(p), name) == 0;

		bpf_program__set_autoload(p, me);
		if (me)
			l->prog = p;
	}
	if (!l->prog) {
		bpf_object__close(l->obj);
		l->obj = NULL;
		return -ENOENT;
	}
	if (epass && mutate_b) {
		size_t n = bpf_program__insn_cnt(l->prog);
		struct bpf_insn *ni = malloc(n * sizeof(*ni));
		size_t k;

		memcpy(ni, bpf_program__insns(l->prog), n * sizeof(*ni));
		for (k = 0; k < n; k++) {
			if (ni[k].code == 0xb7 && ni[k].dst_reg == 0) {
				ni[k].imm ^= 1;
				break;
			}
		}
		if (k == n) {
			free(ni);
			bpf_object__close(l->obj);
			l->obj = NULL;
			return -ESRCH;
		}
		bpf_program__set_insns(l->prog, ni, n);
		free(ni);
	}
	if (epass)
		setenv("LIBBPF_ENABLE_EPASS", "1", 1);
	else
		unsetenv("LIBBPF_ENABLE_EPASS");
	err = bpf_object__load(l->obj);
	if (err && getenv("DIFFTEST_VERBOSE")) {
		size_t from = loglen > 1500 ? loglen - 1500 : 0;

		fprintf(stderr, "# load %s/%s err=%d: %s\n", path, name, err, logbuf + from);
	}
	if (epass) {
		char needle[300];
		char *q = logbuf;

		/* bpf_object__load loads every program of the object and logs for all of
		 * them, so look for this program's own line ("prog 'name': ePass N -> M
		 * instructions"), and keep the whole log (the old 64 KB buffer overflowed on
		 * objects with many programs and reported "ePass fell back"). */
		snprintf(needle, sizeof(needle), "prog '%s': ePass ", name);
		l->epass_failed = 1;
		while ((q = strstr(q, needle)) != NULL) {
			if (sscanf(q + strlen(needle) - 6, "ePass %d -> %d instructions", &l->ein, &l->eout) == 2) {
				l->epass_failed = 0;
				break;
			}
			q += strlen(needle);
		}
	}
	if (err) {
		bpf_object__close(l->obj);
		l->obj = NULL;
		return err;
	}
	l->fd = bpf_program__fd(l->prog);
	return 0;
}

struct run {
	int err;
	uint32_t retval;
	unsigned out_len;
	unsigned char out[2048];
	unsigned char cout[512];
	unsigned cout_len;
};

static void run_one(int fd, enum kind k, const struct input *in, struct run *r)
{
	LIBBPF_OPTS(bpf_test_run_opts, o);

	memset(r, 0, sizeof(*r));
	if (k == K_PKT) {
		o.data_in = in->data;
		o.data_size_in = in->len;
		o.data_out = r->out;
		o.data_size_out = sizeof(r->out);
	} else {
		/* raw_tp and syscall test runs reject ctx_out and repeat */
		o.ctx_in = in->data;
		o.ctx_size_in = in->len;
	}
	if (k == K_PKT)
		o.repeat = 1;
	r->err = bpf_prog_test_run_opts(fd, &o);
	if (r->err)
		r->err = errno ? errno : r->err;
	r->retval = o.retval;
	r->out_len = k == K_PKT ? o.data_size_out : 0;
	r->cout_len = k == K_CTX ? o.ctx_size_out : 0;
}

static int same(const struct run *a, const struct run *b, int *why)
{
	if (a->err != b->err) { *why = 1; return 0; }
	if (a->err)
		return 1;
	if (a->retval != b->retval) { *why = 2; return 0; }
	if (a->out_len != b->out_len || memcmp(a->out, b->out, a->out_len)) { *why = 3; return 0; }
	if (a->cout_len != b->cout_len || memcmp(a->cout, b->cout, a->cout_len)) { *why = 4; return 0; }
	return 1;
}

static uint64_t fnv(uint64_t h, const void *p, size_t n)
{
	const unsigned char *c = p;

	while (n--) {
		h ^= *c++;
		h *= 0x100000001b3ULL;
	}
	return h;
}

static uint64_t maps_digest(struct bpf_object *obj, int *nmaps)
{
	struct bpf_map *m;
	uint64_t total = 0xcbf29ce484222325ULL;
	int ncpu = libbpf_num_possible_cpus();

	*nmaps = 0;
	bpf_object__for_each_map(m, obj) {
		enum bpf_map_type t = bpf_map__type(m);
		size_t ks = bpf_map__key_size(m), vs = bpf_map__value_size(m);
		int percpu = t == BPF_MAP_TYPE_PERCPU_ARRAY || t == BPF_MAP_TYPE_PERCPU_HASH ||
			     t == BPF_MAP_TYPE_LRU_PERCPU_HASH;
		unsigned char key[256], nk[256], *val;
		size_t vsz;
		int fd = bpf_map__fd(m), first = 1, cnt = 0;
		uint64_t h = 0xcbf29ce484222325ULL;

		if (fd < 0 || ks > sizeof(key))
			continue;
		if (!(t == BPF_MAP_TYPE_ARRAY || t == BPF_MAP_TYPE_HASH || t == BPF_MAP_TYPE_LRU_HASH || percpu))
			continue;
		vsz = percpu ? ((vs + 7) & ~7UL) * (ncpu > 0 ? ncpu : 1) : vs;
		val = malloc(vsz);
		if (!val)
			continue;
		while (cnt < 65536) {
			int e = bpf_map_get_next_key(fd, first ? NULL : key, nk);

			if (e)
				break;
			first = 0;
			memcpy(key, nk, ks);
			if (bpf_map_lookup_elem(fd, key, val) == 0) {
				h = fnv(h, key, ks);
				h = fnv(h, val, vsz);
			}
			cnt++;
		}
		free(val);
		total = fnv(total, &h, sizeof(h));
		(*nmaps)++;
	}
	return total;
}

static void test_prog(const char *path, const char *name, enum bpf_prog_type type, int ninputs)
{
	const char *base = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
	enum kind k = kind_of(type);
	struct loaded a1 = {0}, a2 = {0}, b = {0};
	struct input in;
	struct run ra1, ra2, rb;
	int err, i, why = 0, used = 0, nondet = 0, nm;
	char detail[256] = "";
	const char *status = "EQUAL";

	if (k == K_NONE) {
		printf("RESULT %s %s %s SKIP_TYPE 0\n", base, name, tname(type));
		return;
	}
	err = load_prog(path, name, 0, &a1);
	if (err) {
		printf("RESULT %s %s %s SKIP_LOAD_A 0 err=%d\n", base, name, tname(type), err);
		return;
	}
	err = load_prog(path, name, 0, &a2);
	if (err) {
		printf("RESULT %s %s %s SKIP_LOAD_A 0 err=%d(second)\n", base, name, tname(type), err);
		goto out;
	}
	err = load_prog(path, name, 1, &b);
	if (err) {
		printf("RESULT %s %s %s LOAD_B_FAIL 0 err=%d\n", base, name, tname(type), err);
		goto out;
	}
	if (b.epass_failed) {
		printf("RESULT %s %s %s SKIP_NOEPASS 0\n", base, name, tname(type));
		goto out;
	}
	rng_state = 0x9E3779B97F4A7C15ULL ^ (uint64_t)strlen(name) * 7919;
	for (i = 0; i < ninputs; i++) {
		if (k == K_PKT) {
			make_packet(&in, i);
		} else {
			memset(&in, 0, sizeof(in));
			in.len = 64;
			if (i == 1)
				for (int j = 0; j < 64; j++)
					in.data[j] = rnd();
			else if (i > 1)
				for (int j = 0; j < 64; j += 8)
					in.data[j] = rnd() & 7;
		}
		run_one(a1.fd, k, &in, &ra1);
		run_one(a2.fd, k, &in, &ra2);
		run_one(b.fd, k, &in, &rb);
		if (ra1.err == EOPNOTSUPP || ra1.err == ENOTSUP || ra1.err == 524 /* ENOTSUPP */ || ra1.err == EINVAL) {
			if (used == 0) {
				printf("RESULT %s %s %s SKIP_RUN 0 errno=%d\n", base, name, tname(type), ra1.err);
				goto out;
			}
		}
		if (!same(&ra1, &ra2, &why)) {
			nondet = 1;
			break;
		}
		used++;
		if (!same(&ra1, &rb, &why)) {
			status = nondet_helper(a1.prog) ? "MISMATCH_NONDET_HELPER" : "MISMATCH";
			snprintf(detail, sizeof(detail), "input=%d why=%d a.err=%d b.err=%d a.ret=%#x b.ret=%#x a.len=%u b.len=%u",
				 i, why, ra1.err, rb.err, ra1.retval, rb.retval, ra1.out_len, rb.out_len);
			break;
		}
	}
	if (!strcmp(status, "EQUAL")) {
		int n1, n2, n3;
		uint64_t d1 = maps_digest(a1.obj, &n1), d2 = maps_digest(a2.obj, &n2), d3 = maps_digest(b.obj, &n3);

		if (d1 != d2) {
			nondet = 1;
		} else if (d1 != d3) {
			status = nondet_helper(a1.prog) ? "MISMATCH_NONDET_HELPER" : "MISMATCH";
			snprintf(detail, sizeof(detail), "map contents differ (%d maps)", n1);
		}
	}
	if (nondet && !strcmp(status, "EQUAL"))
		status = used > 0 ? "NONDET_PARTIAL" : "NONDET";
	printf("RESULT %s %s %s %s %d epass=%d->%d %s\n", base, name, tname(type), status, used, b.ein, b.eout, detail);
out:
	if (a1.obj)
		bpf_object__close(a1.obj);
	if (a2.obj)
		bpf_object__close(a2.obj);
	if (b.obj)
		bpf_object__close(b.obj);
	fflush(stdout);
}

int main(int argc, char **argv)
{
	const char *only = NULL;
	int ninputs = 12, c, i;

	while ((c = getopt(argc, argv, "s:n:M")) != -1) {
		if (c == 'M')
			mutate_b = 1;
		else if (c == 's')
			only = optarg;
		else if (c == 'n')
			ninputs = atoi(optarg);
		else
			return 2;
	}
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	libbpf_set_print(print_cb);
	for (i = optind; i < argc; i++) {
		struct bpf_object *obj = bpf_object__open_file(argv[i], NULL);
		struct bpf_program *p;
		char names[256][96];
		enum bpf_prog_type types[256];
		int n = 0;

		if (!obj) {
			printf("RESULT %s - - OPEN_FAIL 0\n", argv[i]);
			continue;
		}
		bpf_object__for_each_program(p, obj) {
			if (n < 256 && (!only || !strcmp(only, bpf_program__name(p)))) {
				snprintf(names[n], sizeof(names[n]), "%s", bpf_program__name(p));
				types[n++] = bpf_program__type(p);
			}
		}
		bpf_object__close(obj);
		for (int j = 0; j < n; j++)
			test_prog(argv[i], names[j], types[j], ninputs);
	}
	return 0;
}
