// SPDX-License-Identifier: GPL-2.0
// evsmoke: static BPF smoke test used inside the evaluation guests (never on the host).
//   evsmoke core  smoke.bpf.o     load + BPF_PROG_TEST_RUN one program of each of 6 types
//   evsmoke ext   ext612.bpf.o    arena map, bpf_arena_alloc_pages (non-sleepable / sleepable), may_goto
//   evsmoke trace trace.bpf.o     attach-only: kprobe/kretprobe/kprobe.multi/uprobe/syscall tp/raw_tp/fexit/fmod_ret/kprobe override
//   evsmoke mod   modtest.bpf.o   (after insmod evmod.ko) BPF program calling a module kfunc
//   evsmoke depth                 bpf-to-bpf call chain, frames 1..12: accepted / rejected
// Output: lines "RESULT <test> PASS|FAIL|INFO ..." plus verifier-log tails for failures.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define LOGSZ (4u << 20)
static char *logbuf;

static int quiet(enum libbpf_print_level l, const char *f, va_list ap)
{
	if (getenv("EV_DEBUG"))
		return vfprintf(stderr, f, ap);
	return 0;
}

static void tail_log(const char *log, int n)
{
	const char *p = log + strlen(log);
	int lines = 0;
	while (p > log) {
		p--;
		if (*p == '\n' && p[1] && ++lines > n) {
			p++;
			break;
		}
	}
	printf("  --- verifier log tail ---\n%s%s  --- end ---\n", p, (*p && p[strlen(p) - 1] != '\n') ? "\n" : "");
}

static void make_pkt(unsigned char *p, int len)
{
	memset(p, 0, len);
	memset(p, 0xff, 6);			/* dst mac */
	p[6] = 2; p[11] = 1;			/* src mac */
	p[12] = 0x08; p[13] = 0x00;		/* IPv4 */
	p[14] = 0x45; p[16] = 0; p[17] = len - 14; p[22] = 64; p[23] = 17;
	p[26] = 10; p[29] = 1; p[30] = 10; p[33] = 2;
}

/* open obj, enable only program `name`, load; returns obj (loaded) or NULL (prints failure) */
static struct bpf_object *load_only(const char *path, const char *name, struct bpf_program **out)
{
	struct bpf_object *obj = bpf_object__open_file(path, NULL);
	struct bpf_program *p, *t = NULL;
	if (!obj) {
		printf("RESULT %s FAIL open errno=%d\n", name, errno);
		return NULL;
	}
	bpf_object__for_each_program(p, obj) {
		bool me = !strcmp(bpf_program__name(p), name);
		bpf_program__set_autoload(p, me);
		if (me)
			t = p;
	}
	if (!t) {
		printf("RESULT %s FAIL no-such-program\n", name);
		bpf_object__close(obj);
		return NULL;
	}
	logbuf[0] = 0;
	bpf_program__set_log_buf(t, logbuf, LOGSZ);
	bpf_program__set_log_level(t, 1);
	int err = bpf_object__load(obj);
	if (err) {
		printf("RESULT %s FAIL load err=%d (%s)\n", name, err, strerror(-err));
		tail_log(logbuf, 12);
		bpf_object__close(obj);
		return NULL;
	}
	*out = t;
	return obj;
}

static __u64 cnt_get(struct bpf_object *obj, __u32 k)
{
	struct bpf_map *m = bpf_object__find_map_by_name(obj, "cnt");
	__u64 v = 0;
	if (m)
		bpf_map_lookup_elem(bpf_map__fd(m), &k, &v);
	return v;
}

static int do_test_run(const char *name, int fd, void *din, int dsz, void *ctx_in, int csz, __u32 want_ret, int check_ret)
{
	unsigned char dout[256], cout[64];
	int syscall_type = !strcmp(name, "syscall") || !strncmp(name, "arena-sleepable", 15) || !strncmp(name, "modkfunc", 8);
	/* BPF_PROG_TYPE_SYSCALL test_run: ctx_in is updated in place; data_*, ctx_out and repeat must be 0 */
	LIBBPF_OPTS(bpf_test_run_opts, o, .data_in = din, .data_size_in = dsz, .data_out = dout, .data_size_out = sizeof(dout),
		    .ctx_in = ctx_in, .ctx_size_in = csz, .ctx_out = csz ? cout : NULL, .ctx_size_out = csz ? csz : 0, .repeat = 1);
	if (syscall_type) {
		o.data_in = NULL; o.data_size_in = 0; o.data_out = NULL; o.data_size_out = 0;
		o.ctx_out = NULL; o.ctx_size_out = 0; o.repeat = 0;
	}
	int err = bpf_prog_test_run_opts(fd, &o);
	if (err) {
		printf("RESULT %s-test_run FAIL errno=%d (%s)\n", name, errno, strerror(errno));
		return -1;
	}
	if (check_ret && o.retval != want_ret) {
		printf("RESULT %s-test_run FAIL retval=%u want=%u\n", name, o.retval, want_ret);
		return -1;
	}
	printf("RESULT %s-test_run PASS retval=%u duration_ns=%u data_out=%u\n", name, o.retval, o.duration, o.data_size_out);
	return 0;
}

static int test_core(const char *path)
{
	struct bpf_program *p;
	struct bpf_object *obj;
	unsigned char pkt[64];
	int fails = 0;
	make_pkt(pkt, sizeof(pkt));

	/* xdp */
	if ((obj = load_only(path, "ev_xdp", &p))) {
		printf("RESULT xdp-load PASS fd=%d insns=%zu\n", bpf_program__fd(p), bpf_program__insn_cnt(p));
		fails += !!do_test_run("xdp", bpf_program__fd(p), pkt, sizeof(pkt), NULL, 0, 2, 1);
		bpf_object__close(obj);
	} else fails++;

	/* socket filter */
	if ((obj = load_only(path, "ev_sockfilter", &p))) {
		printf("RESULT sockfilter-load PASS fd=%d\n", bpf_program__fd(p));
		fails += !!do_test_run("sockfilter", bpf_program__fd(p), pkt, sizeof(pkt), NULL, 0, 42, 1);
		bpf_object__close(obj);
	} else fails++;

	/* cgroup_skb: test_run + attach to a throw-away cgroup */
	if ((obj = load_only(path, "ev_cgroup_skb", &p))) {
		printf("RESULT cgroup_skb-load PASS fd=%d\n", bpf_program__fd(p));
		fails += !!do_test_run("cgroup_skb", bpf_program__fd(p), pkt, sizeof(pkt), NULL, 0, 1, 1);
		const char *cg = "/sys/fs/cgroup/evsmoke";
		mkdir(cg, 0755);
		int cfd = open(cg, O_RDONLY | O_DIRECTORY);
		if (cfd >= 0) {
			struct bpf_link *l = bpf_program__attach_cgroup(p, cfd);
			if (l) { printf("RESULT cgroup_skb-attach PASS\n"); bpf_link__destroy(l); }
			else { printf("RESULT cgroup_skb-attach FAIL errno=%d\n", errno); fails++; }
			close(cfd);
		} else { printf("RESULT cgroup_skb-attach FAIL cannot open %s: %s\n", cg, strerror(errno)); fails++; }
		rmdir(cg);
		bpf_object__close(obj);
	} else fails++;

	/* fentry: attach first, then BPF_PROG_TEST_RUN (runs bpf_fentry_test1..8 in the kernel) */
	if ((obj = load_only(path, "ev_fentry", &p))) {
		printf("RESULT fentry-load PASS fd=%d\n", bpf_program__fd(p));
		struct bpf_link *l = bpf_program__attach(p);
		if (!l) { printf("RESULT fentry-attach FAIL errno=%d\n", errno); fails++; }
		else {
			printf("RESULT fentry-attach PASS\n");
			fails += !!do_test_run("fentry", bpf_program__fd(p), NULL, 0, NULL, 0, 0, 0);
			__u64 h = cnt_get(obj, 3);
			printf("RESULT fentry-hits %s hits=%llu\n", h ? "PASS" : "FAIL", (unsigned long long)h);
			fails += !h;
			bpf_link__destroy(l);
		}
		bpf_object__close(obj);
	} else fails++;

	/* LSM: load, attach, trigger the hook (socket_create); also try BPF_PROG_TEST_RUN */
	if ((obj = load_only(path, "ev_lsm", &p))) {
		printf("RESULT lsm-load PASS fd=%d\n", bpf_program__fd(p));
		struct bpf_link *l = bpf_program__attach(p);
		if (!l) { printf("RESULT lsm-attach FAIL errno=%d (%s)\n", errno, strerror(errno)); fails++; }
		else {
			printf("RESULT lsm-attach PASS\n");
			int s = socket(AF_UNIX, SOCK_DGRAM, 0);
			if (s >= 0) close(s);
			__u64 h = cnt_get(obj, 0);
			printf("RESULT lsm-trigger %s hook_hits=%llu (socket_create)\n", h ? "PASS" : "FAIL", (unsigned long long)h);
			fails += !h;
			unsigned char dout[16];
			LIBBPF_OPTS(bpf_test_run_opts, o, .data_out = dout, .data_size_out = sizeof(dout), .repeat = 1);
			int e = bpf_prog_test_run_opts(bpf_program__fd(p), &o);
			printf("RESULT lsm-test_run INFO %s (errno=%d %s) -- LSM progs have no test_run in 6.6/6.12 (lsm_prog_ops is empty)\n",
			       e ? "unsupported" : "supported", e ? errno : 0, e ? strerror(errno) : "");
			bpf_link__destroy(l);
		}
		bpf_object__close(obj);
	} else fails++;

	/* syscall */
	if ((obj = load_only(path, "ev_syscall", &p))) {
		printf("RESULT syscall-load PASS fd=%d\n", bpf_program__fd(p));
		__u64 ctx[2] = { 20, 0 };
		unsigned char cin[16];
		memcpy(cin, ctx, 16);
		if (!do_test_run("syscall", bpf_program__fd(p), NULL, 0, cin, 16, 7, 1)) {
			memcpy(ctx, cin, 16);	/* updated in place */
			printf("RESULT syscall-ctx %s out=%llu (want 41)\n", ctx[1] == 41 ? "PASS" : "FAIL", (unsigned long long)ctx[1]);
			fails += ctx[1] != 41;
		} else fails++;
		bpf_object__close(obj);
	} else fails++;
	printf("RESULT core-summary %s failures=%d\n", fails ? "FAIL" : "PASS", fails);
	return fails;
}

static int test_ext(const char *path)
{
	struct bpf_program *p;
	struct bpf_object *obj;
	unsigned char pkt[64];
	make_pkt(pkt, sizeof(pkt));

	LIBBPF_OPTS(bpf_map_create_opts, mo, .map_flags = BPF_F_MMAPABLE);
	int mfd = bpf_map_create(33 /* BPF_MAP_TYPE_ARENA */, "evarena", 0, 0, 4, &mo);
	printf("RESULT arena-map-create INFO %s (fd=%d errno=%d %s)\n", mfd >= 0 ? "exists" : "absent", mfd, mfd >= 0 ? 0 : errno, mfd >= 0 ? "" : strerror(errno));
	if (mfd >= 0) close(mfd);

	if ((obj = load_only(path, "ev_arena_nonsleepable", &p))) {
		printf("RESULT arena-alloc-nonsleepable INFO ACCEPTED by verifier (callable from non-sleepable xdp)\n");
		bpf_object__close(obj);
	} else
		printf("RESULT arena-alloc-nonsleepable INFO REJECTED (see log above) -- not callable from non-sleepable programs\n");

	if ((obj = load_only(path, "ev_arena_sleepable", &p))) {
		printf("RESULT arena-alloc-sleepable INFO ACCEPTED\n");
		unsigned char cin[16] = { 0 };
		do_test_run("arena-sleepable", bpf_program__fd(p), NULL, 0, cin, 16, 0, 1);
		bpf_object__close(obj);
	} else
		printf("RESULT arena-alloc-sleepable INFO REJECTED\n");

	if ((obj = load_only(path, "ev_may_goto", &p))) {
		printf("RESULT may_goto-load PASS insns=%zu\n", bpf_program__insn_cnt(p));
		do_test_run("may_goto", bpf_program__fd(p), pkt, sizeof(pkt), NULL, 0, 2, 1);
		bpf_object__close(obj);
	}
	return 0;
}

#define I_MOV0   { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0 }
#define I_EXIT   { .code = BPF_JMP | BPF_EXIT }
#define I_CALLNX { .code = BPF_JMP | BPF_CALL, .src_reg = BPF_PSEUDO_CALL, .imm = 1 }

static int test_depth(void)
{
	int last_ok = 0;
	for (int d = 1; d <= 12; d++) {
		struct bpf_insn insn[64];
		int n = 0;
		for (int i = 0; i < d; i++) {
			if (i + 1 < d) {
				insn[n++] = (struct bpf_insn)I_CALLNX;
				insn[n++] = (struct bpf_insn)I_EXIT;
			} else {
				insn[n++] = (struct bpf_insn)I_MOV0;
				insn[n++] = (struct bpf_insn)I_EXIT;
			}
		}
		LIBBPF_OPTS(bpf_prog_load_opts, lo, .log_buf = logbuf, .log_size = LOGSZ, .log_level = 1);
		logbuf[0] = 0;
		int fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, "evdepth", "GPL", insn, n, &lo);
		if (fd >= 0) {
			last_ok = d;
			printf("RESULT depth-%d INFO accepted (main + %d nested bpf-to-bpf calls)\n", d, d - 1);
			close(fd);
		} else {
			char *l = strstr(logbuf, "the call stack");
			if (l) { char *e = strchr(l, '\n'); if (e) *e = 0; }
			printf("RESULT depth-%d INFO rejected errno=%d: %s\n", d, errno, l ? l : "(see log)");
			if (!l) tail_log(logbuf, 4);
			if (d > last_ok + 1) break;
		}
	}
	printf("RESULT depth-max INFO max frames accepted = %d (frame 0 = main program)\n", last_ok);
	return 0;
}

static int test_trace(const char *path)
{
	static const char *names[] = { "ev_kprobe", "ev_kretprobe", "ev_kprobe_multi", "ev_uprobe", "ev_tp_syscall", "ev_raw_tp",
				       "ev_fexit", "ev_fmod_ret", "ev_kprobe_override", NULL };
	int fails = 0;
	for (int i = 0; names[i]; i++) {
		struct bpf_program *p;
		struct bpf_object *obj = load_only(path, names[i], &p);
		if (!obj) { fails++; continue; }
		struct bpf_link *l;
		if (!strcmp(names[i], "ev_uprobe")) {
			LIBBPF_OPTS(bpf_uprobe_opts, uo, .func_name = "malloc");
			l = bpf_program__attach_uprobe_opts(p, -1, "/lib/x86_64-linux-gnu/libc.so.6", 0, &uo);
		} else
			l = bpf_program__attach(p);
		if (l) { printf("RESULT trace-%s PASS (loaded + attached)\n", names[i]); bpf_link__destroy(l); }
		else { printf("RESULT trace-%s FAIL attach errno=%d (%s)\n", names[i], errno, strerror(errno)); fails++; }
		bpf_object__close(obj);
	}
	printf("RESULT trace-summary %s failures=%d\n", fails ? "FAIL" : "PASS", fails);
	return fails;
}

static int test_mod(const char *path)
{
	struct bpf_program *p;
	struct bpf_object *obj = load_only(path, "ev_call_modkfunc", &p);
	unsigned char cin[16] = { 0 };
	if (!obj) { printf("RESULT modkfunc FAIL (module not loaded or no module BTF?)\n"); return 1; }
	printf("RESULT modkfunc-load PASS (program calling a module kfunc passed the verifier)\n");
	int r = do_test_run("modkfunc", bpf_program__fd(p), NULL, 0, cin, 16, 1003, 1);
	bpf_object__close(obj);
	return r ? 1 : 0;
}

int main(int argc, char **argv)
{
	logbuf = malloc(LOGSZ);
	libbpf_set_print(quiet);
	if (argc >= 3 && !strcmp(argv[1], "core"))
		return test_core(argv[2]) ? 1 : 0;
	if (argc >= 3 && !strcmp(argv[1], "ext"))
		return test_ext(argv[2]);
	if (argc >= 3 && !strcmp(argv[1], "trace"))
		return test_trace(argv[2]) ? 1 : 0;
	if (argc >= 3 && !strcmp(argv[1], "mod"))
		return test_mod(argv[2]);
	if (argc >= 2 && !strcmp(argv[1], "depth"))
		return test_depth();
	fprintf(stderr, "usage: %s core OBJ | ext OBJ | trace OBJ | mod modtest.bpf.o | depth\n", argv[0]);
	return 2;
}
