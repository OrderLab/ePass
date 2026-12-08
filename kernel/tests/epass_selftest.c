// SPDX-License-Identifier: GPL-2.0-only
/*
 * In-VM selftest for the ePass kernel integration (run as root on a kernel
 * built with CONFIG_BPF_EPASS). Uses raw bpf() calls with the epass_*
 * fields of BPF_PROG_LOAD, links libepass.a to compile the same programs
 * in user space and ePass-libbpf for BTF, vmlinux BTF and its loader:
 *
 *   kernel == user space: xlated(load P with ePass in the kernel) equals
 *   xlated(load the user-space ePass output of P without ePass), and so do
 *   the func_info and line_info records the kernel keeps. Both go through
 *   the same verifier rewrites, so they agree exactly when the two ePass
 *   outputs and the remapped records are byte-identical. The user-space
 *   side uses the facts of the libbpf hook (built-in helper table, kfuncs
 *   from vmlinux BTF, function starts from func_info) and its remap.
 *
 * Also: programs with subprograms and callbacks, a function ePass leaves
 * out, calls that return nothing, the attribute layout (raw and through
 * libbpf), fields of later kernels, the refusal of ePass IR (the kernel
 * takes bytecode only), option errors, fail-open, the administrator policy
 * (kernel.bpf_epass_policy), an unprivileged loader, verifier hints
 * (hint_info, CONFIG_BPF_HINTS) on programs ePass rewrites or keeps, and a
 * forced pass failing closed on records ePass cannot use.
 *
 *   epass_selftest <dir with p1.blob>     all checks
 *   epass_selftest foreign                errno of each field of later kernels
 *                                         (also runs on a kernel without ePass)
 *   epass_selftest interrupt              a long compile stops on SIGKILL
 *   epass_selftest race [N]               N loads (default 20000) under a forced
 *                                         policy while a thread flips func_info
 *                                         between malformed and well-formed: none
 *                                         may load the original program
 *   epass_selftest stress <dump files>    ePass on real programs
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/bpf.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include "epass.h"

#define POLICY "/proc/sys/kernel/bpf_epass_policy"
#define UNPRIV "/proc/sys/kernel/unprivileged_bpf_disabled"
#define MAXI 4096
#define MAXREC 64

/* The attribute layout ePass loaders use (see ePass-libbpf). */
_Static_assert(offsetof(union bpf_attr, epass_reserved) == 148, "epass_reserved");
_Static_assert(offsetof(union bpf_attr, epass_gopt) == 168, "epass_gopt");
_Static_assert(offsetof(union bpf_attr, epass_popt) == 176, "epass_popt");
_Static_assert(offsetof(union bpf_attr, epass_gopt_len) == 184, "epass_gopt_len");
_Static_assert(offsetof(union bpf_attr, epass_popt_len) == 188, "epass_popt_len");
_Static_assert(offsetof(union bpf_attr, hint_info) == 192, "hint_info");
_Static_assert(offsetof(union bpf_attr, hint_info_cnt) == 200, "hint_info_cnt");
_Static_assert(offsetof(union bpf_attr, hint_info_rec_size) == 204, "hint_info_rec_size");
_Static_assert(sizeof(union bpf_attr) == 208, "union bpf_attr");

static int failures, passes;

#define CHECK(cond, ...)                                     \
	do {                                                 \
		if (cond) {                                  \
			passes++;                            \
		} else {                                     \
			failures++;                          \
			printf("FAIL %s:%d: ", __func__, __LINE__); \
			printf(__VA_ARGS__);                 \
			printf("\n");                        \
		}                                            \
	} while (0)

#define I(c, d, s, o, i) ((struct bpf_insn){ .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) })
#define N(a) (sizeof(a) / sizeof((a)[0]))

/* r0 = prandom(); r2 = 5; r3 = 7; r2 *= r3; spill/reload; r0 += r2;
 * if r0 > 1000 goto +1; r0 = 0; exit   (const_prop folds r2 = 35) */
static const struct bpf_insn p1[] = {
	I(0x85, 0, 0, 0, 7),       /* call bpf_get_prandom_u32 */
	I(0xb7, 2, 0, 0, 5),       /* r2 = 5 */
	I(0xb7, 3, 0, 0, 7),       /* r3 = 7 */
	I(0x2f, 2, 3, 0, 0),       /* r2 *= r3 */
	I(0x7b, 10, 2, -8, 0),     /* *(u64 *)(r10 -8) = r2 */
	I(0x79, 4, 10, -8, 0),     /* r4 = *(u64 *)(r10 -8) */
	I(0x0f, 0, 4, 0, 0),       /* r0 += r4 */
	I(0x25, 0, 0, 1, 1000),    /* if r0 > 1000 goto +1 */
	I(0xb7, 0, 0, 0, 0),       /* r0 = 0 */
	I(0x95, 0, 0, 0, 0),       /* exit */
};

/* A counted loop: r0 = sum(1..10) through a phi on the back edge. */
static const struct bpf_insn p2[] = {
	I(0xb7, 0, 0, 0, 0),
	I(0xb7, 1, 0, 0, 10),
	I(0x0f, 0, 1, 0, 0),       /* r0 += r1 */
	I(0x07, 1, 0, 0, -1),      /* r1 -= 1 */
	I(0x55, 1, 0, -3, 0),      /* if r1 != 0 goto -3 */
	I(0x95, 0, 0, 0, 0),
};

/* bpf-to-bpf call without BTF. */
static const struct bpf_insn p3[] = {
	I(0x85, 0, 1, 0, 1),       /* call pc+1 */
	I(0x95, 0, 0, 0, 0),
	I(0xb7, 0, 0, 0, 0),
	I(0x95, 0, 0, 0, 0),
};

/* bpf-to-bpf call with func_info and line_info: sub(5) = 5 * 7 folded. */
static const struct bpf_insn p4[] = {
	I(0xb7, 1, 0, 0, 5),       /* 0: r1 = 5 */
	I(0x85, 0, 1, 0, 2),       /* 1: call sub (4) */
	I(0x07, 0, 0, 0, 1),       /* 2: r0 += 1 */
	I(0x95, 0, 0, 0, 0),       /* 3: exit */
	I(0xb7, 2, 0, 0, 7),       /* 4: sub: r2 = 7 */
	I(0x2f, 1, 2, 0, 0),       /* 5: r1 *= r2 */
	I(0xbf, 0, 1, 0, 0),       /* 6: r0 = r1 */
	I(0x95, 0, 0, 0, 0),       /* 7: exit */
};

/* bpf_loop() with a callback, with func_info and line_info. */
static const struct bpf_insn p5[] = {
	I(0xb7, 1, 0, 0, 4),       /* 0: r1 = 4 */
	I(0x18, 2, 4, 0, 5),       /* 1: r2 = cb (7), ld_imm64 BPF_PSEUDO_FUNC */
	I(0x00, 0, 0, 0, 0),       /* 2 */
	I(0xb7, 3, 0, 0, 0),       /* 3: r3 = 0 (ctx) */
	I(0xb7, 4, 0, 0, 0),       /* 4: r4 = 0 (flags) */
	I(0x85, 0, 0, 0, 181),     /* 5: call bpf_loop */
	I(0x95, 0, 0, 0, 0),       /* 6: exit */
	I(0xb7, 1, 0, 0, 3),       /* 7: cb: r1 = 3 */
	I(0xb7, 2, 0, 0, 9),       /* 8: r2 = 9 */
	I(0x2f, 1, 2, 0, 0),       /* 9: r1 *= r2 */
	I(0xbf, 0, 1, 0, 0),       /* 10: r0 = r1 */
	I(0x57, 0, 0, 0, 0),       /* 11: r0 &= 0 (continue) */
	I(0x95, 0, 0, 0, 0),       /* 12: exit */
};

/* The only call of dead is behind a branch ePass folds: ePass leaves dead
 * out, and the loader's func_info and line_info records of it are dropped. */
static const struct bpf_insn p6[] = {
	I(0xb7, 6, 0, 0, 0),       /* 0: r6 = 0 */
	I(0x15, 6, 0, 1, 0),       /* 1: if r6 == 0 goto 3 */
	I(0x85, 0, 1, 0, 6),       /* 2: call dead (9) */
	I(0x85, 0, 1, 0, 1),       /* 3: call live (5) */
	I(0x95, 0, 0, 0, 0),       /* 4: exit */
	I(0xb7, 0, 0, 0, 5),       /* 5: live: r0 = 5 */
	I(0xb7, 1, 0, 0, 7),       /* 6: r1 = 7 */
	I(0x2f, 0, 1, 0, 0),       /* 7: r0 *= r1 */
	I(0x95, 0, 0, 0, 0),       /* 8: exit */
	I(0xb7, 0, 0, 0, 1),       /* 9: dead: r0 = 1 */
	I(0x95, 0, 0, 0, 0),       /* 10: exit */
};

/*
 * A void LSM hook (task_free): one path returns after calls that return
 * nothing (r0 not initialised), the other a value saved in a callee-saved
 * register, through a shared exit: the shape that made an allocator copy
 * the undefined r0 at the exit. The map fd and kfunc ids are filled in.
 */
static struct bpf_insn p7[] = {
	I(0xbf, 6, 1, 0, 0),       /* 0: r6 = r1 */
	I(0x79, 8, 6, 0, 0),       /* 1: r8 = *(u64 *)(r6 + 0) */
	I(0x85, 0, 0, 0, 5),       /* 2: call bpf_ktime_get_ns */
	I(0xbf, 7, 0, 0, 0),       /* 3: r7 = r0 */
	I(0x55, 8, 0, 8, 0),       /* 4: if r8 != 0 goto 13 */
	I(0xbf, 1, 6, 0, 0),       /* 5: r1 = r6 */
	I(0x18, 2, 1, 0, 0),       /* 6: r2 = prog array (fd) */
	I(0x00, 0, 0, 0, 0),       /* 7 */
	I(0xb7, 3, 0, 0, 0),       /* 8: r3 = 0 */
	I(0x85, 0, 0, 0, 12),      /* 9: call bpf_tail_call (void) */
	I(0x85, 0, 2, 0, 0),       /* 10: call bpf_rcu_read_lock (void kfunc) */
	I(0x85, 0, 2, 0, 0),       /* 11: call bpf_rcu_read_unlock (void kfunc) */
	I(0x05, 0, 0, 3, 0),       /* 12: goto 16 */
	I(0x85, 0, 0, 0, 5),       /* 13: call bpf_ktime_get_ns */
	I(0xbf, 0, 7, 0, 0),       /* 14: r0 = r7 */
	I(0x07, 0, 0, 0, 1),       /* 15: r0 += 1 */
	I(0x95, 0, 0, 0, 0),       /* 16: exit */
};

/* A call of an unknown helper in code that never runs: the verifier
 * accepts the program, ePass knows no signature for the call and fails
 * open (the original is loaded). */
static const struct bpf_insn p8[] = {
	I(0xb7, 0, 0, 0, 0),       /* 0: r0 = 0 */
	I(0x15, 0, 0, 1, 0),       /* 1: if r0 == 0 goto 3 */
	I(0x85, 0, 0, 0, 300),     /* 2: call helper 300 (none) */
	I(0x95, 0, 0, 0, 0),       /* 3: exit */
};

/*
 * Verifier hints. ph: main computes 3 + 4 (ePass folds it, so the global
 * function gsub moves) and passes it to gsub, which indexes a 64-byte map
 * value with its argument. The verifier verifies gsub on its own with an
 * unknown argument: the load needs CONTRACT_PRE r1 in [0, 63], checked at
 * the call. ph[1].imm = 70 makes the call violate it (73).
 */
static struct bpf_insn ph[] = {
	I(0xb7, 6, 0, 0, 3),       /* 0: r6 = 3 */
	I(0xb7, 7, 0, 0, 4),       /* 1: r7 = 4 */
	I(0x0f, 6, 7, 0, 0),       /* 2: r6 += r7 */
	I(0xbf, 1, 6, 0, 0),       /* 3: r1 = r6 */
	I(0x85, 0, 1, 0, 1),       /* 4: call gsub (6) */
	I(0x95, 0, 0, 0, 0),       /* 5: exit */
	I(0x18, 2, 2, 0, 0),       /* 6: gsub: r2 = map value (fd), BPF_PSEUDO_MAP_VALUE */
	I(0x00, 0, 0, 0, 0),       /* 7: offset 0 */
	I(0x0f, 2, 1, 0, 0),       /* 8: r2 += r1 */
	I(0x71, 0, 2, 0, 0),       /* 9: r0 = *(u8 *)(r2 + 0) */
	I(0x95, 0, 0, 0, 0),       /* 10: exit */
};

/*
 * pq: main indexes the map value with what the global function gret
 * returns (5 + 3); dead code in front of the call (ePass removes it, so
 * gret moves). The load needs CONTRACT_POST r0 in [0, 63], checked at
 * gret's exit. pq[9].imm = 100 makes gret violate it (103).
 */
static struct bpf_insn pq[] = {
	I(0xb7, 6, 0, 0, 3),       /* 0: r6 = 3 */
	I(0xb7, 7, 0, 0, 4),       /* 1: r7 = 4 */
	I(0x0f, 6, 7, 0, 0),       /* 2: r6 += r7 (unused) */
	I(0x85, 0, 1, 0, 5),       /* 3: call gret (9) */
	I(0x18, 2, 2, 0, 0),       /* 4: r2 = map value (fd) */
	I(0x00, 0, 0, 0, 0),       /* 5 */
	I(0x0f, 2, 0, 0, 0),       /* 6: r2 += r0 */
	I(0x71, 0, 2, 0, 0),       /* 7: r0 = *(u8 *)(r2 + 0) */
	I(0x95, 0, 0, 0, 0),       /* 8: exit */
	I(0xb7, 0, 0, 0, 5),       /* 9: gret: r0 = 5 */
	I(0xb7, 1, 0, 0, 3),       /* 10: r1 = 3 */
	I(0x0f, 0, 1, 0, 0),       /* 11: r0 += r1 */
	I(0x95, 0, 0, 0, 0),       /* 12: exit */
};

/*
 * pd: the only call of the global function gdead is behind a branch ePass
 * folds: ePass leaves gdead out, and a contract on it goes with it.
 */
static const struct bpf_insn pd[] = {
	I(0xb7, 6, 0, 0, 0),       /* 0: r6 = 0 */
	I(0x15, 6, 0, 2, 0),       /* 1: if r6 == 0 goto 4 */
	I(0xb7, 1, 0, 0, 7),       /* 2: r1 = 7 */
	I(0x85, 0, 1, 0, 2),       /* 3: call gdead (6) */
	I(0xb7, 0, 0, 0, 0),       /* 4: r0 = 0 */
	I(0x95, 0, 0, 0, 0),       /* 5: exit */
	I(0xbf, 0, 1, 0, 0),       /* 6: gdead: r0 = r1 */
	I(0x95, 0, 0, 0, 0),       /* 7: exit */
};

struct prog {
	const char *name;
	const struct bpf_insn *insns;
	unsigned int cnt;
	unsigned int type;		/* 0: socket filter */
	unsigned int attach_type, attach_btf_id;
	int btf_fd;
	const struct bpf_func_info *finfo;
	unsigned int nfinfo;
	const struct bpf_line_info *linfo;
	unsigned int nlinfo;
};

struct load {
	const struct prog *p;
	const char *gopt, *popt;
	unsigned int flags;
	char *log;
	unsigned int log_size;
	const struct bpf_hint_info *hints;
	unsigned int nhints;
};

/* What the kernel kept of a loaded program. */
struct pinfo {
	struct bpf_insn x[MAXI];
	int n;
	struct bpf_func_info f[MAXREC];
	unsigned int nf;
	struct bpf_line_info l[MAXREC];
	unsigned int nl;
};

static struct btf *vmlinux;

static int sys_bpf(int cmd, void *attr, unsigned int size)
{
	int r = syscall(__NR_bpf, cmd, attr, size);

	return r < 0 ? -errno : r;
}

static void fill(union bpf_attr *a, const struct load *l)
{
	const struct prog *p = l->p;

	memset(a, 0, sizeof(*a));
	a->prog_type = p->type ?: BPF_PROG_TYPE_SOCKET_FILTER;
	a->expected_attach_type = p->attach_type;
	a->attach_btf_id = p->attach_btf_id;
	a->insns = (uintptr_t)p->insns;
	a->insn_cnt = p->cnt;
	a->license = (uintptr_t)"GPL";
	a->prog_flags = l->flags;
	if (p->btf_fd > 0) {
		a->prog_btf_fd = p->btf_fd;
		a->func_info = (uintptr_t)p->finfo;
		a->func_info_cnt = p->nfinfo;
		a->func_info_rec_size = p->nfinfo ? sizeof(*p->finfo) : 0;
		a->line_info = (uintptr_t)p->linfo;
		a->line_info_cnt = p->nlinfo;
		a->line_info_rec_size = p->nlinfo ? sizeof(*p->linfo) : 0;
	}
	a->epass_gopt = (uintptr_t)l->gopt;
	a->epass_gopt_len = l->gopt ? strlen(l->gopt) : 0;
	a->epass_popt = (uintptr_t)l->popt;
	a->epass_popt_len = l->popt ? strlen(l->popt) : 0;
	a->hint_info = (uintptr_t)l->hints;
	a->hint_info_cnt = l->nhints;
	a->hint_info_rec_size = l->nhints ? sizeof(*l->hints) : 0;
	if (l->log) {
		l->log[0] = 0;
		a->log_buf = (uintptr_t)l->log;
		a->log_size = l->log_size;
		a->log_level = 1;
	}
}

static int load(const struct load *l)
{
	union bpf_attr a;

	fill(&a, l);
	return sys_bpf(BPF_PROG_LOAD, &a, sizeof(a));
}

static int get_info(int fd, struct pinfo *pi)
{
	struct bpf_prog_info info;
	union bpf_attr a;
	int r;

	memset(&info, 0, sizeof(info));
	memset(&a, 0, sizeof(a));
	a.info.bpf_fd = fd;
	a.info.info_len = sizeof(info);
	a.info.info = (uintptr_t)&info;
	r = sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &a, sizeof(a));
	if (r)
		return r;
	if (info.xlated_prog_len / sizeof(struct bpf_insn) > MAXI || info.nr_func_info > MAXREC ||
	    info.nr_line_info > MAXREC)
		return -E2BIG;
	unsigned int n = info.xlated_prog_len, nf = info.nr_func_info, nl = info.nr_line_info;

	memset(&info, 0, sizeof(info));
	info.xlated_prog_len = n;
	info.xlated_prog_insns = (uintptr_t)pi->x;
	info.nr_func_info = nf;
	info.func_info_rec_size = sizeof(struct bpf_func_info);
	info.func_info = (uintptr_t)pi->f;
	info.nr_line_info = nl;
	info.line_info_rec_size = sizeof(struct bpf_line_info);
	info.line_info = (uintptr_t)pi->l;
	a.info.info_len = sizeof(info);
	r = sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &a, sizeof(a));
	if (r)
		return r;
	pi->n = n / sizeof(struct bpf_insn);
	pi->nf = nf;
	pi->nl = nl;
	return pi->n;
}

/* Load and return what the kernel kept; -errno if the load fails. */
static int load_x(const struct load *l, struct pinfo *pi)
{
	int fd = load(l), n;

	if (fd < 0)
		return fd;
	n = get_info(fd, pi);
	close(fd);
	return n;
}

/* The libbpf hook's kfunc facts (vmlinux kfuncs only). */
static int user_kfunc(void *ctx, epass_s32 btf_id, epass_s16 fd_idx, struct epass_sig *sig)
{
	const struct btf_type *t, *r;

	if (fd_idx || !vmlinux)
		return 1;
	t = btf__type_by_id(vmlinux, btf_id);
	if (!t || !btf_is_func(t))
		return 1;
	t = btf__type_by_id(vmlinux, t->type);
	if (!t || !btf_is_func_proto(t) || btf_vlen(t) > 5)
		return 1;
	sig->nargs = btf_vlen(t);
	sig->optional_from = btf_vlen(t);
	if (t->type == 0) {
		sig->ret = EPASS_RET_VOID;
	} else {
		r = btf__type_by_id(vmlinux, t->type);
		while (r && (btf_is_mod(r) || btf_is_typedef(r)))
			r = btf__type_by_id(vmlinux, r->type);
		sig->ret = r && btf_is_ptr(r) ? EPASS_RET_PTR : EPASS_RET_SCALAR;
	}
	sig->reserved = 0;
	return 0;
}

struct rec_key {
	unsigned int off, idx;
};

static int rec_cmp(const void *a, const void *b)
{
	const struct rec_key *x = a, *y = b;

	if (x->off != y->off)
		return x->off < y->off ? -1 : 1;
	return x->idx < y->idx ? -1 : x->idx > y->idx;
}

/* The libbpf hook's remap (epass_remap_recs): drop, sort, de-duplicate. */
static unsigned int remap(const void *recs, unsigned int cnt, unsigned int rs, const struct epass_output *o,
			  void *res)
{
	struct rec_key keys[MAXREC];
	unsigned int i, n = 0, m = 0, off;

	for (i = 0; i < cnt && i < MAXREC; i++) {
		memcpy(&off, (const char *)recs + i * rs, 4);
		if (off >= o->offsets_cnt || o->offsets[off] >= o->insn_cnt)
			continue;
		keys[n].off = o->offsets[off];
		keys[n].idx = i;
		n++;
	}
	qsort(keys, n, sizeof(*keys), rec_cmp);
	for (i = 0; i < n; i++) {
		char *dst = (char *)res + m * rs;

		if (i && keys[i].off == keys[i - 1].off)
			continue;
		memcpy(dst, (const char *)recs + keys[i].idx * rs, rs);
		memcpy(dst, &keys[i].off, 4);
		m++;
	}
	return m;
}

/* ePass in user space as the libbpf hook runs it: 0 and the output program
 * (records remapped), or the ABI code. */
static int user_epass(const struct prog *p, const char *gopt, const char *popt, struct prog *out,
		      struct bpf_insn *insns, struct bpf_func_info *f, struct bpf_line_info *l)
{
	unsigned int starts[MAXREC], ns = 0, i;
	struct epass_facts facts = {
		.prog_type = p->type ?: BPF_PROG_TYPE_SOCKET_FILTER,
		.flags = EPASS_FACTS_UNKNOWN_CALLS,
		.kfunc = user_kfunc,
	};
	struct epass_output o;
	int rc;

	for (i = 0; p->nfinfo > 1 && i < p->nfinfo && i < MAXREC; i++)
		starts[ns++] = p->finfo[i].insn_off;
	struct epass_input in = {
		.insns = (const struct epass_insn *)p->insns,
		.insn_cnt = p->cnt,
		.gopt = gopt,
		.gopt_len = gopt ? strlen(gopt) : 0,
		.popt = popt,
		.popt_len = popt ? strlen(popt) : 0,
		.flags = EPASS_IN_REQUESTED,
		.func_starts = ns ? starts : NULL,
		.func_cnt = ns,
	};
	rc = epass_compile(epass_default_host(), &facts, NULL, &in, &o);
	if (rc == 0 && o.insn_cnt <= MAXI) {
		*out = *p;
		memcpy(insns, o.insns, o.insn_cnt * sizeof(*insns));
		out->insns = insns;
		out->cnt = o.insn_cnt;
		out->finfo = f;
		out->nfinfo = remap(p->finfo, p->nfinfo, sizeof(*f), &o, f);
		out->linfo = l;
		out->nlinfo = remap(p->linfo, p->nlinfo, sizeof(*l), &o, l);
	} else if (rc == 0) {
		rc = -E2BIG;
	}
	epass_output_free(&o);
	return rc;
}

static int write_file(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY), r = 0;

	if (fd < 0)
		return -errno;
	if (write(fd, s, strlen(s)) < 0)
		r = -errno;
	close(fd);
	return r;
}

static void read_file_str(const char *path, char *buf, size_t n)
{
	int fd = open(path, O_RDONLY);
	ssize_t r = fd < 0 ? -1 : read(fd, buf, n - 1);

	buf[r > 0 ? r : 0] = 0;
	if (fd >= 0)
		close(fd);
}

static int set_policy(const char *s)
{
	return write_file(POLICY, s);
}

static int same(const struct pinfo *a, int na, const struct pinfo *b, int nb)
{
	return na > 0 && na == nb && !memcmp(a->x, b->x, na * sizeof(a->x[0])) && a->nf == b->nf &&
	       !memcmp(a->f, b->f, a->nf * sizeof(a->f[0])) && a->nl == b->nl &&
	       !memcmp(a->l, b->l, a->nl * sizeof(a->l[0]));
}

/* kernel(P, flags, gopt, popt) == verifier(user-space ePass(P)), the
 * records the kernel keeps included. Returns the kernel's func_info count. */
static int check_identical(const char *what, const struct prog *p, const char *gopt, const char *popt,
			   unsigned int flags)
{
	static struct pinfo ux, kx;
	static struct bpf_insn u[MAXI];
	static struct bpf_func_info uf[MAXREC];
	static struct bpf_line_info ul[MAXREC];
	struct prog up;
	int rc = user_epass(p, gopt, popt, &up, u, uf, ul);
	int kn = load_x(&(struct load){ p, gopt, popt, flags }, &kx);
	int xn = rc == 0 ? load_x(&(struct load){ &up }, &ux) : -1;

	CHECK(rc == 0, "%s: user-space ePass returned %d", what, rc);
	CHECK(kn > 0, "%s: kernel ePass load failed: %d", what, kn);
	CHECK(xn > 0, "%s: loading the user-space output failed: %d", what, xn);
	CHECK(same(&kx, kn, &ux, xn),
	      "%s: kernel (%d insns, %u func_info, %u line_info) and user space (%d, %u, %u) differ", what, kn,
	      kx.nf, kx.nl, xn, ux.nf, ux.nl);
	printf("%-28s %3u -> %3u insns, func_info %u -> %u, line_info %u -> %u, xlated %d (kernel) %d (user)\n",
	       what, p->cnt, rc == 0 ? up.cnt : 0, p->nfinfo, kx.nf, p->nlinfo, kx.nl, kn, xn);
	return kn > 0 ? (int)kx.nf : -1;
}

static void *read_blob(const char *path, unsigned int *len)
{
	FILE *f = fopen(path, "rb");
	static char buf[1 << 20];
	size_t n;

	if (!f)
		return NULL;
	n = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	*len = n;
	return buf;
}

/* BTF for p4..p6: an int, int f(int), and the functions and line strings. */
static struct btf *btf;
static int btf_fd = -1, s_file, s_line;
static int t_main, t_sub, t_cb, t_live, t_dead, t_gsub, t_gret, t_gdead;

static int make_btf(void)
{
	int t_int, t_proto, t_proto0;

	btf = btf__new_empty();
	if (!btf)
		return -ENOMEM;
	t_int = btf__add_int(btf, "int", 4, BTF_INT_SIGNED);
	t_proto = btf__add_func_proto(btf, t_int);
	btf__add_func_param(btf, "x", t_int);
	t_proto0 = btf__add_func_proto(btf, t_int);
	t_main = btf__add_func(btf, "main", BTF_FUNC_GLOBAL, t_proto);
	t_sub = btf__add_func(btf, "sub", BTF_FUNC_STATIC, t_proto);
	t_cb = btf__add_func(btf, "cb", BTF_FUNC_STATIC, t_proto);
	t_live = btf__add_func(btf, "live", BTF_FUNC_STATIC, t_proto);
	t_dead = btf__add_func(btf, "dead", BTF_FUNC_STATIC, t_proto);
	t_gsub = btf__add_func(btf, "gsub", BTF_FUNC_GLOBAL, t_proto);
	t_gret = btf__add_func(btf, "gret", BTF_FUNC_GLOBAL, t_proto0);
	t_gdead = btf__add_func(btf, "gdead", BTF_FUNC_GLOBAL, t_proto);
	s_file = btf__add_str(btf, "epass_selftest.c");
	s_line = btf__add_str(btf, "a line");
	if (t_gdead < 0 || s_line < 0 || btf__load_into_kernel(btf))
		return -EINVAL;
	btf_fd = btf__fd(btf);
	return 0;
}

#define LI(off, col) ((struct bpf_line_info){ (off), s_file, s_line, ((off) + 1) << 10 | (col) })

/*
 * Fields of later kernels' BPF_PROG_LOAD that 6.12 does not implement, at
 * the offsets ePass loaders use: each case's errno, with and without
 * BPF_F_EPASS. Prints one line per case; returns the errno of case k.
 */
static const struct {
	const char *name;
	unsigned int off, len, size;
} foreign_cases[] = {
	{ "none", 0, 0, 208 },
	{ "fd_array_cnt", 148, 4, 208 },
	{ "signature", 152, 8, 208 },
	{ "signature_size", 160, 4, 208 },
	{ "keyring_id", 164, 4, 208 },
	{ "past_hint_fields", 208, 8, 216 },
};

static int foreign_one(unsigned int k, unsigned int flags)
{
	unsigned char buf[256];
	union bpf_attr a;
	int r;

	fill(&a, &(struct load){ &(struct prog){ "p1", p1, N(p1) } });
	a.prog_flags = flags;
	memset(buf, 0, sizeof(buf));
	memcpy(buf, &a, offsetof(union bpf_attr, prog_token_fd) + sizeof(a.prog_token_fd));
	if (foreign_cases[k].len)
		buf[foreign_cases[k].off] = 1;
	r = sys_bpf(BPF_PROG_LOAD, buf, foreign_cases[k].size);
	if (r >= 0) {
		close(r);
		r = 0;
	}
	return r;
}

static int foreign(void)
{
	unsigned int k, f;

	for (k = 0; k < N(foreign_cases); k++)
		for (f = 0; f < 2; f++)
			printf("foreign %s %s %d\n", foreign_cases[k].name, f ? "epass" : "plain",
			       foreign_one(k, f ? BPF_F_EPASS : 0));
	return 0;
}

/* The ePass instruction count in a verifier log ("epass: 10 -> 8 instructions"). */
static int epass_count(const char *log)
{
	const char *p = strstr(log, "epass: ");
	int a, b;

	for (; p; p = strstr(p + 1, "epass: "))
		if (sscanf(p, "epass: %d -> %d instructions", &a, &b) == 2)
			return b;
	return -1;
}

#define FORCED "mode=optin,+const_prop"	/* a policy with a forced pass */
#define BPF_MAX_HINTS_SELFTEST (1U << 16)	/* the kernel's limit of hint_info records */

/*
 * errno of loading p with these hint_info fields (0 if it loads), as root or,
 * with a uid, as that user (a child without capabilities).
 */
static int load_hint_raw(const struct prog *p, uint64_t ptr, unsigned int cnt, unsigned int rs, unsigned int uid)
{
	int pfd[2], r = -ECHILD, st;
	union bpf_attr a;
	pid_t pid;

	fill(&a, &(struct load){ p });
	a.hint_info = ptr;
	a.hint_info_cnt = cnt;
	a.hint_info_rec_size = rs;
	if (!uid) {
		r = sys_bpf(BPF_PROG_LOAD, &a, sizeof(a));
		if (r >= 0)
			close(r);
		return r < 0 ? r : 0;
	}
	if (pipe(pfd))
		return -errno;
	pid = fork();
	if (pid == 0) {
		close(pfd[0]);
		r = -EPERM - 1000;
		if (!setgroups(0, NULL) && !setresgid(uid, uid, uid) && !setresuid(uid, uid, uid)) {
			r = sys_bpf(BPF_PROG_LOAD, &a, sizeof(a));
			if (r >= 0)
				r = 0;
		}
		_exit(write(pfd[1], &r, sizeof(r)) == sizeof(r) ? 0 : 2);
	}
	close(pfd[1]);
	if (pid < 0 || read(pfd[0], &r, sizeof(r)) != sizeof(r))
		r = -ECHILD;
	close(pfd[0]);
	if (pid > 0)
		waitpid(pid, &st, 0);
	return r;
}

#define HINT(k, off, reg, lo, hi)                                                          \
	((struct bpf_hint_info){ .insn_off = (off), .kind = (k), .loc_kind = BPF_HINT_LOC_REG, \
				 .loc = (reg), .umin = (lo), .umax = (hi), .smin = (lo), .smax = (hi) })
/* GENERALIZE to the full range: applies to any scalar (and changes nothing) */
#define GEN_ALL(off, reg)                                                                       \
	((struct bpf_hint_info){ .insn_off = (off), .kind = BPF_HINT_GENERALIZE,                \
				 .loc_kind = BPF_HINT_LOC_REG, .loc = (reg), .umax = UINT64_MAX,  \
				 .smin = INT64_MIN, .smax = INT64_MAX })

/* "hints: N records, A applied, I ignored" of a verifier log: N, or -1. */
static int hint_stats(const char *log, int *applied)
{
	const char *p = strstr(log, "hints: ");
	int n, a, i;

	if (!p || sscanf(p, "hints: %d records, %d applied, %d ignored", &n, &a, &i) != 3)
		return -1;
	if (applied)
		*applied = a;
	return n;
}

/* The ePass line about the hint_info records of a rewritten program. */
static int hint_fate(const char *log, int *gen, int *moved, int *dropped)
{
	const char *p = strstr(log, "epass: hint_info: ");
	int n;

	*gen = *moved = *dropped = -1;
	if (!p || sscanf(p, "epass: hint_info: %d records, %d GENERALIZE dropped, %d contracts moved "
			 "to the new function starts, %d dropped with their function",
			 &n, gen, moved, dropped) != 4)
		return -1;
	return n;
}

/* The first "hint_info[" message of a verifier log, or "". */
static const char *hint_msg(const char *log, char *buf, size_t n)
{
	const char *p = strstr(log, "hint_info[");

	snprintf(buf, n, "%.*s", p ? (int)strcspn(p, "\n") : 0, p ? p : "");
	return buf;
}

/*
 * Verifier hints (CONFIG_BPF_HINTS) and ePass. Records describe the program
 * as loaded: when ePass rewrites it, GENERALIZE records are dropped and a
 * contract moves to the new start of its function (and is dropped with a
 * function ePass leaves out); the verifier still checks every contract at
 * every call and exit. When ePass keeps the program, the records apply
 * unchanged. Records the verifier rejects are rejected as without ePass.
 */
static void hints(int map)
{
	static char log[1 << 16], log2[1 << 16], m1[256], m2[256];
	static struct pinfo x, y;
	struct bpf_hint_info gen9 = GEN_ALL(9, 0), gen3 = HINT(BPF_HINT_GENERALIZE, 3, 6, 0, 63);
	struct bpf_hint_info pre[] = { HINT(BPF_HINT_CONTRACT_PRE, 6, 1, 0, 63), gen3 };
	struct bpf_hint_info post[] = { HINT(BPF_HINT_CONTRACT_POST, 9, 0, 0, 63) };
	struct bpf_hint_info dead[] = { HINT(BPF_HINT_CONTRACT_PRE, 6, 1, 0, 63) };
	struct bpf_hint_info bad_ld[] = { HINT(BPF_HINT_CONTRACT_PRE, 6, 1, 0, 63), GEN_ALL(7, 2) };
	struct bpf_hint_info bad_off[] = { GEN_ALL(99, 0) };
	struct bpf_hint_info p8gen[] = { HINT(BPF_HINT_GENERALIZE, 3, 0, 0, 0) };
	struct bpf_func_info fh[] = { { 0, t_main }, { 6, t_gsub } };
	struct bpf_func_info fs[] = { { 0, t_main }, { 6, t_sub } };
	struct bpf_func_info fq[] = { { 0, t_main }, { 9, t_gret } };
	struct bpf_func_info fd[] = { { 0, t_main }, { 6, t_gdead } };
	struct prog P1 = { "p1", p1, N(p1) }, P8 = { "p8", p8, N(p8) };
	struct prog PH = { "ph", ph, N(ph), 0, 0, 0, btf_fd, fh, N(fh) };
	struct prog PS = { "ph static", ph, N(ph), 0, 0, 0, btf_fd, fs, N(fs) };
	struct prog PQ = { "pq", pq, N(pq), 0, 0, 0, btf_fd, fq, N(fq) };
	struct prog PD = { "pd", pd, N(pd), 0, 0, 0, btf_fd, fd, N(fd) };
	int r, n, a, g, mv, dr, k;

	/* The kernel takes hint_info. */
	r = load(&(struct load){ &P1, .log = log, .log_size = sizeof(log), .hints = &gen9, .nhints = 1 });
	CHECK(r >= 0 && hint_stats(log, NULL) == 1, "hint_info not taken (a kernel without CONFIG_BPF_HINTS?): %d\n%s",
	      r, log);
	if (r < 0)
		return;
	close(r);
	CHECK(map >= 0, "array map: %d", map);
	ph[6].imm = map;
	pq[4].imm = map;

	/* A GENERALIZE record of a rewritten program is dropped; nothing else
	 * changes (same instructions as ePass without the record). */
	r = load(&(struct load){ &P1, .flags = BPF_F_EPASS, .log = log, .log_size = sizeof(log), .hints = &gen9,
				 .nhints = 1 });
	n = hint_fate(log, &g, &mv, &dr);
	CHECK(r >= 0 && n == 1 && g == 1 && mv == 0 && dr == 0 && hint_stats(log, NULL) == -1,
	      "GENERALIZE with ePass: %d, fate %d %d %d %d\n%s", r, n, g, mv, dr, log);
	if (r >= 0) {
		n = get_info(r, &x);
		close(r);
		r = load_x(&(struct load){ &P1, .flags = BPF_F_EPASS }, &y);
		CHECK(same(&x, n, &y, r), "dropping the GENERALIZE record changed the program: %d and %d insns", n, r);
	}

	/* CONTRACT_PRE: needed, checked at the call, moved with its function.
	 * Without it gsub adds an unknown scalar to a map value pointer. */
	for (k = 0; k < 2; k++) {
		r = load(&(struct load){ &PH, .flags = k ? BPF_F_EPASS : 0, .log = log, .log_size = sizeof(log) });
		CHECK(r == -EINVAL && strstr(log, "unbounded min value"), "ph without a contract (ePass %d): %d\n%s",
		      k, r, log);
		if (r >= 0)
			close(r);
	}
	r = load(&(struct load){ &PH, .log = log, .log_size = sizeof(log), .hints = pre, .nhints = N(pre) });
	CHECK(r >= 0 && hint_stats(log, &a) == 2 && a == 2, "ph with CONTRACT_PRE: %d\n%s", r, log);
	if (r >= 0)
		close(r);
	r = load_x(&(struct load){ &PH, .flags = BPF_F_EPASS, .log = log, .log_size = sizeof(log), .hints = pre,
				   .nhints = N(pre) }, &x);
	n = hint_fate(log, &g, &mv, &dr);
	CHECK(r > 0 && n == 2 && g == 1 && mv == 1 && dr == 0 && hint_stats(log, &a) == 1 && a == 1,
	      "ph with CONTRACT_PRE and ePass: %d, fate %d %d %d %d\n%s", r, n, g, mv, dr, log);
	CHECK(r > 0 && x.nf == 2 && x.f[1].insn_off < 6 && x.f[1].type_id == (unsigned int)t_gsub,
	      "ph with ePass: gsub at %u (was 6), %u func_info", x.nf == 2 ? x.f[1].insn_off : 0, x.nf);
	printf("%-28s %3zu -> %3d insns, contract moved from 6 to %u\n", "ph CONTRACT_PRE", N(ph), r,
	       x.nf == 2 ? x.f[1].insn_off : 0);
	ph[1].imm = 70;		/* the call passes 73 */
	for (k = 0; k < 2; k++) {
		r = load(&(struct load){ &PH, .flags = k ? BPF_F_EPASS : 0, .log = log, .log_size = sizeof(log),
					 .hints = pre, .nhints = N(pre) });
		CHECK(r == -EACCES && strstr(log, "violates the contract"),
		      "ph violating CONTRACT_PRE (ePass %d): %d\n%s", k, r, log);
		if (r >= 0)
			close(r);
	}
	ph[1].imm = 4;

	/* CONTRACT_POST: checked at the exit, moved with its function. */
	for (k = 0; k < 2; k++) {
		r = load(&(struct load){ &PQ, .flags = k ? BPF_F_EPASS : 0, .log = log, .log_size = sizeof(log) });
		CHECK(r == -EINVAL && strstr(log, "unbounded min value"), "pq without a contract (ePass %d): %d\n%s",
		      k, r, log);
		if (r >= 0)
			close(r);
		r = load_x(&(struct load){ &PQ, .flags = k ? BPF_F_EPASS : 0, .log = log, .log_size = sizeof(log),
					   .hints = post, .nhints = N(post) }, &x);
		n = hint_fate(log, &g, &mv, &dr);
		CHECK(r > 0 && hint_stats(log, &a) == 1 && a == 1 &&
		      (k ? n == 1 && mv == 1 && x.f[1].insn_off < 9 : n == -1 && x.f[1].insn_off == 9),
		      "pq with CONTRACT_POST (ePass %d): %d, fate %d %d %d %d, gret at %u\n%s", k, r, n, g, mv, dr,
		      x.nf == 2 ? x.f[1].insn_off : 0, log);
	}
	pq[9].imm = 100;	/* gret returns 103 */
	for (k = 0; k < 2; k++) {
		r = load(&(struct load){ &PQ, .flags = k ? BPF_F_EPASS : 0, .log = log, .log_size = sizeof(log),
					 .hints = post, .nhints = N(post) });
		CHECK(r == -EACCES && strstr(log, "outside its contract"),
		      "pq violating CONTRACT_POST (ePass %d): %d\n%s", k, r, log);
		if (r >= 0)
			close(r);
	}
	pq[9].imm = 5;

	/* A contract on a function ePass leaves out goes with it. (The
	 * verifier also removes gdead, which it never reaches.) */
	r = load_x(&(struct load){ &PD, .log = log, .log_size = sizeof(log), .hints = dead, .nhints = N(dead) }, &x);
	CHECK(r > 0 && hint_stats(log, &a) == 1 && a == 0, "pd with a contract: %d\n%s", r, log);
	r = load_x(&(struct load){ &PD, .flags = BPF_F_EPASS, .log = log, .log_size = sizeof(log), .hints = dead,
				   .nhints = N(dead) }, &x);
	n = hint_fate(log, &g, &mv, &dr);
	CHECK(r > 0 && n == 1 && dr == 1 && mv == 0 && hint_stats(log, NULL) == -1 && x.nf == 1,
	      "pd with a contract and ePass: %d, fate %d %d %d %d, %u func_info\n%s", r, n, g, mv, dr, x.nf, log);

	/* Records the verifier rejects: rejected as without ePass, the
	 * original program kept. */
	{
		const struct {
			const char *what;
			const struct prog *p;
			const struct bpf_hint_info *h;
			unsigned int n, rs;
		} bad[] = {
			{ "contract on a static function", &PS, pre, 1, sizeof(struct bpf_hint_info) },
			{ "record inside an ld_imm64", &PH, bad_ld, N(bad_ld), sizeof(struct bpf_hint_info) },
			{ "insn_off past the program", &P1, bad_off, 1, sizeof(struct bpf_hint_info) },
		};

		for (k = 0; k < (int)N(bad); k++) {
			r = load(&(struct load){ bad[k].p, .log = log, .log_size = sizeof(log), .hints = bad[k].h,
						 .nhints = bad[k].n });
			n = load(&(struct load){ bad[k].p, .flags = BPF_F_EPASS, .log = log2, .log_size = sizeof(log2),
						 .hints = bad[k].h, .nhints = bad[k].n });
			hint_msg(log, m1, sizeof(m1));
			hint_msg(log2, m2, sizeof(m2));
			CHECK(r == -EINVAL && n == r && m1[0] && !strcmp(m1, m2) &&
			      strstr(log2, "epass: hint_info: records the verifier rejects"),
			      "%s: %d \"%s\" without ePass, %d \"%s\" with", bad[k].what, r, m1, n, m2);
			if (r >= 0)
				close(r);
			if (n >= 0)
				close(n);
		}
	}

	/* ePass keeps the original (fail-open): the records apply unchanged. */
	r = load(&(struct load){ &P8, .log = log, .log_size = sizeof(log), .hints = p8gen, .nhints = 1 });
	n = load(&(struct load){ &P8, "verbose=1", .log = log2, .log_size = sizeof(log2), .hints = p8gen,
				 .nhints = 1 });
	CHECK(r >= 0 && n >= 0 && hint_stats(log, &a) == 1 && a == 1 && hint_stats(log2, &g) == 1 && g == 1 &&
	      strstr(log2, "loading the original"), "fail-open with a GENERALIZE record: %d %d\n%s\n%s", r, n, log,
	      log2);
	if (r >= 0)
		close(r);
	if (n >= 0)
		close(n);

	/* The attribute layout: libbpf's bpf_prog_load() and raw attributes. */
	{
		LIBBPF_OPTS(bpf_prog_load_opts, o, .log_buf = log, .log_size = sizeof(log), .log_level = 4,
			    .hint_info = &gen9, .hint_info_cnt = 1, .hint_info_rec_size = sizeof(gen9));
		int fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, NULL, "GPL", p1, N(p1), &o);

		CHECK(fd >= 0 && hint_stats(log, &a) == 1 && a >= 1, "libbpf hint_info: %d\n%s", fd, log);
		if (fd >= 0)
			close(fd);
		o.hint_info_rec_size = 8;
		fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, NULL, "GPL", p1, N(p1), &o);
		CHECK(fd == -EINVAL, "libbpf hint_info_rec_size 8: %d", fd);
	}
	{
		union bpf_attr at;

		fill(&at, &(struct load){ &P1 });
		at.hint_info = (uintptr_t)&gen9;	/* no records: ignored */
		r = sys_bpf(BPF_PROG_LOAD, &at, sizeof(at));
		CHECK(r >= 0, "hint_info without hint_info_cnt: %d", r);
		if (r >= 0)
			close(r);
	}

	/* Under a policy with forced passes, records ePass cannot use reject
	 * the load before the verifier (no way past the forced passes), with
	 * the errno the verifier gives them without ePass. */
	{
		static unsigned char tail[48];
		const struct {
			const char *what;
			uint64_t ptr;
			unsigned int cnt, rs, uid;
		} g6[] = {
			{ "a fault", 0xdead0000ULL, 1, sizeof(gen9) },
			{ "a nonzero byte past the record", (uintptr_t)tail, 1, sizeof(tail) },
			{ "a malformed record", (uintptr_t)bad_off, 1, sizeof(gen9) },
			{ "no CAP_BPF", (uintptr_t)&gen9, 1, sizeof(gen9), 65534 },
			{ "too many records", (uintptr_t)&gen9, BPF_MAX_HINTS_SELFTEST + 1, sizeof(gen9) },
			{ "a bad record size", (uintptr_t)&gen9, 1, 8 },
		};

		char saved[16];

		memcpy(tail, &gen9, sizeof(gen9));
		tail[sizeof(gen9) + 3] = 1;
		/* the unprivileged case must reach the verifier and ePass */
		read_file_str(UNPRIV, saved, sizeof(saved));
		CHECK(write_file(UNPRIV, "0") == 0, "cannot allow unprivileged BPF (was %s)", saved);
		for (k = 0; k < (int)N(g6); k++) {
			r = load_hint_raw(&P1, g6[k].ptr, g6[k].cnt, g6[k].rs, g6[k].uid);
			CHECK(set_policy(FORCED) == 0, "set forced");
			n = load_hint_raw(&P1, g6[k].ptr, g6[k].cnt, g6[k].rs, g6[k].uid);
			set_policy("mode=optin");
			CHECK(r < 0 && n == r, "hint_info with %s: %d without ePass, %d under a forced policy", g6[k].what,
			      r, n);
		}
		saved[strcspn(saved, "\n")] = 0;
		write_file(UNPRIV, saved[0] ? saved : "2");
	}
	CHECK(set_policy(FORCED) == 0, "set forced");
	n = load(&(struct load){ &P1, .hints = &gen9, .nhints = 1, .log = log, .log_size = sizeof(log) });
	hint_fate(log, &g, &mv, &dr);
	CHECK(n >= 0 && g == 1, "forced policy, a GENERALIZE record: %d (dropped %d)", n, g);
	if (n >= 0)
		close(n);
	set_policy("mode=optin");
}

/*
 * func_info and line_info that ePass cannot use, under a policy with forced
 * passes: rejected before the verifier, with the verifier's errno (and, for
 * a nonzero byte past the kernel's record, the record size written back as
 * the verifier does), instead of loading the original program, which a
 * loader that changes the records between ePass's read and the verifier's
 * would get past the forced passes.
 */
static void forced_records(void)
{
	struct bpf_func_info f4[] = { { 0, t_main }, { 4, t_sub } }, fdup[] = { { 0, t_main }, { 0, t_sub } };
	struct bpf_line_info bad[] = { LI(0, 1), LI(4, 2), LI(3, 3) };
	struct prog P4 = { "p4", p4, N(p4), 0, 0, 0, btf_fd, f4, N(f4) };
	struct prog Pdup = { "p4 dup", p4, N(p4), 0, 0, 0, btf_fd, fdup, N(fdup) };
	struct prog Pbad = { "p4 bad", p4, N(p4), 0, 0, 0, btf_fd, f4, N(f4), bad, N(bad) };
	static uint32_t wide[2][3];
	int k, r[2], rs[2];

	wide[0][0] = 0, wide[0][1] = t_main, wide[0][2] = 7;	/* a nonzero byte past the record */
	wide[1][0] = 4, wide[1][1] = t_sub;
	for (k = 0; k < 2; k++) {
		union bpf_attr a;

		CHECK(set_policy(k ? FORCED : "mode=optin") == 0, "policy");
		fill(&a, &(struct load){ &P4 });
		a.func_info = (uintptr_t)wide;
		a.func_info_rec_size = sizeof(wide[0]);
		r[k] = sys_bpf(BPF_PROG_LOAD, &a, sizeof(a));
		rs[k] = a.func_info_rec_size;
		if (r[k] >= 0)
			close(r[k]);
	}
	CHECK(r[0] == -E2BIG && r[1] == r[0] && rs[0] == 8 && rs[1] == rs[0],
	      "func_info with a nonzero tail: %d (rec size %d) without ePass, %d (%d) under a forced policy", r[0], rs[0],
	      r[1], rs[1]);
	for (k = 0; k < 2; k++) {
		CHECK(set_policy(k ? FORCED : "mode=optin") == 0, "policy");
		r[k] = load(&(struct load){ &Pdup });
		rs[k] = load(&(struct load){ &Pbad });
	}
	CHECK(r[0] == -EINVAL && r[1] == r[0], "unsorted func_info: %d without ePass, %d under a forced policy", r[0], r[1]);
	CHECK(rs[0] == -EINVAL && rs[1] == rs[0], "unsorted line_info: %d without ePass, %d under a forced policy", rs[0],
	      rs[1]);
	set_policy("mode=optin");
}

/* func_info a second thread keeps flipping between well-formed and malformed */
static struct bpf_func_info race_f[2];
static volatile int race_stop;

static void *race_flip(void *arg)
{
	volatile __u32 *off = &race_f[1].insn_off;

	while (!race_stop) {
		*off = 0;	/* not after the first record: malformed */
		*off = 4;	/* sub */
	}
	return NULL;
}

/*
 * Under a policy with forced passes, load p4 n times while another thread
 * flips its func_info between well-formed and malformed. A load that
 * succeeds must carry ePass's output; one with the original program got past
 * the forced passes. Returns how many did.
 */
static int race(int n)
{
	static struct pinfo orig, comp, x;
	struct prog P = { "p4 race", p4, N(p4), 0, 0, 0, btf_fd, race_f, 2 };
	int ne = 0, no = 0, nrej = 0, nother = 0, i, r, ro, rc;
	pthread_t t;

	race_f[0] = (struct bpf_func_info){ 0, t_main };
	race_f[1] = (struct bpf_func_info){ 4, t_sub };
	set_policy("mode=optin");
	ro = load_x(&(struct load){ &P }, &orig);
	CHECK(set_policy(FORCED) == 0, "set forced");
	rc = load_x(&(struct load){ &P }, &comp);
	CHECK(ro > 0 && rc > 0 && !same(&orig, ro, &comp, rc), "race: original %d, forced ePass %d instructions", ro, rc);
	race_stop = 0;
	if (pthread_create(&t, NULL, race_flip, NULL)) {
		CHECK(0, "race: no thread");
		set_policy("mode=optin");
		return -1;
	}
	for (i = 0; i < n; i++) {
		r = load_x(&(struct load){ &P }, &x);
		if (r > 0 && same(&x, r, &comp, rc))
			ne++;
		else if (r > 0 && same(&x, r, &orig, ro))
			no++;
		else if (r == -EINVAL)
			nrej++;
		else
			nother++;
	}
	race_stop = 1;
	pthread_join(t, NULL);
	set_policy("mode=optin");
	printf("race: %d loads under a forced policy: %d with ePass's output, %d with the original program, "
	       "%d rejected (-EINVAL), %d other\n", n, ne, no, nrej, nother);
	CHECK(no == 0 && nother == 0, "race: %d of %d loads got the original program past the forced pass (%d other)", no,
	      n, nother);
	return no;
}

/* As an unprivileged user: global options yes, pass options no. */
static void unprivileged(int user_cnt)
{
	char saved[16], log[1 << 14];
	int pfd[2], st, counts[2] = { 0, 0 };
	pid_t pid;

	read_file_str(UNPRIV, saved, sizeof(saved));
	CHECK(write_file(UNPRIV, "0") == 0, "cannot allow unprivileged BPF (was %s)", saved);
	if (pipe(pfd))
		return;
	pid = fork();
	if (pid == 0) {
		close(pfd[0]);
		failures = passes = 0;
		if (setgroups(0, NULL) || setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) {
			failures++;
		} else {
			struct prog p = { "p1", p1, N(p1) };
			int r = load(&(struct load){ &p, "verbose=2", NULL, BPF_F_EPASS, log, sizeof(log) });

			CHECK(r >= 0 && epass_count(log) == user_cnt,
			      "unprivileged ePass load: %d, %d instructions (user space %d)\n%s", r,
			      epass_count(log), user_cnt, log);
			if (r >= 0)
				close(r);
			r = load(&(struct load){ &p, NULL, "dce" });
			CHECK(r == -EPERM, "unprivileged pass options: %d", r);
			r = load(&(struct load){ &p, "frobnicate" });
			CHECK(r == -EINVAL, "unprivileged bad gopt: %d", r);
			/* verifier hints need CAP_BPF, with or without ePass */
			struct bpf_hint_info h = GEN_ALL(9, 0);

			r = load(&(struct load){ &p, .hints = &h, .nhints = 1 });
			CHECK(r == -EPERM, "unprivileged hint_info: %d", r);
			r = load(&(struct load){ &p, .flags = BPF_F_EPASS, .hints = &h, .nhints = 1 });
			CHECK(r == -EPERM, "unprivileged hint_info with ePass: %d", r);
		}
		counts[0] = passes;
		counts[1] = failures;
		if (write(pfd[1], counts, sizeof(counts)) != sizeof(counts))
			_exit(2);
		_exit(0);
	}
	close(pfd[1]);
	if (pid > 0 && read(pfd[0], counts, sizeof(counts)) == sizeof(counts)) {
		passes += counts[0];
		failures += counts[1];
	} else {
		CHECK(0, "unprivileged child did not report");
	}
	close(pfd[0]);
	if (pid > 0)
		waitpid(pid, &st, 0);
	saved[strcspn(saved, "\n")] = 0;
	write_file(UNPRIV, saved[0] ? saved : "2");
}

/*
 * epass_selftest stress <dump files...>: run in-kernel ePass on real
 * programs (one u64 per line). The verifier may reject them (their map fds
 * are stale); this checks that ePass itself completes on every one: its log
 * reports a result, and the kernel stays healthy (check dmesg).
 */
static int stress(int argc, char **argv)
{
	static struct bpf_insn p[1 << 17];
	static char log[1 << 20];
	int i, ran = 0, compiled = 0, open_fail = 0, other = 0;

	for (i = 0; i < argc; i++) {
		FILE *f = fopen(argv[i], "r");
		unsigned long long raw;
		unsigned int n = 0;
		char line[64];

		if (!f)
			continue;
		while (n < (1 << 17) && fgets(line, sizeof(line), f) && line[0] != '\n')
			if (sscanf(line, "%llu", &raw) == 1)
				memcpy(&p[n++], &raw, sizeof(raw));
		fclose(f);
		if (!n)
			continue;
		union bpf_attr a;

		memset(&a, 0, sizeof(a));
		a.prog_type = BPF_PROG_TYPE_RAW_TRACEPOINT;
		a.insns = (uintptr_t)p;
		a.insn_cnt = n;
		a.license = (uintptr_t)"GPL";
		a.prog_flags = BPF_F_EPASS;
		a.epass_gopt = (uintptr_t)"verbose=2";
		a.epass_gopt_len = 9;
		a.log_buf = (uintptr_t)log;
		a.log_size = sizeof(log);
		a.log_level = 1;
		log[0] = 0;
		int fd = sys_bpf(BPF_PROG_LOAD, &a, sizeof(a));

		if (fd >= 0)
			close(fd);
		ran++;
		if (strstr(log, "instructions (isa"))
			compiled++;
		else if (strstr(log, "loading the original"))
			open_fail++;
		else
			other++;
	}
	printf("stress: %d programs, %d compiled by ePass, %d failed open, %d other\n", ran, compiled,
	       open_fail, other);
	return 0;
}

/*
 * epass_selftest interrupt: a long compilation yields and stops on a fatal
 * signal. Times one in-kernel ePass load of a large program, then kills
 * loaders half way through such loads and reports how long each took to
 * die (much less than a compilation: the compile was interrupted).
 */
static int interrupt(void)
{
	static struct bpf_insn big[65000];
	struct timespec t0, t1;
	unsigned int n = 0, k;
	double compile_ms, worst = 0;
	int r, i;

	/* straight-line code on values the compiler cannot fold: the verifier
	 * is quick, the compilation is not */
	big[n++] = I(0x85, 0, 0, 0, 7);
	big[n++] = I(0xbf, 6, 0, 0, 0);
	big[n++] = I(0xbf, 7, 0, 0, 0);
	while (n + 4 < N(big)) {
		k = n;
		big[n++] = I(0x0f, 6, 7, 0, 0);          /* r6 += r7 */
		big[n++] = I(0xaf, 7, 6, 0, 0);          /* r7 ^= r6 */
		big[n++] = I(0x07, 6, 0, 0, k & 0xfff);  /* r6 += k */
	}
	big[n++] = I(0xbf, 0, 6, 0, 0);
	big[n++] = I(0x95, 0, 0, 0, 0);
	struct prog P = { "big", big, n };
	double plain_ms;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	r = load(&(struct load){ &P });
	clock_gettime(CLOCK_MONOTONIC, &t1);
	plain_ms = (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
	if (r >= 0)
		close(r);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	r = load(&(struct load){ &P, .flags = BPF_F_EPASS });
	clock_gettime(CLOCK_MONOTONIC, &t1);
	compile_ms = (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6 - plain_ms;
	printf("interrupt: %u instructions, a load without ePass %.1f ms, ePass adds %.1f ms (%d)\n", n,
	       plain_ms, compile_ms, r);
	CHECK(r >= 0 && compile_ms > 4 * plain_ms, "the compilation does not dominate: %d", r);
	if (r >= 0)
		close(r);
	for (i = 0; i < 10; i++) {
		pid_t pid = fork();
		int st;

		if (pid == 0) {
			for (;;) {
				r = load(&(struct load){ &P, .flags = BPF_F_EPASS });
				if (r >= 0)
					close(r);
			}
		}
		/* the loader spends most of its time compiling */
		usleep((useconds_t)((plain_ms + compile_ms) * 1000 * (2 + i / 10.0)));
		clock_gettime(CLOCK_MONOTONIC, &t0);
		kill(pid, SIGKILL);
		waitpid(pid, &st, 0);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		double ms = (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
		if (ms > worst)
			worst = ms;
		CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "loader %d not killed: %x", i, st);
	}
	printf("interrupt: 10 loaders killed, the slowest died %.2f ms after SIGKILL\n", worst);
	CHECK(worst < compile_ms, "a killed loader took %.2f ms to die (a compile takes %.1f ms)", worst, compile_ms);
	printf("%d passed, %d failed\n", passes, failures);
	return failures ? 1 : 0;
}

static int quiet(enum libbpf_print_level l, const char *f, va_list a)
{
	return 0;
}

int main(int argc, char **argv)
{
	static char log[1 << 16], log2[1 << 16];
	static struct pinfo x, y;
	static struct bpf_insn u[MAXI];
	static struct bpf_func_info uf[MAXREC];
	static struct bpf_line_info ul[MAXREC];
	char path[512], saved[4096];
	unsigned int blob_len = 0, k;
	struct prog P1 = { "p1", p1, N(p1) }, P2 = { "p2", p2, N(p2) }, P3 = { "p3", p3, N(p3) }, up;
	void *blob;
	int r, n, m, user_cnt;

	libbpf_set_print(quiet);
	if (argc > 1 && !strcmp(argv[1], "stress"))
		return stress(argc - 2, argv + 2);
	if (argc > 1 && !strcmp(argv[1], "foreign"))
		return foreign();
	if (argc > 1 && !strcmp(argv[1], "interrupt"))
		return interrupt();
	if (argc > 1 && !strcmp(argv[1], "race")) {
		CHECK(make_btf() == 0, "cannot load the test BTF");
		race(argc > 2 ? atoi(argv[2]) : 20000);
		printf("%d passed, %d failed\n", passes, failures);
		return failures ? 1 : 0;
	}
	snprintf(path, sizeof(path), "%s/p1.blob", argc > 1 ? argv[1] : ".");
	blob = read_blob(path, &blob_len);
	read_file_str(POLICY, saved, sizeof(saved));
	printf("policy: \"%s\"\n", saved);
	set_policy("mode=optin");
	vmlinux = btf__load_vmlinux_btf();
	CHECK(make_btf() == 0, "cannot load the test BTF");

	/* Untouched unless requested. */
	n = load_x(&(struct load){ &P1 }, &x);
	m = load_x(&(struct load){ &P1, .flags = BPF_F_EPASS }, &y);
	CHECK(n > 0 && m > 0, "baseline loads: %d %d", n, m);
	CHECK(!same(&x, n, &y, m), "ePass changed nothing on p1");

	/* Kernel == user space. */
	check_identical("p1 flag", &P1, NULL, NULL, BPF_F_EPASS);
	check_identical("p1 gopt", &P1, "verbose=2", NULL, 0);
	check_identical("p1 popt", &P1, NULL, "!const_prop", BPF_F_EPASS);
	check_identical("p1 isa", &P1, "isa=v1,ra_colors=4", NULL, BPF_F_EPASS);
	check_identical("p2 loop", &P2, NULL, NULL, BPF_F_EPASS);

	/* Subprograms and callbacks are compiled, func_info and line_info remapped. */
	check_identical("p3 bpf-to-bpf", &P3, NULL, NULL, BPF_F_EPASS);
	r = load(&(struct load){ &P3, "verbose=2", .log = log, .log_size = sizeof(log) });
	CHECK(r >= 0 && epass_count(log) > 0, "p3 not compiled: %d, log: %s", r, log);
	if (r >= 0)
		close(r);
	if (btf_fd > 0) {
		struct bpf_func_info f4[] = { { 0, t_main }, { 4, t_sub } };
		struct bpf_line_info l4[] = { LI(0, 1), LI(1, 2), LI(3, 3), LI(4, 4), LI(6, 5) };
		struct bpf_func_info f5[] = { { 0, t_main }, { 7, t_cb } };
		struct bpf_line_info l5[] = { LI(0, 1), LI(3, 2), LI(5, 3), LI(7, 4), LI(9, 5), LI(12, 6) };
		struct bpf_func_info f6[] = { { 0, t_main }, { 5, t_live }, { 9, t_dead } };
		struct bpf_line_info l6[] = { LI(0, 1), LI(2, 2), LI(3, 3), LI(5, 4), LI(7, 5), LI(9, 6), LI(10, 7) };
		struct bpf_line_info bad[] = { LI(0, 1), LI(4, 2), LI(3, 3) };
		struct prog P4 = { "p4", p4, N(p4), 0, 0, 0, btf_fd, f4, N(f4), l4, N(l4) };
		struct prog P5 = { "p5", p5, N(p5), 0, 0, 0, btf_fd, f5, N(f5), l5, N(l5) };
		struct prog P6 = { "p6", p6, N(p6), 0, 0, 0, btf_fd, f6, N(f6), l6, N(l6) };
		struct prog Pbad = { "bad", p4, N(p4), 0, 0, 0, btf_fd, f4, N(f4), bad, N(bad) };

		check_identical("p4 bpf-to-bpf, BTF", &P4, NULL, NULL, BPF_F_EPASS);
		check_identical("p5 callback, BTF", &P5, NULL, NULL, BPF_F_EPASS);
		r = check_identical("p6 left-out function", &P6, NULL, NULL, BPF_F_EPASS);
		CHECK(r == 2, "p6: the kernel kept %d func_info records, not 2", r);
		n = user_epass(&P6, NULL, NULL, &up, u, uf, ul);
		CHECK(n == 0 && up.nfinfo == 2 && up.nlinfo < N(l6), "p6: user space kept %u func_info, %u line_info",
		      up.nfinfo, up.nlinfo);
		/* Malformed records are the verifier's to report, as without ePass. */
		r = load(&(struct load){ &Pbad, .log = log, .log_size = sizeof(log) });
		n = load(&(struct load){ &Pbad, .flags = BPF_F_EPASS, .log = log2, .log_size = sizeof(log2) });
		CHECK(r == -EINVAL && n == r && !strcmp(log, log2),
		      "unsorted line_info: %d without ePass, %d with\n%s\n%s", r, n, log, log2);
	}

	/* Calls that return nothing, before a shared exit (void LSM hook). */
	{
		int map = bpf_map_create(BPF_MAP_TYPE_PROG_ARRAY, NULL, 4, 4, 1, NULL);
		int hook = vmlinux ? btf__find_by_name_kind(vmlinux, "bpf_lsm_task_free", BTF_KIND_FUNC) : -1;
		int lock = vmlinux ? btf__find_by_name_kind(vmlinux, "bpf_rcu_read_lock", BTF_KIND_FUNC) : -1;
		int unlock = vmlinux ? btf__find_by_name_kind(vmlinux, "bpf_rcu_read_unlock", BTF_KIND_FUNC) : -1;
		struct prog P7 = { "p7", p7, N(p7), BPF_PROG_TYPE_LSM, BPF_LSM_MAC, hook };

		CHECK(map >= 0 && hook > 0 && lock > 0 && unlock > 0, "void calls: map %d, ids %d %d %d", map,
		      hook, lock, unlock);
		p7[6].imm = map;
		p7[10].imm = lock;
		p7[11].imm = unlock;
		r = load(&(struct load){ &P7, .log = log, .log_size = sizeof(log) });
		CHECK(r >= 0, "p7 without ePass: %d\n%s", r, log);
		if (r >= 0)
			close(r);
		check_identical("p7 void helper and kfuncs", &P7, NULL, NULL, BPF_F_EPASS);
		if (map >= 0)
			close(map);
	}

	/* Verifier hints on programs ePass rewrites or keeps. */
	if (btf_fd > 0) {
		int map = bpf_map_create(BPF_MAP_TYPE_ARRAY, NULL, 4, 64, 1, NULL);

		hints(map);
		if (map >= 0)
			close(map);
		/* A forced pass fails closed on records ePass cannot use. */
		forced_records();
		race(2000);
	}

	/* The attribute layout of the loader is the kernel's. */
	{
		LIBBPF_OPTS(bpf_prog_load_opts, o, .log_buf = log, .log_size = sizeof(log), .log_level = 1,
			    .epass_gopt = "verbose=2");
		int fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, NULL, "GPL", p1, N(p1), &o);

		CHECK(fd >= 0 && strstr(log, "epass: "), "libbpf epass_gopt: %d\n%s", fd, log);
		n = fd >= 0 ? get_info(fd, &x) : -1;
		m = load_x(&(struct load){ &P1, "verbose=2" }, &y);
		CHECK(same(&x, n, &y, m), "libbpf and raw attributes: %d and %d instructions", n, m);
		if (fd >= 0)
			close(fd);
		o.epass_gopt = "frobnicate";
		fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, NULL, "GPL", p1, N(p1), &o);
		CHECK(fd == -EINVAL && strstr(log, "gopt"), "libbpf bad epass_gopt: %d\n%s", fd, log);
		o.epass_gopt = NULL;
		o.epass_popt = "nosuchpass";
		fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, NULL, "GPL", p1, N(p1), &o);
		CHECK(fd == -EINVAL, "libbpf bad epass_popt: %d", fd);
	}

	/* Fields of later kernels: rejected as by Linux 6.12 (see foreign). */
	for (k = 0; k < N(foreign_cases); k++) {
		int want = k == 0 ? 0 : k == 1 ? -EINVAL : -E2BIG;

		r = foreign_one(k, 0);
		n = foreign_one(k, BPF_F_EPASS);
		CHECK(r == want && n == want, "%s: %d, with BPF_F_EPASS %d, expected %d", foreign_cases[k].name, r, n,
		      want);
	}

	/* No ePass IR: no program without instructions, no IR field. */
	r = load(&(struct load){ &(struct prog){ "empty", p1, 0 } });
	n = load(&(struct load){ &(struct prog){ "empty", p1, 0 }, "verbose=2", .flags = BPF_F_EPASS });
	CHECK(r == -E2BIG && n == -E2BIG, "no instructions: %d, with ePass %d", r, n);
	if (blob) {
		/* the earlier layout: IR blob at 184, its length at 200 (now
		 * epass_gopt_len/epass_popt_len and hint_info_cnt) */
		unsigned char buf[256];
		union bpf_attr a;
		uint64_t ptr = (uintptr_t)blob;

		fill(&a, &(struct load){ &(struct prog){ "ir", NULL, 0 } });
		memset(buf, 0, sizeof(buf));
		memcpy(buf, &a, offsetof(union bpf_attr, prog_token_fd) + 4);
		memcpy(buf + 184, &ptr, 8);
		memcpy(buf + 200, &blob_len, 4);
		r = sys_bpf(BPF_PROG_LOAD, buf, 204);
		CHECK(r == -E2BIG, "IR in the earlier layout: %d", r);
		r = load(&(struct load){ &(struct prog){ "ir-as-insns", blob, blob_len / 8 }, .flags = BPF_F_EPASS });
		CHECK(r < 0, "an IR blob loaded as instructions");
		if (r >= 0)
			close(r);
	} else {
		CHECK(0, "no %s", path);
	}

	/* The ePass log leads the verifier log. */
	r = load(&(struct load){ &P1, "verbose=2", .log = log, .log_size = sizeof(log) });
	CHECK(r >= 0 && strstr(log, "epass: "), "no ePass lines in the verifier log: %d\n%s", r, log);
	if (r >= 0)
		close(r);

	/* Option errors reject, with the reason in the log. */
	r = load(&(struct load){ &P1, "frobnicate", .log = log, .log_size = sizeof(log) });
	CHECK(r == -EINVAL && strstr(log, "gopt"), "bad gopt: %d, log: %s", r, log);
	r = load(&(struct load){ &P1, NULL, "nosuchpass" });
	CHECK(r == -EINVAL, "bad popt: %d", r);

	/* An unsupported input fails open: the original loads, the log says why. */
	r = load(&(struct load){ &(struct prog){ "p8", p8, N(p8) }, "verbose=1", .log = log,
				 .log_size = sizeof(log) });
	CHECK(r >= 0 && strstr(log, "loading the original"), "fail-open: %d, log: %s", r, log);
	if (r >= 0)
		close(r);

	/* Policy: off. */
	n = load_x(&(struct load){ &P1 }, &x);
	CHECK(set_policy("mode=off") == 0, "set mode=off");
	m = load_x(&(struct load){ &P1, .flags = BPF_F_EPASS }, &y);
	CHECK(same(&x, n, &y, m), "mode=off still rewrote the program");

	/* Policy: always (no request needed), forced passes. */
	CHECK(set_policy("mode=always") == 0, "set mode=always");
	check_identical("always", &P1, NULL, NULL, 0);
	CHECK(set_policy("mode=optin,+const_prop") == 0, "set forced");
	check_identical("forced", &P1, NULL, NULL, 0);
	r = load(&(struct load){ &P1, NULL, "!const_prop" });
	CHECK(r == -EPERM, "loader disabling a forced pass: %d", r);

	/* Policy: denied passes, no loader popt. */
	CHECK(set_policy("-const_prop") == 0, "set denied");
	r = load(&(struct load){ &P1, NULL, "const_prop" });
	CHECK(r == -EPERM, "loader enabling a denied pass: %d", r);
	CHECK(set_policy("user_popt=0") == 0, "set user_popt=0");
	r = load(&(struct load){ &P1, NULL, "dce" });
	CHECK(r == -EPERM, "popt with user_popt=0: %d", r);

	/* Invalid policies are refused and leave the policy unchanged; the
	 * kernel takes no IR, so its policy has no IR switch. */
	CHECK(set_policy("mode=optin") == 0, "reset");
	CHECK(set_policy("mode=sometimes") == -EINVAL, "invalid policy accepted");
	CHECK(set_policy("+nosuchpass") == -EINVAL, "unknown pass accepted");
	CHECK(set_policy("ir=1") == -EINVAL, "policy ir=1 accepted");
	CHECK(set_policy("ir=0") == -EINVAL, "policy ir=0 accepted");
	CHECK(set_policy("mode=always, ir = 1 ,+const_prop") == -EINVAL, "policy with ir accepted");
	read_file_str(POLICY, path, sizeof(path));
	CHECK(!strncmp(path, "mode=optin", 10), "policy changed to \"%s\"", path);

	/* An unprivileged loader: global options only. */
	user_cnt = user_epass(&P1, "verbose=2", NULL, &up, u, uf, ul) == 0 ? (int)up.cnt : -1;
	unprivileged(user_cnt);

	set_policy(saved[0] ? saved : "mode=optin");
	printf("%d passed, %d failed\n", passes, failures);
	return failures ? 1 : 0;
}
