// SPDX-License-Identifier: GPL-2.0
/* Backend N: kernel-native BPF data structures.   Linux 6.12 version
 *   linked list  : bpf_list_head / bpf_list_node, bpf_obj_new, bpf_spin_lock
 *   "BST"        : bpf_rb_root / bpf_rb_node  (a balanced red-black tree, not an unbalanced BST)
 *   hash table   : BPF_MAP_TYPE_HASH (64K entries, preallocated)
 * Same program names and ctx as bench.bpf.c so the same driver runs it.
 * 6.12 has NO bpf_rbtree_root/left/right (added after 6.12), only bpf_rbtree_{add,first,remove}:
 * a keyed rbtree lookup and delete-by-key cannot be written.  p_bst_find / p_bst_del are therefore absent in
 * this object; instead p_bst_first (n leftmost descents under the lock; NOT a keyed lookup) and
 * p_bst_delmin (n x first+remove+drop, sorted-order delete; NOT delete-by-key) are provided.
 * Also: bpf_list_push_front/back, bpf_rbtree_add, bpf_obj_new and bpf_obj_drop are the _impl kfuncs behind the
 * macros of the 6.12 selftests copy of bpf_experimental.h. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"   /* the 6.12 selftests copy: $EVAL_KSRC/linux-6.12.120/tools/testing/selftests/bpf */
#include "common.h"

char _license[] SEC("license") = "GPL";

#undef container_of
#define container_of(ptr, type, member) \
	({ void *__mptr = (void *)(ptr); ((type *)(__mptr - __builtin_offsetof(type, member))); })
#define private(name) SEC(".data." #name) __hidden __attribute__((aligned(8)))

__u32 keys[NKEYS] SEC(".bss.keys");
__u32 zero;

#define AIDX(i) ({ __u32 __i = (__u32)(i); barrier_var(__i); __i & (NKEYS - 1); })
#define KEY(i)        ((__u64)keys[AIDX(i)])
#define KEY_LOOKUP(i) KEY((i) * 40503u)
#define KEY_DELETE(i) KEY((i) * 40503u + 12345u)

struct kl_node {
	struct bpf_list_node n;
	__u64 key;
	__u64 val;
};

struct kt_node {
	struct bpf_rb_node n;
	__u64 key;
	__u64 val;
};

private(L) struct bpf_spin_lock llock;
private(L) struct bpf_list_head lhead __contains(kl_node, n);
private(T) struct bpf_spin_lock tlock;
private(T) struct bpf_rb_root troot __contains(kt_node, n);

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, NKEYS);
	__type(key, __u64);
	__type(value, __u64);
} htab SEC(".maps");

static bool less(struct bpf_rb_node *a, const struct bpf_rb_node *b)
{
	return container_of(a, struct kt_node, n)->key < container_of(b, struct kt_node, n)->key;
}

SEC("syscall")
int p_reset(struct bench_ctx *c)
{
	/* drain whatever is left (normally nothing: every phase deletes what it inserted) */
	struct bpf_list_node *ln;
	struct bpf_rb_node *rn;
	struct kl_node *l;
	struct kt_node *t;
	__u32 i;

	for (i = zero; i < NKEYS && can_loop; i++) {
		bpf_spin_lock(&llock);
		ln = bpf_list_pop_front(&lhead);
		bpf_spin_unlock(&llock);
		if (!ln)
			break;
		l = container_of(ln, struct kl_node, n);
		bpf_obj_drop(l);
	}
	for (i = zero; i < NKEYS && can_loop; i++) {
		bpf_spin_lock(&tlock);
		rn = bpf_rbtree_first(&troot);
		if (rn)
			rn = bpf_rbtree_remove(&troot, rn);
		bpf_spin_unlock(&tlock);
		if (!rn)
			break;
		t = container_of(rn, struct kt_node, n);
		bpf_obj_drop(t);
	}
	return 0;
}

/* arg == 2: n alloc/free pairs (the only allocator pattern expressible with owning references) */
SEC("syscall")
int p_alloc(struct bench_ctx *c)
{
	__u64 n = c->n, t0, err = 0;
	__u32 i;

	if (c->arg != 2)
		return 0;
	t0 = bpf_ktime_get_ns();
	for (i = zero; i < n && can_loop; i++) {
		struct kl_node *l = bpf_obj_new(struct kl_node);

		if (!l) {
			err++;
			continue;
		}
		bpf_obj_drop(l);
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->err = err;
	return 0;
}

SEC("syscall")
int p_list_ins(struct bench_ctx *c)
{
	__u64 n = c->n, t0, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	for (i = zero; i < n && can_loop; i++) {
		__u64 k = KEY(i);
		struct kl_node *l = bpf_obj_new(struct kl_node);

		if (!l) {
			err++;
			continue;
		}
		l->key = k;
		l->val = k * 3;
		bpf_spin_lock(&llock);
		bpf_list_push_front(&lhead, &l->n);
		bpf_spin_unlock(&llock);
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->err = err;
	return 0;
}

/* The API has no "next" accessor, so a traversal rotates the list: pop_front + push_back
 * for every node while holding the lock (order is preserved after a full rotation). */
SEC("syscall")
int p_list_find(struct bench_ctx *c)
{
	__u64 reps = c->reps, t0, sum = 0, visited = 0, err = 0;
	__u64 key = KEY(c->arg);
	__u32 r, k;

	t0 = bpf_ktime_get_ns();
	for (r = zero; r < reps && can_loop; r++) {
		__s64 found = -1;

		bpf_spin_lock(&llock);
		for (k = zero; k < NKEYS && can_loop; k++) {
			struct bpf_list_node *ln = bpf_list_pop_front(&lhead);
			struct kl_node *l;

			if (!ln)
				break;
			l = container_of(ln, struct kl_node, n);
			visited++;
			if (l->key == key)
				found = l->val;
			bpf_list_push_back(&lhead, &l->n);
		}
		bpf_spin_unlock(&llock);
		if (found < 0)
			err++;
		else
			sum += found;
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->sum = sum;
	c->aux = visited;
	c->err = err;
	return 0;
}

SEC("syscall")
int p_list_del(struct bench_ctx *c)
{
	__u64 n = c->n, t0, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	for (i = zero; i < n && can_loop; i++) {
		struct bpf_list_node *ln;

		bpf_spin_lock(&llock);
		ln = bpf_list_pop_front(&lhead);
		bpf_spin_unlock(&llock);
		if (!ln) {
			err++;
			continue;
		}
		bpf_obj_drop(container_of(ln, struct kl_node, n));
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->err = err;
	return 0;
}

SEC("syscall")
int p_bst_ins(struct bench_ctx *c)
{
	__u64 n = c->n, t0, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	for (i = zero; i < n && can_loop; i++) {
		__u64 k = KEY(i);
		struct kt_node *t = bpf_obj_new(struct kt_node);

		if (!t) {
			err++;
			continue;
		}
		t->key = k;
		t->val = k * 3;
		bpf_spin_lock(&tlock);
		bpf_rbtree_add(&troot, &t->n, less);
		bpf_spin_unlock(&tlock);
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->err = err;
	return 0;
}

/* NOT a lookup: n leftmost-path descents (bpf_rbtree_first) under the lock, summing the minimum key */
SEC("syscall")
int p_bst_first(struct bench_ctx *c)
{
	__u64 n = c->n, t0, err = 0, sum = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	for (i = zero; i < n && can_loop; i++) {
		struct bpf_rb_node *rn;

		bpf_spin_lock(&tlock);
		rn = bpf_rbtree_first(&troot);
		if (rn)
			sum += container_of(rn, struct kt_node, n)->key;
		else
			err++;
		bpf_spin_unlock(&tlock);
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->err = err;
	c->sum = sum;
	return 0;
}

/* NOT delete-by-key: n x (first + remove + drop), i.e. the tree is emptied in key order */
SEC("syscall")
int p_bst_delmin(struct bench_ctx *c)
{
	__u64 n = c->n, t0, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	for (i = zero; i < n && can_loop; i++) {
		struct bpf_rb_node *rn, *rm = NULL;

		bpf_spin_lock(&tlock);
		rn = bpf_rbtree_first(&troot);
		if (rn)
			rm = bpf_rbtree_remove(&troot, rn);
		bpf_spin_unlock(&tlock);
		if (!rm)
			err++;
		else
			bpf_obj_drop(container_of(rm, struct kt_node, n));
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->err = err;
	return 0;
}

SEC("syscall")
int p_ht_ins(struct bench_ctx *c)
{
	__u64 n = c->n, t0, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	for (i = zero; i < n && can_loop; i++) {
		__u64 k = KEY(i), v = k * 3;

		err += bpf_map_update_elem(&htab, &k, &v, BPF_ANY) != 0;
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->err = err;
	return 0;
}

SEC("syscall")
int p_ht_find(struct bench_ctx *c)
{
	__u64 n = c->n, t0, err = 0, sum = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	for (i = zero; i < n && can_loop; i++) {
		__u64 k = KEY_LOOKUP(i);
		__u64 *v = bpf_map_lookup_elem(&htab, &k);

		if (v)
			sum += *v;
		else
			err++;
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->err = err;
	c->sum = sum;
	return 0;
}

SEC("syscall")
int p_ht_del(struct bench_ctx *c)
{
	__u64 n = c->n, t0, err = 0;
	__u32 i;

	t0 = bpf_ktime_get_ns();
	for (i = zero; i < n && can_loop; i++) {
		__u64 k = KEY_DELETE(i);

		err += bpf_map_delete_elem(&htab, &k) != 0;
	}
	c->ns = bpf_ktime_get_ns() - t0;
	c->err = err;
	return 0;
}
