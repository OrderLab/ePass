// SPDX-License-Identifier: GPL-2.0
// Which native graph kfuncs does 6.12.120 have?  (weak externs: libbpf leaves unresolved ones for the verifier to reject)
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
char _license[] SEC("license") = "GPL";
extern struct bpf_rb_node *bpf_rbtree_root(struct bpf_rb_root *root) __ksym __weak;
extern struct bpf_rb_node *bpf_rbtree_left(struct bpf_rb_root *root, struct bpf_rb_node *node) __ksym __weak;
extern struct bpf_rb_node *bpf_rbtree_right(struct bpf_rb_root *root, struct bpf_rb_node *node) __ksym __weak;
extern struct bpf_rb_node *bpf_rbtree_first(struct bpf_rb_root *root) __ksym __weak;
extern struct bpf_list_node *bpf_list_front(struct bpf_list_head *head) __ksym __weak;
extern struct bpf_list_node *bpf_list_back(struct bpf_list_head *head) __ksym __weak;
extern struct bpf_list_node *bpf_list_pop_front(struct bpf_list_head *head) __ksym __weak;
extern void *bpf_obj_new(__u64 local_type_id, void *meta) __ksym __weak;
extern void *bpf_obj_new_impl(__u64 local_type_id, void *meta) __ksym __weak;
extern void *bpf_refcount_acquire(void *p) __ksym __weak;
extern void *bpf_refcount_acquire_impl(void *p, void *meta) __ksym __weak;
struct bpf_rb_root rt; struct bpf_list_head lh;
#define T(name, call) SEC("syscall") int name(void *c) { call; return 0; }
T(t_rbtree_root,  bpf_rbtree_root(&rt))
T(t_rbtree_left,  bpf_rbtree_left(&rt, 0))
T(t_rbtree_right, bpf_rbtree_right(&rt, 0))
T(t_rbtree_first, bpf_rbtree_first(&rt))
T(t_list_front,   bpf_list_front(&lh))
T(t_list_back,    bpf_list_back(&lh))
T(t_list_pop_front, bpf_list_pop_front(&lh))
T(t_obj_new,      bpf_obj_new(0, 0))
T(t_obj_new_impl, bpf_obj_new_impl(0, 0))
T(t_refcount_acquire, bpf_refcount_acquire(0))
T(t_refcount_acquire_impl, bpf_refcount_acquire_impl(0, 0))
