/* Data structures + allocator, written once against backend.h.
 * Compiled unchanged for A (arena), B/C/D (map heaps) and K (kernel module). */
#pragma once

#ifndef LOOP_OK
#define LOOP_OK can_loop          /* may_goto-bounded loops in BPF */
#endif
/* pointer-chasing loop: may_goto-bounded while loop; the KV66 build (Linux 6.6 probe) uses an open-coded iterator */
#ifdef KV66
#define WHILE(cond) bpf_repeat(1 << 22) if (!(cond)) break; else
#else
#define WHILE(cond) while ((cond) && LOOP_OK)
#endif
#ifndef ERR_NOMEM
#define ERR_NOMEM 12
#define ERR_EXIST 17
#define ERR_NOENT 2
#define ERR_FAULT 14
#endif

/* ----------------------------------------------------------- node types */
struct ds_lnode { hptr next; hptr prev; __u64 key; __u64 val; };  /* 32 B */
struct ds_lhead { hptr first; __u64 cnt; __u64 pad[2]; };
struct ds_tnode { hptr left; hptr right; __u64 key; __u64 val; };  /* 32 B */
struct ds_hnode { hptr next; __u64 key; __u64 val; __u64 pad; };   /* 32 B */

#ifndef DS_EXTERNAL_ALLOC      /* the kernel module's kmem_cache variant supplies its own */
/* ------------------------------------------- fixed-block free-list allocator
 * pop from free list; else bump; else refill (arena) / fail (map heap).
 * free = push to free list (block's first word links the list).           */
static hptr fl_head, fl_bump;

static __always_inline hptr alloc_blk(void)
{
	hptr p = fl_head;

	if (p != HNULL) {
		fl_head = RAW_LD(hptr, p, 0);
		return TAG_ALLOC(p, BLK);
	}
	p = fl_bump;
	if (BUMP_EXHAUSTED(p)) {
		p = backend_refill();
		if (p == HNULL)
			return HNULL;
	}
	fl_bump = HADD(p, BLK);
	return TAG_ALLOC(p, BLK);
	TRAP_EXIT(HNULL);
}

static __always_inline int free_blk(hptr p)
{
	p = TAG_FREE(p);
	RAW_ST(hptr, p, 0, fl_head);
	fl_head = p;
	return 0;
	TRAP_EXIT(-ERR_FAULT);
}

/* contiguous region (hash buckets): taken from fresh memory, never freed */
static __always_inline hptr alloc_region(__u32 bytes)
{
#if defined(BACKEND_A) && defined(A_CHECK)
	{	/* every block of the region gets one tag and full size, like backend D */
		hptr p = backend_region(bytes);
		__u32 b0, nb = bytes >> LOG_BLK;
		int i;
		__u64 tag;

		if (p == HNULL)
			return HNULL;
		b0 = (__u32)(__u64)p >> LOG_BLK;
		tag = ((shadow[b0 & (NBA - 1)] >> 32) | 1) & 0xffff;
		bpf_for(i, 0, nb)
			shadow[(b0 + i) & (NBA - 1)] = (tag << 32) | BLK;
		return (hptr)((tag << 48) | (1ull << 44) | ((__u32)(__u64)p));
	}
#elif defined(BACKEND_A) || defined(BACKEND_K)
	return backend_region(bytes);
#else
	hptr p = fl_bump;
	if (p + bytes > HEAP_BYTES)
		return HNULL;
	fl_bump = p + bytes;
#if defined(BACKEND_D)
	{	/* every block of the region gets the same tag and full size */
		__u32 b0 = (__u32)p >> LOG_BLK, nb = bytes >> LOG_BLK;
		int i;
		__u64 tag = (shadow[b0 & (NBLK - 1)] >> 32) | 1;

		bpf_for(i, 0, nb)
			shadow[(b0 + i) & (NBLK - 1)] = (tag << 32) | BLK;
		p |= tag << 32;
	}
#endif
	return p;
#endif
}

static __always_inline void heap_reset(void)
{
	backend_reset();
	fl_head = HNULL;
#if defined(BACKEND_A) || defined(BACKEND_K)
	{	/* first block of the first chunk is reserved, like offset 0 below */
		hptr p = backend_refill();
		fl_bump = p != HNULL ? HADD(p, BLK) : HNULL;
	}
#else
	fl_bump = BLK;          /* block 0 is reserved: offset 0 == NULL */
#endif
}

#endif /* DS_EXTERNAL_ALLOC */

/* ----------------------------------------------------------- linked list
 * doubly linked (LIST_SINGLY drops the prev maintenance)                  */
static __always_inline int list_insert(hptr h, __u64 key)
{
	hptr n = alloc_blk(), first;

	if (n == HNULL)
		return -ERR_NOMEM;
	first = LDF(h, struct ds_lhead, first);
	STF(n, struct ds_lnode, key, key);
	STF(n, struct ds_lnode, val, key * 3);
	STF(n, struct ds_lnode, next, first);
#ifndef LIST_SINGLY
	STF(n, struct ds_lnode, prev, HZERO);
	if (first != HNULL)
		STF(first, struct ds_lnode, prev, n);
#endif
	STF(h, struct ds_lhead, first, n);
	return 0;
	TRAP_EXIT(-ERR_FAULT);
}

/* traverse-lookup: returns val of key, counts visited nodes */
static __always_inline __s64 list_find(hptr h, __u64 key, __u64 *visited)
{
	hptr p = LDF(h, struct ds_lhead, first);
	__u64 v = 0;

#ifdef LIST_CHUNK
	/* may_goto-cost probe: one can_loop test per LIST_CHUNK nodes instead of one per node (the verifier walks the
	 * LIST_CHUNK-iteration inner loop itself; 6.12 programs only, compare with the per-node can_loop build) */
	WHILE(p != HNULL) {
		int k;
#pragma clang loop unroll(disable)
		for (k = 0; k < LIST_CHUNK; k++) {
			if (p == HNULL)
				break;
			v++;
			if (LDF(p, struct ds_lnode, key) == key) {
				*visited += v;
				return LDF(p, struct ds_lnode, val);
			}
			p = LDF(p, struct ds_lnode, next);
		}
	}
	*visited += v;
	return -ERR_NOENT;
#else
	WHILE(p != HNULL) {
		v++;
		if (LDF(p, struct ds_lnode, key) == key) {
			*visited += v;
			return LDF(p, struct ds_lnode, val);
		}
		p = LDF(p, struct ds_lnode, next);
	}
	*visited += v;
	return -ERR_NOENT;
#endif
	TRAP_EXIT(-ERR_FAULT);
}

static __always_inline int list_del_head(hptr h)
{
	hptr n = LDF(h, struct ds_lhead, first), nx;

	if (n == HNULL)
		return -ERR_NOENT;
	nx = LDF(n, struct ds_lnode, next);
	STF(h, struct ds_lhead, first, nx);
#ifndef LIST_SINGLY
	if (nx != HNULL)
		STF(nx, struct ds_lnode, prev, HNULL);
#endif
	return free_blk(n);
	TRAP_EXIT(-ERR_FAULT);
}

/* ----------------------------------------------------------- unbalanced BST
 * a = anchor block; a->left is the root.  "link" is an interior pointer to
 * the child field that points at cur (pointer-to-pointer, like &n->left). */
static __always_inline int bst_insert(hptr a, __u64 key, __u64 val)
{
	hptr link = HADD(a, FOFF(struct ds_tnode, left)), cur, n;

	cur = HLOAD(hptr, link, 0);
	WHILE(cur != HNULL) {
		__u64 ck = LDF(cur, struct ds_tnode, key);

		if (key == ck)
			return -ERR_EXIST;
		link = HADD(cur, key < ck ? FOFF(struct ds_tnode, left) : FOFF(struct ds_tnode, right));
		cur = HLOAD(hptr, link, 0);
	}
	n = alloc_blk();
	if (n == HNULL)
		return -ERR_NOMEM;
	STF(n, struct ds_tnode, left, HZERO);
	STF(n, struct ds_tnode, right, HZERO);
	STF(n, struct ds_tnode, key, key);
	STF(n, struct ds_tnode, val, val);
	HSTORE(hptr, link, 0, n);
	return 0;
	TRAP_EXIT(-ERR_FAULT);
}

static __always_inline __s64 bst_find(hptr a, __u64 key)
{
	hptr cur = LDF(a, struct ds_tnode, left);

	WHILE(cur != HNULL) {
		__u64 ck = LDF(cur, struct ds_tnode, key);

		if (key == ck)
			return LDF(cur, struct ds_tnode, val);
		cur = key < ck ? LDF(cur, struct ds_tnode, left) : LDF(cur, struct ds_tnode, right);
	}
	return -ERR_NOENT;
	TRAP_EXIT(-ERR_FAULT);
}

static __always_inline int bst_delete(hptr a, __u64 key)
{
	hptr link = HADD(a, FOFF(struct ds_tnode, left)), cur, l, r;

	cur = HLOAD(hptr, link, 0);
	WHILE(cur != HNULL) {
		__u64 ck = LDF(cur, struct ds_tnode, key);

		if (key == ck)
			break;
		link = HADD(cur, key < ck ? FOFF(struct ds_tnode, left) : FOFF(struct ds_tnode, right));
		cur = HLOAD(hptr, link, 0);
	}
	if (cur == HNULL)
		return -ERR_NOENT;
	l = LDF(cur, struct ds_tnode, left);
	r = LDF(cur, struct ds_tnode, right);
	if (l != HNULL && r != HNULL) {
		/* two children: splice out the in-order successor */
		hptr slink = HADD(cur, FOFF(struct ds_tnode, right)), s = r, sl;

		WHILE(1) {
			sl = LDF(s, struct ds_tnode, left);
			if (sl == HNULL)
				break;
			slink = HADD(s, FOFF(struct ds_tnode, left));
			s = sl;
		}
		STF(cur, struct ds_tnode, key, LDF(s, struct ds_tnode, key));
		STF(cur, struct ds_tnode, val, LDF(s, struct ds_tnode, val));
		HSTORE(hptr, slink, 0, LDF(s, struct ds_tnode, right));
		return free_blk(s);
	}
	HSTORE(hptr, link, 0, l != HNULL ? l : r);
	return free_blk(cur);
	TRAP_EXIT(-ERR_FAULT);
}

/* ----------------------------------------------------------- chained hash */
static __always_inline int ht_insert(hptr bk, __u64 key, __u64 val)
{
	hptr b = HADD(bk, (__u64)ht_hash(key) * 8), q, n;

	q = HLOAD(hptr, b, 0);
	WHILE(q != HNULL) {
		if (LDF(q, struct ds_hnode, key) == key) {
			STF(q, struct ds_hnode, val, val);
			return 0;
		}
		q = LDF(q, struct ds_hnode, next);
	}
	n = alloc_blk();
	if (n == HNULL)
		return -ERR_NOMEM;
	STF(n, struct ds_hnode, key, key);
	STF(n, struct ds_hnode, val, val);
	STF(n, struct ds_hnode, next, HLOAD(hptr, b, 0));
	HSTORE(hptr, b, 0, n);
	return 0;
	TRAP_EXIT(-ERR_FAULT);
}

static __always_inline __s64 ht_find(hptr bk, __u64 key)
{
	hptr q = HLOAD(hptr, HADD(bk, (__u64)ht_hash(key) * 8), 0);

	WHILE(q != HNULL) {
		if (LDF(q, struct ds_hnode, key) == key)
			return LDF(q, struct ds_hnode, val);
		q = LDF(q, struct ds_hnode, next);
	}
	return -ERR_NOENT;
	TRAP_EXIT(-ERR_FAULT);
}

static __always_inline int ht_delete(hptr bk, __u64 key)
{
	hptr link = HADD(bk, (__u64)ht_hash(key) * 8), cur;

	cur = HLOAD(hptr, link, 0);
	WHILE(cur != HNULL) {
		if (LDF(cur, struct ds_hnode, key) == key) {
			HSTORE(hptr, link, 0, LDF(cur, struct ds_hnode, next));
			return free_blk(cur);
		}
		link = HADD(cur, FOFF(struct ds_hnode, next));
		cur = HLOAD(hptr, link, 0);
	}
	return -ERR_NOENT;
	TRAP_EXIT(-ERR_FAULT);
}
