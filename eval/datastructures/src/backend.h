/* Thin memory-backend layer.  Exactly one BACKEND_* macro must be defined.
 *
 * Every backend provides
 *   hptr                     "pointer" into the managed heap
 *   HNULL, HADD(p, n)        null pointer, pointer + byte offset
 *   RAW_LD/RAW_ST(TY,p,off)  unchecked access (used by the allocator runtime)
 *   HLOAD/HSTORE(TY,p,off)   access as written by the data-structure code
 *                            (what a heap pass would rewrite)
 *   OBJSZ(T)                 size the per-object check covers (D-elide only)
 *   TAG_ALLOC/TAG_FREE       allocator hooks (identity except for backend D)
 *   backend_refill()         get fresh memory for the bump allocator
 *   backend_region(bytes)    contiguous region (hash buckets)
 *   backend_reset()          drop all memory
 *   TRAP_EXIT(ret)           per-function landing pad for failed checks
 *
 * A  arena native          (PTR_TO_ARENA, LLVM address_space(1))
 * B  map-heap, direct      heap = one big .bss.heap array value, deref = base + (off & MASK)
 * C  map-heap, helper      heap = ARRAY map of BLK-byte blocks, deref = bpf_map_lookup_elem per access
 * D  B + per-object checks (generation tag in pointer bits 32..63, shadow {tag,size} per block)
 * K  kernel module         plain C pointers
 */
#pragma once

#ifndef HEAP_BYTES
#define HEAP_BYTES (8u << 20)          /* 8 MiB */
#endif
#define HEAP_MASK  (HEAP_BYTES - 1)
#define HEAP_SLACK 64u                 /* >= max(field offset + access size), incl. the safety tests */
#define NBLK       (HEAP_BYTES / BLK)

#define TRAP_EXIT(ret) do { if (0) { __trap: __attribute__((unused)); return (ret); } } while (0)
#define TAG_ALLOC(p, sz) (p)
#ifndef HZERO
#define HZERO HNULL            /* the null pointer to store (K: constant) */
#endif
#define OBJSZ(T) 0

/* ---------------------------------------------------------------- A */
#if defined(BACKEND_A)
#define BACKEND_NAME "A-arena"
#ifndef ARENA_PAGES
#define ARENA_PAGES 4096               /* 16 MiB of address space, populated on demand */
#endif
#ifndef CHUNK_PAGES
#define CHUNK_PAGES 16                 /* pages per bpf_arena_alloc_pages() refill */
#endif
struct {
	__uint(type, BPF_MAP_TYPE_ARENA);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, ARENA_PAGES);
	__ulong(map_extra, 1ull << 44);
} arena SEC(".maps");

#define __arena __attribute__((address_space(1))) __attribute__((btf_type_tag("arena")))
typedef void __arena *hptr;
/* 6.12: both kfuncs are KF_TRUSTED_ARGS|KF_SLEEPABLE (kernel/bpf/arena.c, Linux 6.12.120), so every program of this suite is a
 * sleepable BPF_PROG_TYPE_SYSCALL program (the type the 7.2.8 runs used too).  Declared here (not from vmlinux.h,
 * whose copy returns plain void *) exactly like selftests/bpf/bpf_arena_common.h of 6.12. */
void __arena *bpf_arena_alloc_pages(void *map, void __arena *addr, __u32 page_cnt, int node_id, __u64 flags) __ksym __weak;
void bpf_arena_free_pages(void *map, void __arena *ptr, __u32 page_cnt) __ksym __weak;
#define HNULL ((hptr)0)
#define HADD(p, n) ((hptr)((char __arena *)(p) + (n)))
#define RAW_LD(TY, p, off)    (*(TY __arena *)((char __arena *)(p) + (off)))
#define RAW_ST(TY, p, off, v) (*(TY __arena *)((char __arena *)(p) + (off)) = (v))
#define HLOAD  RAW_LD
#define HSTORE RAW_ST
#define TAG_FREE(p) (p)
#define WILD_PTR ((hptr)((1ull << 44) + 0xC0000000ull))  /* inside the 4 GiB window, never populated */
#define ALIAS_PTR(p) HADD(p, 1ull << 32)                  /* same low 32 bits, different high bits */

#ifdef A_CHECK
/* arena + the same per-object checks as backend D (what a bytecode-level checked-arena pass could add):
 * the generation tag rides in pointer bits 48..63 (the JIT truncates arena pointers to 32 bits, so upper
 * bits are free), shadow[blk] = tag << 32 | size lives in an ordinary array map. */
#define NBA ((ARENA_PAGES * 4096u) / BLK)
__u64 shadow[NBA] SEC(".bss.shadow");
#define ABASE (1ull << 44)
#ifdef D_ELIDE
#define SHLOAD(b) (shadow[(b) & (NBA - 1)])
#undef OBJSZ
#define OBJSZ(T) sizeof(T)
#else
#define SHLOAD(b) (*(volatile __u64 *)&shadow[(b) & (NBA - 1)])
#endif
#define A_CHK(p, off, sz) ({                                                      \
	__u64 __p = (__u64)(p);                                                   \
	__u32 __o = (__u32)__p;                                                   \
	__u64 __s = SHLOAD(__o >> LOG_BLK);                                        \
	if (__builtin_expect((__s >> 32) != (__p >> 48), 0) ||                    \
	    __builtin_expect((__o & (BLK - 1)) + (off) + (sz) > (__u32)__s, 0))    \
		goto __trap;                                                      \
	__o; })
#undef HLOAD
#undef HSTORE
#define HLOAD(TY, p, off)     (*(TY __arena *)((char __arena *)(__u64)A_CHK(p, off, sizeof(TY)) + (off)))
#define HSTORE(TY, p, off, v) (*(TY __arena *)((char __arena *)(__u64)A_CHK(p, off, sizeof(TY)) + (off)) = (v))
#define HLOADF(TY, p, off, objsz) \
	(*(TY __arena *)((char __arena *)(__u64)A_CHK(p, (objsz) ? 0 : (off), (objsz) ? (objsz) : sizeof(TY)) + (off)))
#define HSTOREF(TY, p, off, objsz, v) \
	(*(TY __arena *)((char __arena *)(__u64)A_CHK(p, (objsz) ? 0 : (off), (objsz) ? (objsz) : sizeof(TY)) + (off)) = (v))
static __always_inline hptr a_tag_alloc(hptr hp, __u32 size)
{
	__u64 p = (__u64)hp;
	__u32 o = (__u32)p, b = (o >> LOG_BLK) & (NBA - 1);
	__u64 tag = ((shadow[b] >> 32) | 1) & 0xffff;

	shadow[b] = (tag << 32) | size;
	return (hptr)((tag << 48) | ABASE | o);
}
#undef TAG_ALLOC
#define TAG_ALLOC(p, sz) a_tag_alloc(p, sz)
#undef TAG_FREE
#define TAG_FREE(p) ({                                                           \
	__u64 __p = (__u64)(p);                                                   \
	__u32 __o = (__u32)__p, __b = (__o >> LOG_BLK) & (NBA - 1);                \
	__u64 __s = shadow[__b];                                                  \
	if ((__s >> 32) != (__p >> 48) || (__u32)__s == 0 || (__o & (BLK - 1)))   \
		goto __trap;                                                      \
	shadow[__b] = (((__s >> 32) + 1) & 0xffff) << 32;                         \
	(hptr)(ABASE | __o); })
#endif

static hptr fl_end;
static __always_inline hptr backend_refill(void)
{
	hptr p = bpf_arena_alloc_pages(&arena, NULL, CHUNK_PAGES, NUMA_NO_NODE, 0);
	if (p)
		fl_end = HADD(p, CHUNK_PAGES * 4096);
	return p;
}
static __always_inline hptr backend_region(__u32 bytes)
{
	return bpf_arena_alloc_pages(&arena, NULL, (bytes + 4095) / 4096, NUMA_NO_NODE, 0);
}
static __always_inline void backend_reset(void)
{
	bpf_arena_free_pages(&arena, (hptr)(1ull << 44), ARENA_PAGES);
	fl_end = HNULL;
}
#define BUMP_EXHAUSTED(p) ((p) == HNULL || (p) >= fl_end)

/* ---------------------------------------------------------------- B, D */
#elif defined(BACKEND_B) || defined(BACKEND_D)
typedef __u64 hptr;
#define HNULL 0ull
#define HADD(p, n) ((p) + (n))
/* the heap: ONE large map value (the .bss.heap internal ARRAY map, max_entries=1) */
char heap[HEAP_BYTES + HEAP_SLACK] SEC(".bss.heap") __attribute__((aligned(4096)));
#if defined(HEAP_CMP)
/* bounds by compare-and-trap instead of mask: any heap size below BPF_MAX_VAR_OFF (2^29) works */
#define HEAP_LIMIT (HEAP_BYTES - 64u)
#ifdef HEAP_CMP_BARRIER
/* 6.12: clang folds "o > LIMIT" into an (o - C) <u K test on a *copy* of o; the 6.12 verifier cannot carry that bound
 * back to o ("math between map_value pointer and register with unbounded min value"), 7.2.8 can.  The barrier keeps
 * the comparison on o itself. */
#define HADDR(o) ({ __u64 __o = (o); barrier_var(__o); if (__o > HEAP_LIMIT) goto __trap; barrier_var(__o); (char *)heap + __o; })
#else
#define HADDR(o) ({ __u64 __o = (o); if (__o > HEAP_LIMIT) goto __trap; (char *)heap + __o; })
#endif
#elif defined(B_NAIVE)
/* no CSE across dereferences: every access re-materialises base and mask, as a pass that
 * rewrites each load/store in isolation would emit */
#define HADDR(o) ({ __u64 __o = (o); char *__b = (char *)heap; barrier_var(__o); barrier_var(__b); \
		    __b + (__o & HEAP_MASK); })
#else
#define HADDR(o) ((char *)heap + ((o) & HEAP_MASK))
#endif
#define RAW_LD(TY, p, off)    (*(TY *)(HADDR(p) + (off)))
#define RAW_ST(TY, p, off, v) (*(TY *)(HADDR(p) + (off)) = (v))

#define WILD_PTR ((hptr)0x10000000ull)                    /* beyond the 8 MiB heap */
#define ALIAS_PTR(p) ((p) + (1ull << 32))
#if defined(BACKEND_B)
#ifdef B_NAIVE
#define BACKEND_NAME "B-heap-direct-naive"
#else
#define BACKEND_NAME "B-heap-direct"
#endif
#define HLOAD  RAW_LD
#define HSTORE RAW_ST
#define TAG_FREE(p) (p)
#else /* D */
/* shadow[blk] = tag << 32 | allocated size (0 = free) */
__u64 shadow[NBLK] SEC(".bss.shadow");
#ifdef D_ELIDE
#define BACKEND_NAME "D-heap-checked-elide"
/* plain load: identical checks on the same pointer are CSE'd (heap[] and
 * shadow[] are distinct objects, so heap stores do not kill them); the
 * check covers the whole object type, so all fields share one check. */
#define SHLOAD(b) (shadow[(b) & (NBLK - 1)])
#undef OBJSZ
#define OBJSZ(T) sizeof(T)
#else
#define BACKEND_NAME "D-heap-checked"
/* volatile: one full check per dereference, never merged */
#define SHLOAD(b) (*(volatile __u64 *)&shadow[(b) & (NBLK - 1)])
#endif
#define D_CHECK(p, off, sz) ({                                                    \
	__u64 __p = (p);                                                          \
	__u32 __o = (__u32)__p;                                                   \
	__u64 __s = SHLOAD(__o >> LOG_BLK);                                        \
	if (__builtin_expect((__s >> 32) != (__p >> 32), 0) ||                    \
	    __builtin_expect((__o & (BLK - 1)) + (off) + (sz) > (__u32)__s, 0))    \
		goto __trap;                                                      \
	__o; })
#define HLOAD(TY, p, off)    (*(TY *)(HADDR(D_CHECK(p, off, sizeof(TY))) + (off)))
#define HSTORE(TY, p, off, v) (*(TY *)(HADDR(D_CHECK(p, off, sizeof(TY))) + (off)) = (v))
/* checked field access: in elide mode check [0, sizeof(T)) once per object */
#define HLOADF(TY, p, off, objsz) \
	(*(TY *)(HADDR(D_CHECK(p, (objsz) ? 0 : (off), (objsz) ? (objsz) : sizeof(TY))) + (off)))
#define HSTOREF(TY, p, off, objsz, v) \
	(*(TY *)(HADDR(D_CHECK(p, (objsz) ? 0 : (off), (objsz) ? (objsz) : sizeof(TY))) + (off)) = (v))

#undef TAG_ALLOC
static __always_inline hptr d_tag_alloc(hptr p, __u32 size)
{
	__u32 o = (__u32)p, b = (o >> LOG_BLK) & (NBLK - 1);
	__u64 tag = (shadow[b] >> 32) | 1;    /* odd tags are live */

	shadow[b] = (tag << 32) | size;
	return (tag << 32) | o;
}
#define TAG_ALLOC(p, sz) d_tag_alloc(p, sz)
/* invalid / double free -> trap; otherwise bump the generation, size 0 */
#define TAG_FREE(p) ({                                                           \
	__u64 __p = (p);                                                          \
	__u32 __o = (__u32)__p, __b = (__o >> LOG_BLK) & (NBLK - 1);               \
	__u64 __s = shadow[__b];                                                  \
	if ((__s >> 32) != (__p >> 32) || (__u32)__s == 0 || (__o & (BLK - 1)))   \
		goto __trap;                                                      \
	shadow[__b] = ((__s >> 32) + 1) << 32;                                    \
	(__u64)__o; })
#endif

static __always_inline hptr backend_refill(void) { return HNULL; } /* preallocated */
#define BUMP_EXHAUSTED(p) ((p) + BLK > HEAP_BYTES)
static __always_inline void backend_reset(void) {}

/* ---------------------------------------------------------------- C */
#elif defined(BACKEND_C)
#ifdef C_NOINLINE
#define BACKEND_NAME "C-heap-lookup-call"
#else
#define BACKEND_NAME "C-heap-lookup"
#endif
typedef __u64 hptr;
#define HNULL 0ull
#define HADD(p, n) ((p) + (n))
#define WILD_PTR ((hptr)0x10000000ull)
#define ALIAS_PTR(p) ((p) + (1ull << 32))
struct hblk { char b[BLK]; };
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NBLK);
	__type(key, __u32);
	__type(value, struct hblk);
#ifdef C_NOINLINE
	__uint(map_flags, BPF_F_INNER_MAP); /* disables array_map_gen_lookup inlining */
#endif
} hblocks SEC(".maps");
#ifdef WA_NO_CADDR
#define CADDR_BARRIER(v) do { } while (0)   /* probe: workaround removed */
#else
#define CADDR_BARRIER(v) barrier_var(v)
#endif
/* one bpf_map_lookup_elem per access; access may not straddle a block */
#define CADDR(p, off, sz) ({                                                     \
	__u64 __a = (p) + (off);                                                  \
	__u32 __k = (__u32)(__a >> LOG_BLK);                                      \
	char *__v = bpf_map_lookup_elem(&hblocks, &__k);                          \
	if (!__v)                                                                 \
		goto __trap;                                                      \
	CADDR_BARRIER(__v); /* keep clang from doing the pointer arithmetic before the null check */ \
	__v + ((__u32)__a & (BLK - (sz))); })
#define RAW_LD(TY, p, off)    (*(TY *)CADDR(p, off, sizeof(TY)))
#define RAW_ST(TY, p, off, v) (*(TY *)CADDR(p, off, sizeof(TY)) = (v))
#define HLOAD  RAW_LD
#define HSTORE RAW_ST
#define TAG_FREE(p) (p)
static __always_inline hptr backend_refill(void) { return HNULL; }
#define BUMP_EXHAUSTED(p) ((p) + BLK > HEAP_BYTES)
static __always_inline void backend_reset(void) {}

/* ---------------------------------------------------------------- K */
#elif defined(BACKEND_K)
#define BACKEND_NAME "K-kmod"
typedef void *hptr;
#define HNULL ((hptr)0)
#define HADD(p, n) ((hptr)((char *)(p) + (n)))
#define RAW_LD(TY, p, off)    (*(TY *)((char *)(p) + (off)))
#define RAW_ST(TY, p, off, v) (*(TY *)((char *)(p) + (off)) = (v))
#define HLOAD  RAW_LD
#define HSTORE RAW_ST
#define TAG_FREE(p) (p)
/* provided by the module translation unit */
static hptr fl_end;
static hptr backend_refill(void);
static hptr backend_region(__u32 bytes);
static void backend_reset(void);
#define BUMP_EXHAUSTED(p) ((p) == HNULL || (p) >= fl_end)
#else
#error "define one BACKEND_*"
#endif

#ifndef HLOADF
#define HLOADF(TY, p, off, objsz)     HLOAD(TY, p, off)
#define HSTOREF(TY, p, off, objsz, v) HSTORE(TY, p, off, v)
#endif

/* typed field access used by the data-structure code */
#define FOFF(T, f) __builtin_offsetof(T, f)
#define FTY(T, f)  __typeof__(((T *)0)->f)
#define LDF(p, T, f)    HLOADF(FTY(T, f), p, FOFF(T, f), OBJSZ(T))
#define STF(p, T, f, v) HSTOREF(FTY(T, f), p, FOFF(T, f), OBJSZ(T), v)
