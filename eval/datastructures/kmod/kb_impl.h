/* Kernel-module backend (F): the SAME ds.h / bench_progs.h as the BPF objects, plain pointers.
 * KB_SLAB: nodes come from a kmem_cache (kmem_cache_alloc/free); otherwise the same free-list
 * allocator as every BPF backend runs over a vmalloc'ed 8 MiB heap. */
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/ktime.h>
#include <linux/string.h>
#include "common.h"

#define KMOD 1
#define BACKEND_K 1
#define LOOP_OK 1
#define can_loop 1
#define SEC(x) static noinline
#define DATA_SEC(x)
#define KB_GLOBAL static
static volatile __u32 zero;
#define bpf_ktime_get_ns() ktime_get_ns()
#define bpf_for(i, a, b) for ((i) = (a); (i) < (b); (i)++)
#define barrier_var(x) asm volatile("" : "+r"(x))
#define PROLOGUE() do { } while (0)
#define CTX(c) (c)
#define NUMA_NO_NODE (-1)
#define HEAP_BYTES (8u << 20)

#include "backend.h"

static char *kheap, *kreg;
static __always_inline hptr backend_refill(void)
{
	fl_end = kheap + HEAP_BYTES;
	return kheap;
}
static __always_inline hptr backend_region(__u32 bytes)
{
	return kreg;
}
static __always_inline void backend_reset(void)
{
	memset(kreg, 0, HT_NB * 8);
}

#ifdef KB_SLAB
#define DS_EXTERNAL_ALLOC
static struct kmem_cache *kc;
static __always_inline hptr alloc_blk(void) { return kmem_cache_alloc(kc, GFP_KERNEL); }
static __always_inline int free_blk(hptr p) { kmem_cache_free(kc, p); return 0; }
static __always_inline hptr alloc_region(__u32 bytes) { return kreg; }
static __always_inline void heap_reset(void) { backend_reset(); }
#define KB_FREE_ROOTS() do { if (g_list) free_blk(g_list); if (g_tree) free_blk(g_tree); g_list = g_tree = HNULL; } while (0)
#else
#define KB_FREE_ROOTS() do { } while (0)
#endif

#include "ds.h"

