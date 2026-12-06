/* one translation unit per allocator variant: #define KB_PFX (kb_fl / kb_slab) before including */
#include "kb_impl.h"
#include "bench_progs.h"

#define CAT2(a, b) a##_##b
#define CAT(a, b) CAT2(a, b)

struct kb_prog { const char *name; int (*fn)(struct bench_ctx *); };
static const struct kb_prog progs[] = {
	{ "p_reset", p_reset }, { "p_alloc", p_alloc },
	{ "p_list_ins", p_list_ins }, { "p_list_find", p_list_find }, { "p_list_del", p_list_del },
	{ "p_bst_ins", p_bst_ins }, { "p_bst_find", p_bst_find }, { "p_bst_del", p_bst_del },
	{ "p_ht_ins", p_ht_ins }, { "p_ht_find", p_ht_find }, { "p_ht_del", p_ht_del },
};

int CAT(KB_PFX, init)(const unsigned int *src_keys)
{
	kheap = vzalloc(HEAP_BYTES + 64);
	kreg = vzalloc(HT_NB * 8);
	if (!kheap || !kreg)
		return -ENOMEM;
	memcpy(keys, src_keys, sizeof(keys));
#ifdef KB_SLAB
	kc = kmem_cache_create("e_ds_node", BLK, BLK, 0, NULL);
	if (!kc)
		return -ENOMEM;
#endif
	return 0;
}

void CAT(KB_PFX, exit)(void)
{
#ifdef KB_SLAB
	if (kc) {
		KB_FREE_ROOTS();
		kmem_cache_destroy(kc);
	}
#endif
	vfree(kheap);
	vfree(kreg);
}

int CAT(KB_PFX, run)(const char *name, struct bench_ctx *c)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(progs); i++)
		if (!strcmp(progs[i].name, name))
			return progs[i].fn(c);
	return -ENOENT;
}
