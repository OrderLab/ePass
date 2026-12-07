// SPDX-License-Identifier: GPL-2.0
/* Backend F: kernel-module baseline.  insmod runs the whole benchmark (taskset the insmod to pin
 * the vCPU) and leaves the JSON-lines in /proc/e_ds_kmod.  Same op sequence and arguments as
 * dsbench.c::one_rep(), same ds.h / bench_progs.h as the BPF objects. */
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/vmalloc.h>
#include <linux/smp.h>
#include "common.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("data-structure benchmark, kernel-module baseline");

static int reps = 15;
module_param(reps, int, 0444);
static int trav = 20;
module_param(trav, int, 0444);

int kb_fl_init(const unsigned int *k);
void kb_fl_exit(void);
int kb_fl_run(const char *name, struct bench_ctx *c);
int kb_slab_init(const unsigned int *k);
void kb_slab_exit(void);
int kb_slab_run(const char *name, struct bench_ctx *c);

struct res {
	const char *v, *op, *unit;
	int rep, cpu;
	u64 ns, div, sum, aux;
	long long err;
	int rc;
};
static struct res *results;
static int nres, maxres;
static unsigned int *keys;
static u64 keys_cks;

typedef int (*runfn)(const char *, struct bench_ctx *);

static void record(const char *v, int rep, const char *op, const char *unit, struct bench_ctx *c, u64 div, int rc)
{
	struct res *r;

	if (rep < 0 || nres >= maxres)
		return;
	r = &results[nres++];
	r->v = v; r->op = op; r->unit = unit; r->rep = rep; r->cpu = raw_smp_processor_id();
	r->ns = c->ns; r->div = div; r->sum = c->sum; r->aux = c->aux; r->err = c->err; r->rc = rc;
}

#define RUN(opname, prog, nn, rr, aa, divisor, unit)                         \
	do {                                                                 \
		struct bench_ctx c = { .n = nn, .reps = rr, .arg = aa };     \
		int rc = run(prog, &c);                                      \
		record(v, rep, opname, unit, &c, divisor, rc);               \
	} while (0)

static void one_rep(const char *v, runfn run, int rep)
{
	const u64 N = NKEYS;

	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("alloc_fresh", "p_alloc", NKEYS, 0, 0, N, "ns/op");
	RUN("free", "p_alloc", NKEYS, 0, 1, N, "ns/op");
	RUN("alloc_reuse", "p_alloc", NKEYS, 0, 0, N, "ns/op");
	RUN("free2", "p_alloc", NKEYS, 0, 1, N, "ns/op");
	RUN("alloc_free_pair", "p_alloc", NKEYS, 0, 2, N, "ns/pair");

	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("list_ins", "p_list_ins", NKEYS, 0, 0, N, "ns/op");
	RUN("list_find", "p_list_find", 0, trav, 0, (u64)trav * N, "ns/node");
	RUN("list_del", "p_list_del", NKEYS, 0, 0, N, "ns/op");

	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("prep_alloc", "p_alloc", NKEYS, 0, 0, N, "ns/op");
	RUN("prep_free_shuf", "p_alloc", NKEYS, 0, 3, N, "ns/op");
	RUN("listS_ins", "p_list_ins", NKEYS, 0, 0, N, "ns/op");
	RUN("listS_find", "p_list_find", 0, trav, 0, (u64)trav * N, "ns/node");
	RUN("listS_del", "p_list_del", NKEYS, 0, 0, N, "ns/op");

	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("bst_ins", "p_bst_ins", NKEYS, 0, 0, N, "ns/op");
	RUN("bst_find", "p_bst_find", NKEYS, 0, 0, N, "ns/op");
	RUN("bst_del", "p_bst_del", NKEYS, 0, 0, N, "ns/op");

	RUN("reset", "p_reset", 0, 0, 0, 1, "ns/reset");
	RUN("ht_ins", "p_ht_ins", NKEYS, 0, 0, N, "ns/op");
	RUN("ht_find", "p_ht_find", NKEYS, 0, 0, N, "ns/op");
	RUN("ht_del", "p_ht_del", NKEYS, 0, 0, N, "ns/op");
}

static int show(struct seq_file *m, void *p)
{
	int i;

	seq_printf(m, "{\"kind\":\"keys\",\"checksum\":%llu}\n", keys_cks);
	for (i = 0; i < nres; i++) {
		struct res *r = &results[i];
		u64 milli = r->div ? div64_u64(r->ns * 1000, r->div) : 0;

		seq_printf(m, "{\"kind\":\"res\",\"v\":\"%s\",\"rep\":%d,\"op\":\"%s\",\"ns\":%llu,\"div\":%llu,"
			   "\"nsop\":%llu.%03llu,\"unit\":\"%s\",\"err\":%lld,\"sum\":%llu,\"aux\":%llu,\"retval\":%d,"
			   "\"foreign_ms\":0,\"steal\":0,\"cpu\":%d}\n",
			   r->v, r->rep, r->op, r->ns, r->div, milli / 1000, milli % 1000, r->unit, r->err,
			   r->sum, r->aux, r->rc, r->cpu);
	}
	return 0;
}

static int __init kb_init(void)
{
	int err, r, i;
	u64 cks = 0;

	keys = vmalloc(NKEYS * sizeof(*keys));
	maxres = (reps + 1) * 2 * 24;
	results = vzalloc(maxres * sizeof(*results));
	if (!keys || !results)
		return -ENOMEM;
	gen_keys(keys, NKEYS);
	for (i = 0; i < NKEYS; i++)
		cks = cks * 1000003ull + keys[i];
	keys_cks = cks;
	err = kb_fl_init(keys);
	if (err)
		return err;
	err = kb_slab_init(keys);
	if (err) {
		kb_fl_exit();
		return err;
	}
	for (r = -1; r < reps; r++) {
		one_rep("Kf", kb_fl_run, r);
		one_rep("Ks", kb_slab_run, r);
	}
	proc_create_single("e_ds_kmod", 0444, NULL, show);
	pr_info("e_ds: %d results, cpu %d\n", nres, raw_smp_processor_id());
	return 0;
}

static void __exit kb_exit(void)
{
	remove_proc_entry("e_ds_kmod", NULL);
	kb_fl_exit();
	kb_slab_exit();
	vfree(results);
	vfree(keys);
}

module_init(kb_init);
module_exit(kb_exit);
