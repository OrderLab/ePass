// SPDX-License-Identifier: GPL-2.0
/* One BPF object per backend: clang -DBACKEND_{A,B,C,D} [-DD_ELIDE] [-DC_NOINLINE]
 * Every program is BPF_PROG_TYPE_SYSCALL (sleepable), run via BPF_PROG_TEST_RUN.
 * The batch is timed inside the program with bpf_ktime_get_ns(). */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "bpf_experimental.h"      /* can_loop (may_goto); the 6.12 selftests copy; the 7.2.8 selftests define the same macro in libarena/bpf_may_goto.h */
#include "common.h"

#ifdef KV66                     /* Linux 6.6 probe: no may_goto; loops are open-coded iterators (see FORN/WHILE) */
#undef can_loop
#define can_loop 1
#endif
#ifdef NO_CAN_LOOP              /* probe: do the 64K-trip loops verify without may_goto on 6.12? */
#undef can_loop
#define can_loop 1
#endif

#ifndef NUMA_NO_NODE
#define NUMA_NO_NODE (-1)
#endif

__u32 zero;                         /* opaque 0: keeps loop indices imprecise, and stops clang
                                     * from merging constant stores (see zero_blk) */
#ifdef WA_NO_ZERO               /* probe: workaround removed */
#define HZERO HNULL
#else
#define HZERO ((hptr)(__u64)zero)  /* the null pointer that is stored, from an opaque global */
#endif
#include "backend.h"
#include "ds.h"

char _license[] SEC("license") = "GPL";

/* 6.12 verifier: "dereference of modified ctx ptr" rejects clang's  r6 += 24; *(u64 *)(r6 + 0) = r0  for the arena
 * objects (7.2.8 accepts it).  The barrier makes clang fold the field offset into the store instruction. */
#ifdef WA_NO_CTXBARRIER         /* probe: workaround removed */
#define CTX(c) (c)
#else
#define CTX(c) ({ struct bench_ctx *__c = (c); barrier_var(__c); __c; })
#endif
#define DATA_SEC(x) SEC(x)
#define KB_GLOBAL
#define KB_FREE_ROOTS() do { } while (0)
#include "bench_progs.h"
