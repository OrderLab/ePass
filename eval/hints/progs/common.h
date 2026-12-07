/* Common definitions for the verifier experiments. */
#pragma once
#include <stdbool.h>
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

typedef __u8 u8;
typedef __u32 u32;
typedef __u64 u64;
typedef __s32 s32;
typedef __s64 s64;

char LICENSE[] SEC("license") = "GPL";

/* can_loop / cond_break: may_goto based loop helpers. Their definition is the one of the kernel selftests
 * (tools/testing/selftests/bpf/bpf_experimental.h); it is not redistributed here: the Makefile extracts it from the kernel
 * tree into $(HINTS_WORK)/gen/inc/may_goto.h, which is put on the include path. */
#include "may_goto.h"

#define NOUNROLL _Pragma("clang loop unroll(disable) vectorize(disable) interleave(disable)")

/* Hide a value from the compiler's constant folding (not from the verifier). */
#define opaque(x) ({ typeof(x) __v = (x); asm volatile("" : "+r"(__v)); __v; })
