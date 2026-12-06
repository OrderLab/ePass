# Root-cause clusters of the false rejections (Linux 6.12.120)

All numbers: Linux 6.12.120, stock veristat (libbpf 1.8), `ref` = clang-21 -O2 -mcpu=v4. Cluster assignment is made by
`scripts/rootcause.py` (rules on the verifier message and, for K19 and K21, on the logged instruction trail). The files
`rootcause_table.txt` (cluster by configuration), `cluster_summary.md` (cluster totals next to the 7.2.8 totals) and
`rejected.csv` (one row per rejected or unloadable program and configuration, with `cluster` and `genuine`) hold the data.
The 7.2.8 columns come from an earlier run of the same pipeline on a 7.2.8 kernel (see `vs_7.2.8.md` for how the two runs differ).
Repair ideas below were judged from the log and the bytecode; nothing of them is implemented by this experiment (the repair
evaluation is in `../../../repair/`).

**Genuine** = a verifier rejection (`status = reject`) whose cluster is not K01 (invalid -O0 CO-RE code), K02 (BTF the kernel
refuses), K15 (compiler without the feature) or K17 (loader errors). Totals (`genuine_stats.txt`): 1,171 rejections (754 distinct
programs rejected in at least one configuration); **659 genuine instances, 317 genuine distinct programs (181 objects), 201
genuine distinct programs outside -O0** (7.2.8 run: 417 / 237 / 141 objects / 129). K18 alone is 80 instances in 16 programs
(`cgroup_tcp_skb`, `connect_force_port4/6`, `recvmsg4/6`, `sendmsg4/6`, five configurations each), so instances overstate the
breadth; use distinct programs.

## Clusters that exist in both runs (K01 to K17)

| cluster | what it is on 6.12 | 6.12 instances / programs | 7.2.8 run |
|---|---|---|---|
| K01 | -O0 CO-RE field offset left as a pseudo-load (invalid code); `invalid mem access 'scalar'` on c21-O0 only | 354 / 354 | 331 / 331 |
| K02 | BTF the kernel refuses (-O0/-Oz): `missing btf func_info`, `fd N is not pointing to valid bpf_map`, `has to have BTF in order to use ...`, `func 'X' doesn't have N-th argument`; plus 242 further rows that are loader or object errors (184 objects at -O0, 10 at -Oz, 13+13+22 for gcc) | 111 rejections / 111 | 127 / 127 |
| K03 | return value range at exit, for int-returning hooks (LSM, cgroup_skb/cgroup_sock_addr, sk_lookup, netfilter), most of which the 7.2.8 run's guest could not load (no CGROUP_BPF / BPF_LSM). -O0: the return value goes through a 4-byte stack slot (63 instances: cgroup_skb 16, lsm 13, cgroup_sock_addr 12, sk_lookup 11, ...). gcc: the `int` result is kept as a sign-extended 32-bit register (`smin=-2147483648 smax=2147483647` against `[-4095,0]` or `[0,1]`, e.g. libbpf-bootstrap `lsm` `lsm_bpf`: `r0 = *(s32 *)(r1 + 0x18)` returned directly): 47 instances in 19 programs (lsm 22, sk_lookup 12, cgroup_sock_addr 6, tracing 4, netfilter 3) | 111 / 72 | 49 / 32 |
| K04, K05, K06 | pointer plus unbounded scalar, packet bound lost, `unbounded memory access`: -O0 stack-slot reloads (K04 26, K05 25, K06 20 at -O0), clang-19 `w7 = w6` copy in `xdp_sample` (K06, 14 at c19-O2), v1/v2 shift pairs (`softirqs`, 2+2). K04 loses its div/mod cases to K19 | 60 / 36 / 42 | 48 / 35 / 37 |
| K07, K09, K10 | gcc: 32-bit helper argument with undefined upper half; `(p \| -p)` pointer-to-bool; partial fill of a spilled pointer | 22 / 21 / 12 | 20 / 21 / 28 |
| K08 | gcc stack realignment `r3 &= -64` | 3 | 27 |
| K11 | complexity: `The sequence of 8193 jumps is too complex`, `insn N cannot be patched`, `processed 1000001 insns` (gcc `pyperf`, O0 `test_cls_redirect*`, O1 `strobemeta`, `xdp_trafficgen`). Goes both ways between kernels, see `vs_7.2.8.md` | 28 / 20 | 28 / 19 |
| K12, K13 | -O1 speculative read of a loop-carried register (`iters_num`, `xdp-forward`); -O0/-O1 loop counter in a 4-byte slot (`infinite loop detected`) | 13 / 14 | 11 / 16 |
| K14 | NULL check elided before a trusted-pointer helper (7.2.8 run: -O1 double read of a global): no instance on 6.12 (the one `Possibly NULL pointer passed` case, gcc `local_kptr_stash`, is K21) | 0 | 9 / 3 |
| K15 | arena atomics with compilers without address-space casts (clang-17/18, gcc): `misaligned access off (0x0; 0xffffffffffffffff)` in `arena_atomics`, 7 programs x 5 configurations | 35 / 7 | 35 / 7 |
| K16 | gcc BTF / tag problems (no `btf_decl_tag` / `btf_type_tag`): `doesn't point to kptr`, `type=scalar expected=ptr_`, `arg#N expected pointer to stack or const struct bpf_dynptr`, `R1 type=ctx expected=fp` for `__arg_ctx` subprograms, `invalid func unknown#...`, and at -O0 the BTF-less tracing arguments (`func 'down_read' doesn't have 3-th argument`, 7). Not verified by hand | 33 / 23 | 38 / 24 |
| K17 | map-in-map creation fails with gcc (loader) | 12 / 4 (+36 loader errors) | 6 / 2 (+78) |
| K99 | long tail (see the end) | 67 / 39 | 49 / 33 |

## New clusters on 6.12 (K18 to K24)

Each worked example is the smallest program of its cluster that was inspected; `ref` is the clang-21 -O2 -mcpu=v4 build, which
6.12.120 accepts. Claims about the two kernels come from reading `kernel/bpf/*.c` of the 6.12.120 and 7.2.8 trees (line numbers
refer to those trees); the programs were not run on a 7.2.8 kernel for this comparison.

### K19 range of BPF_DIV / BPF_MOD results is not tracked (28 instances in 6 programs; 7.2.8 accepts the same bytecode)

* Example: `epbt__mem2.bpf.o` `prog` (`id = bpf_ktime_get_ns() % 20; if (id > 9 || id < 0) goto end; res = arr[id]`), clang-18 -O2 (also clang-17, gcc-O1; `msan`, `uninit1`, `test_spill`, `bcc__cpufreq` `do_sample` with `w7 /= 200`).
* Bytecode (clang-18): `17: r6 %= 0x14; 18: if w6 > 0x9 goto +0x12; 19: r6 <<= 0x3; 20: r1 = r10; 21: r1 += -0x50; 22: r1 += r6`. `ref` (clang-21) compares the whole register: `if r6 > 0x9`.
* Log (6.12): `17: (97) r6 %= 20 ; R6_w=scalar()` / `18: (26) if w6 > 0x9 goto pc+18 ; R6_w=scalar(smax=0x7fffffff00000009, ... smax32=umax32=9, var_off=(0x0; 0xffffffff0000000f))` / `22: (0f) r1 += r6` / `math between fp pointer and register with unbounded min value is not allowed`. For `msan`: `value -9223372036854775796 makes fp pointer be out of bounds`.
* Cause: 6.12 gives `r %= C` and `r /= C` an unknown range (`adjust_scalar_min_max_vals` has no `BPF_DIV`/`BPF_MOD` case, so `default: mark_reg_unknown`). A 32-bit compare after a 64-bit `%=` then bounds only the low half. clang-17/18 and gcc emit the 32-bit compare, clang-21 the 64-bit one. 7.2.8 has `scalar_min_max_umod/smod` and `scalar_min_max_udiv/sdiv` (`kernel/bpf/verifier.c:14117-14330, 14817-14850`) and gets `[0,19]` for `r6 %= 20`; the 7.2.8 run accepted the identical bytecode (column `code_same` of `vs_7.2.8_rows.csv`).
* Repair idea: zero-extend after the check (`w6 = w6`, one instruction) or replace the 32-bit compare by the 64-bit one (zero-cost re-codegen).

### K21 NULL check written as `if p == rZero` (26 instances in 20 programs, all gcc; 7.2.8 accepts)

* Example: `bcc__execsnoop.bpf.o` `tracepoint__syscalls__sys_enter_execve`, gcc-O2 (also gcc-Os; libbpf-bootstrap `handle_exec` `ringbuf_mem_or_null`, `profiler2/3`, `cgrp_kfunc_success`, `task_kfunc_success`, `local_kptr_stash`, `bpf_iter_tcp4/6`, `test_cls_redirect_dynptr`).
* Log (6.12): `33: call bpf_map_update_elem; 34: r6 = r0; 35: if r0 != 0x0 goto pc-15 ; R0=0` (so `R6` is the constant 0 on the fall-through path), `40: call bpf_map_lookup_elem#1 ; R0_w=map_value_or_null`, `41: r8 = r0`, `42: if r0 == r6 goto pc-22 ; R6_w=0`, ... `45: (63) *(u32 *)(r8 +8) = r7` / `R8 invalid mem access 'map_value_or_null'`.
* What the compiler did: gcc reuses a register that is known to be zero as the NULL operand (`if p == rZero`) instead of `if p == 0`. 6.12 only treats `JEQ/JNE` with the immediate 0 as a null check (`check_cond_jmp_op`, 6.12 `verifier.c:16142-16148`: `BPF_SRC(insn->code) == BPF_K && insn->imm == 0`); 7.2.8 also accepts a register operand that is known to be zero (`bpf_register_is_null(src_reg)`, `verifier.c:16336-16360`).
* Repair idea: replace the register operand by the immediate when the register is a known constant 0 on that path (constant propagation on the branch edge); no instruction added.

### K18 global (non-static) function that the compiler does not inline: argument checks (80 instances in 16 programs; clang -Os/-Oz and gcc)

* Example 1: `st__connect_force_port4.bpf.o` `getpeername4` (also `getsockname4`, `connect_force_port6`, `recvmsg4/6`, `sendmsg4/6`), clang-21 -Os (also -Oz, gcc-O2/-O1/-Os). `bpf_sockopt_helpers.h` defines the global function `get_set_sk_priority`. `ref` inlines it (35 instructions); -Os keeps `call get_set_sk_priority`.
* Log: `0: (bf) r6 = r1 ; R1=ctx() R6_w=ctx()` / `1: (85) call pc+16` / `arg#0 reference type('UNKNOWN ') size cannot be determined: -22` / `Caller passes invalid args into func#1 ('get_set_sk_priority')`.
* Example 2: `st__cgroup_tcp_skb.bpf.o` `server_ingress`, -Os (`needed_tcp_pkt(struct __sk_buff *skb, struct tcphdr *tcph)` global): log `40: (bf) r3 = r7 ; R3_w=mem_or_null(id=1,sz=20)` / `42: (85) call bpf_skb_load_bytes#26` / `R3 type=mem_or_null expected=fp, pkt, pkt_meta, ...`: a global function pointer argument is `PTR_TO_MEM | PTR_MAYBE_NULL` unless tagged `__arg_nonnull`, and a `void *` argument cannot be sized.
* Cause: an inlining decision, not a verifier weakness of 6.12: the argument handling in `btf_prepare_func_args` is the same in 7.2.8 (`btf.c:8199-8210` against 6.12 `btf.c:7770-7790`). The cluster is new in this table because the 7.2.8 run's guest could not load `cgroup_skb` / `cgroup_sock_addr` programs, so they were never in that run's known-good set.
* Repair idea: inline the callee (restructuring; instruction count grows by the callee size minus the call) or add the null check inside the callee (inserted check). The repair evaluation later flips such functions to static linkage instead (`../../../repair/`).

### K20 gcc: map-value pointer idioms the verifier cannot bound (54 instances in 31 programs, all gcc)

* Example: `st__test_map_lock.bpf.o` `bpf_map_lock_test`, gcc-Os (also gcc-O2/-O1 for `profiler1/2/3`, `ksnoop`, `pyperf600_nounroll`, `strobemeta*`, `test_skc_to_unix_sock`, `test_xdp_dynptr`, `bpf_iter_setsockopt_unix`, ...). Source: a counted loop that stores one array element per iteration (bound `VAR_NUM`) into a 68-byte map value.
* Log: gcc strength-reduces the index to a moving pointer: `37: *(u32 *)(r3 +0) = r6 ; R3=map_value(vs=68,off=64)`, `38: r3 += 4`, `39: if r3 != r4 goto pc-3 ; R4=map_value(vs=68,off=68)`; on the path where `r3 == r4` the verifier still takes the back edge and `37: *(u32 *)(r3 +0) = r6` / `invalid access to map value, value_size=68 off=68 size=4` / `R3 min value is outside of the allowed memory range`. Other members of the family: `R3 pointer += pointer prohibited` (`profiler2/3`, `r3 = r6; r3 += r6`), `min value is negative, either use unsigned index`.
* Cause (a hypothesis from the log; `is_branch_taken` is unchanged between the trees, so the same bytecode is expected to be rejected on 7.2.8 too; not verified): the verifier cannot decide `p != end` for two map-value pointers with equal offsets, so the exit path is not the only one explored.
* Repair idea: re-derive the loop from an induction index (`i` in a register, bound check against a constant) instead of the end pointer (restructuring; loop recognition needed).

### K22 arena fetch-and/or/xor atomics at -O0 (3 instances in 3 programs; the 7.2.8 run could not compile `arena_atomics` at -O0)

* Example: `st__arena_atomics.bpf.o` `and` (also `or`, `xor`), clang-21 -O0.
* Bytecode: `ref` uses the non-fetch form `lock *(u64 *)(r1 +0) &= r2`; -O0 keeps the (unused) result in a stack slot and emits `r1 = atomic_fetch_and((u64 *)(r2 + 0), r1)` (opcode 0xdb) on an `addr_space_cast`-ed arena pointer.
* Log: `18: (bf) r2 = addr_space_cast(r2, 0, 1) ; R2_w=arena` / `19: (db) r1 = atomic64_fetch_and((u64 *)(r2 +0), r1)` / `BPF_ATOMIC stores into R2 arena is not allowed`. `atomic_ptr_type_ok()` asks `bpf_jit_supports_insn()`, and the x86 JIT refuses `BPF_{AND,OR,XOR}|BPF_FETCH` in the arena. The same code is in 7.2.8 (`arch/x86/net/bpf_jit_comp.c`), so this is not a 6.12 limit.
* Repair idea: drop the dead fetch (use the non-fetch atomic when the result is unused; zero-cost re-codegen).

### K23 combined stack of main plus callees over 512 bytes (1 instance; 7.2.8 accepts the same bytecode)

* Example: `st__test_tcp_estats.bpf.o` `_dummy_tracepoint`, clang-21 -O0 (tracepoint program; accepted by the 7.2.8 run with 685 instructions processed).
* Log: `stack depth 504+8` / `combined stack size of 2 calls is 528. Too large` (each frame rounded up to 16 with the JIT: 512 + 16).
* Cause: 7.2.8's x86 JIT supports a private stack (`bpf_jit_supports_private_stack()` in `arch/x86/net/bpf_jit_comp.c`), which `bpf_enable_priv_stack()` uses for kprobe/tracepoint/perf_event/raw_tp programs, so only each frame is limited to 512 bytes. 6.12.120's x86 JIT has no such function (the weak default in `core.c` returns false), so main plus callees must fit into 512. Only -O0 code (large frames) is affected in this corpus.
* Repair idea: shrink the frame (stack-slot promotion, as for K04; zero-cost re-codegen for -O0 code).

### K24 global function returning void (5 instances in 2 programs; 7.2.8 accepts)

* Example: `st__arena_htab.bpf.o` `arena_htab_llvm`, clang-21 -Oz (also gcc-O2/-O1/-Os for `arena_htab_asm`). `bpf_arena_htab.h`: `void htab_init(htab_t *htab)` is a global function; `ref` inlines it, -Oz does not.
* Log: `4: (85) call pc+84` / `Global function htab_init() doesn't return scalar. Only those are supported.` / `Caller passes invalid args into func#2 ('htab_init')`. 6.12 `btf.c:7664-7675` requires an int or enum return type; 7.2.8 `btf.c:7975-7995` ("We always accept void or scalars", plus arena pointers).
* Repair idea: BTF-level (give the function prototype an int return) or inline.

## K99 long tail (67 instances, 39 programs)

Same families as the 7.2.8 run's K99 plus new ones; none was analysed individually (instances / programs): `Unreleased reference` -O0/gcc `cpumask_success` 10 / 4; gcc `doesn't point to kptr` / `has no valid kptr` (`cpumask_success`; gcc lacks `__kptr` type tags, a K16-type BTF cause) 10 / 4; `invalid zero-sized read` -O0 (`test_get_xattr`, `test_seg6_loop`) 5 / 3; gcc `invalid indirect access to stack` (`test_sysctl_loop1/2`) 5 / 2 and -O0 `invalid variable-offset read from stack` 2 / 2; `unknown opcode 8d` -O0 (indirect `callx`: `test_bpf_nf`, `test_core_extern`; also in the 7.2.8 run) 3 / 3; clang-17..20 `scx_panda_main` `panda_dispatch` `invalid access to map value ... R0 max value is outside of the allowed memory range` 4 / 1 (a compiler-version regression: clang-21 is fine; scx programs were not in the 7.2.8 run's known-good set); `dereference of modified ctx ptr` `bind6_prog` (-O1/-Os/-Oz, gcc-Os) 4 / 1; `invalid size of register spill` `scx_mitosis` -O1 3 / 3; `last insn is not an exit or jmp` (`verifier_tailcall_jit`, gcc) 3 / 1; `invalid mem access '..._or_null'` at -O0 (`sk_lookup`, `migrate_reuseport`) 2 / 2; `sock_common` / `tcp_sock` access (`test_sock_fields`, Oz/gcc) 3 / 2; `value N makes ... pointer be out of bounds` -O0 2 / 2; `invalid access ... outside of the allowed memory range` -O0 3 / 3; and one-offs: `rbtree_remove node input must be non-owning ref`, `must be referenced or trusted` (`iters_task` gcc-Os), `call to invalid destination` (`test_tcp_hdr_options` gcc-Os), `arg#0 expected pointer to stack or const struct bpf_dynptr` (gcc, `__arg_dynptr` tag lost), `Expected an initialized dynptr as arg #0` (-O0), `R1 invalid mem access 'scalar'` (`migrate_reuseport` -O1), one `caller: ...` state dump (-O0).

## Cause groups (genuine instances only)

The clusters above, summed into groups for summaries. `programs` is the sum of the clusters' distinct-program counts; where a program
appears in two clusters of a group it is counted twice (this affects only the last row: 51 distinct programs).

| group | clusters | instances | programs |
|---|---|---|---|
| Return-value range lost before exit | K03 | 111 | 72 |
| Global function not inlined: argument or return checks | K18, K24 | 85 | 18 |
| Pointer plus a scalar with unbounded minimum | K04 | 60 | 40 |
| gcc map-value pointer idioms | K20 | 54 | 31 |
| Index or size not bounded at the access | K06 | 42 | 36 |
| Packet bound lost | K05 | 36 | 28 |
| gcc type-information and argument-type issues | K16 | 33 | 23 |
| Verification complexity | K11 | 28 | 20 |
| Division/remainder range (6.12 only) | K19 | 28 | 6 |
| Null check against a zero register (6.12 only) | K21 | 26 | 20 |
| Helper size argument with undefined upper half | K07 | 22 | 10 |
| Pointer-to-bool idiom before the NULL check | K09 | 21 | 11 |
| Loop not proven finite; uninitialised loop-carried register | K12, K13 | 27 | 27 |
| Other | K08, K10, K22, K23, K99 | 86 | 54 |
| **total** | | **659** | |
