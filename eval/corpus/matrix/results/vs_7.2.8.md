# What 6.12.120 adds against 7.2.8

Data: `vs_7.2.8_rows.csv` (one row per 6.12 rejection with the 7.2.8 verdict for the same configuration, object and program, and
whether the bytecode is identical in the 7.2.8 run's build and this run's build), `vs_7.2.8_by_config.md`,
`scripts/compare_728.py`. The 7.2.8 side is an earlier run of the same pipeline on a 7.2.8 kernel (built from the repository's
kernel submodule with ePass disabled; a diff of its verifier sources against vanilla 7.2.8 shows an include, an unused helper and a
call that runs after verification, so its verdicts are upstream's). 7.2.8 was **not** re-run for this comparison, and a program that
is not in the 7.2.8 run's known-good set has no 7.2.8 counterpart. That run used 1,131 sources (904 selftests from the 7.2.8 tree)
and a guest that lacked `CGROUP_BPF`, `BPF_LSM`, `FTRACE_SYSCALLS`, `NET_CLS_BPF`, `SCHED_CLASS_EXT` and `/proc/config.gz`.

## 1. Where the 1,171 rejections of 6.12 stand against the 7.2.8 run

| 7.2.8 verdict for the same (configuration, object, program) | rows | of which genuine | note |
|---|---|---|---|
| rejected on 7.2.8 too | 703 | 314 | 457 identical bytecode, 238 bytecode differs (selftest source or header version), 8 no comparable function entry |
| **accepted on 7.2.8** | **51** | 51 | 28 identical bytecode, 16 bytecode differs, 7 no comparable function entry; section 2 |
| program not in the 7.2.8 known-good set (its reference build failed to load, its guest lacked the program type, program absent from the 7.2.8 source) | 410 | 288 | cgroup_sock_addr 73, lsm 71, cgroup_skb 69, tracing 49, tracepoint 46, kprobe 23 ...; clusters K01 81, K18 80, K03 74, K99 49, K02 35, K20 35 |
| the 7.2.8 run could not compile or open the object | 7 | 6 | |

Most of the growth in rejections (916 to 1,171; genuine 417 to 659) is the corpus, not the kernel: the 6.12 guest has a kernel
configuration that loads cgroup, LSM, syscall-tracepoint and sched_ext programs that the 7.2.8 run's guest could not (361 programs
are known-good only on 6.12, see `known_good_compare.md`). On the programs that are known-good in both runs (2,103) the two kernels
reject almost the same set (`vs_7.2.8_by_config.md`): 754 against 725 rejections over 29,993 comparable program-by-configuration
cells, 703 in both, 51 only on 6.12, 22 only on 7.2.8. Per configuration (6.12 / 7.2.8 on the shared programs): -O0 459 / 466,
-O1 13 / 15, -Os 0 / 0, -Oz 5 / 2, gcc-O2 76 / 70, gcc-O1 67 / 61, gcc-Os 89 / 79, c17 13 / 7, c18 13 / 7, c19 15 / 14, c20 0 / 0,
v1 2 / 2, v2 2 / 2, v3 0 / 0, -O3 0 / 0.

## 2. The 51 rejections whose counterpart is accepted on 7.2.8

| cluster | rows | programs | bytecode identical | explanation (from the kernel sources) |
|---|---|---|---|---|
| K19 DIV/MOD range | 28 | 6 | 25 of 28 (3 gcc `cpufreq` rows have no comparable function entry; same `w4 /= 200` pattern) | 6.12 `adjust_scalar_min_max_vals` has no `BPF_DIV`/`BPF_MOD` case (falls to `mark_reg_unknown`); 7.2.8 has `scalar{,32}_min_max_{u,s}{div,mod}` (`verifier.c:14117-14330`, `14817-14850`). `epbt/eptp` `mem2`, `msan`, `uninit1`, `test_spill` (`r %= 10/20` followed by a 32-bit compare, clang-17/18, gcc) and bcc `cpufreq do_sample` (`w /= 200`, clang-17/18/19/-Oz, gcc) |
| K21 NULL check against a zero register | 11 | 9 | 0 of 11 (4 no comparable entry, 7 bytecode differs) | 7.2.8 `check_cond_jmp_op` accepts `JEQ/JNE rX, rY` as a null check when `rY` is known 0 (`bpf_register_is_null`, `verifier.c:16336-16360`); 6.12 only handles the immediate form (`verifier.c:16142-16148`). gcc emits the register form. libbpf-bootstrap `handle_exec` / `bootstrap` prog (ringbuf), `bpf_iter_tcp4`, `cgrp_kfunc_success` x3, `task_kfunc_success` x2, `local_kptr_stash` |
| K23 combined stack > 512 | 1 | 1 | yes | 7.2.8's x86 JIT has `bpf_jit_supports_private_stack()`, used by `bpf_enable_priv_stack()` for tracepoint/kprobe/perf_event/raw_tp programs (frames checked one by one); 6.12.120's has none, so main (504) plus callee (8) are rounded to 512 + 16 = 528: `test_tcp_estats` `_dummy_tracepoint` -O0 |
| K24 global function returning void | 1 | 1 | no | 6.12 `btf_prepare_func_args` demands an int/enum return (`btf.c:7664-7675`); 7.2.8 accepts void and arena pointers (`btf.c:7975-7995`): `arena_htab_llvm` -Oz (`void htab_init()`) |
| not explained | 10 | 7 | 2 of 10 | K04 `iters` `iter_nested_iters`/`iter_subprog_iters` (gcc, 5 rows, `scalar()` index after an iterator loop; bytecode differs between the trees) and `test_tcp_custom_syncookie` -Oz (1 row, bytecode differs); K06 bcc `fsdist` `file_read_exit` -O0 (1 row, **identical bytecode**: `log2l` expanded with 4-byte stack slots, `r2 += r1` unbounded on 6.12 only; cause not identified); K11 `xdp_trafficgen` `xdp_redirect_update_port` -O1 (**identical bytecode**: 6.12 runs into 1,000,001 instructions, 7.2.8 needed 82; the log shows the loop-carried scalar id growing every iteration, `id=333313, 333314, ...`, the responsible change was not found) and `strobemeta` `on_event` -O1 (bytecode differs; 6.12 over 1M instructions, 7.2.8 170,841); K99 `dynptr_fail` `dynptr_invalidate_slice_success` -O0 (bytecode differs) |

41 of the 51 rows (80%) are explained by one of three verifier or JIT features that 6.12.120 lacks (DIV/MOD range tracking,
null check against a zero register, x86 private stack) or by the void-return rule; K19 and K21 are the two largest groups (39 rows).
The 7.2.8-side claims are source reading; the tree has no upstream git history, so upstream commits are not named here (the
upstream commits behind the version-induced corpus are listed with that corpus, see `../../README.md`).

## 3. The other direction: rejected on 7.2.8, accepted on 6.12 (22 cells over the shared programs)

-O0 10 (`bpf_iter_*` and `test_overhead` `invalid mem access 'scalar'`, `send_signal_*` x3 `Possibly NULL pointer passed to trusted R1`;
bytecode differs), -O1 4 (`send_signal_*` x3, and `test_cls_redirect` `BPF program is too large` on **identical bytecode**: 7.2.8 hits
1,000,001 instructions, 6.12 verifies it in 834,548), gcc 8 (`bpf_iter_tasks` `dump_task_sleepable` x3 complexity / map-value bound,
`bpf_dctcp_init`, `bpf_iter_netlink`, `send_signal_*` x3 -Os; bytecode differs). Only one of the 22 has identical bytecode
(`test_cls_redirect` -O1), so almost all of these are source differences between the trees. Together with `xdp_trafficgen` and
`strobemeta` above, complexity results go both ways: near the 1M-instruction limit the outcome depends on pruning details of each
kernel, not on a monotone improvement (the cost-across-kernels measurement is in `../../../cost/`).

## 4. Other differences that are not rejections of known-good programs

* Known-good set 2,645 against 2,949 (`known_good_compare.md`): 526 of the 7.2.8 run's programs belong to selftest sources that do
  not exist in the 6.12 tree (183 sources missing in total), 278 are programs absent from the 6.12 version of an existing source,
  34 are rejected or fail to load on 6.12 (`epbt/eptp mask.c`: `r0 %= 10` then `a[t]`, the **reference build itself** hits K19;
  `test_tc_tunnel` x19, `test_tc_edt`, `test_xdp_meta` x2: libbpf load errors without a verifier log; `test_helper_restricted` x4:
  bpf_timer in tracing programs; `test_global_func7`: void return = K24; `rcu_read_lock`, `rbtree_fail`, `preempt_lock`: newer
  kfunc or verifier checks; `refcounted_kptr` x2: needs the `bpf_testmod` module); 361 programs are known-good only on 6.12
  (bcc syscall tracepoints 40: `FTRACE_SYSCALLS`, scx struct_ops 67: sched_ext, cgroup and LSM selftests, ...).
* The 7.2.8 run's guest lacked kernel options (`CGROUP_BPF`, `BPF_LSM`, `FTRACE_SYSCALLS`, `NET_CLS_BPF`, `SCHED_CLASS_EXT`, no
  `/proc/config.gz`); that is the reason for most of the "not in the 7.2.8 known-good set" rows. The guests of this evaluation have
  them (see `../../../kernels/`).
