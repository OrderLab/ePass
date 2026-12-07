# The core before and after the landing of its defect fixes and call/callback support (Linux 6.12.120 and 6.6.163)

Columns: p0 = the repository's core at the commit before the landing, with the repository's libbpf hook; a1 = after the first
landing step; b9 = the final landed tree with the landed hook. A middle state between a1 and b9 gave the same row as b9 in every
table below (per program the same outcome, fallback reason, output length and verdict, the same differential-test file, and
byte-identical outputs for the 418 probe programs and for 2,562 known-good inputs replayed on the host).

Loader: the veristat flavour linked with the libbpf of the `third-party/ePass-libbpf` submodule (static); the control is the same
loader with ePass off. Every verdict is the kernel's. Tables are made by `../matrix/scripts/ba_table.py` from the per-program
comparison CSVs of `../matrix/scripts/epass_cmp.py` (one CSV per column); the differential test is the original-versus-output
harness (`../matrix/scripts/run_difftest.sh`). The per-program CSVs are not staged.

## Linux 6.12.120: known-good set of the compiler matrix (2,645 programs)

| | kg612_p0 | kg612_a1 | kg612_b9 |
|---|---|---|---|
| programs in the list | 2645 | 2645 | 2645 |
| accepted with ePass off | 2569 | 2569 | 2569 |
| compiled (of those) | 2012 | 2552 | 2569 |
| fallback (of those) | 557 | 17 | 0 |
| no ePass outcome logged | 0 | 0 | 0 |
| **regressions** | 4 | 0 | 0 |
| control rejects, ePass output accepted | 0 | 0 | 0 |
| fallback: bpf-to-bpf call | 300 | 0 | 0 |
| fallback: call argument register is uninitialized | 106 | 0 | 0 |
| fallback: ld_imm64 of a function | 62 | 0 | 0 |
| fallback: read of an uninitialized register | 54 | 0 | 0 |
| fallback: may_goto | 15 | 0 | 0 |
| fallback: reserved fields in mov | 14 | 0 | 0 |
| fallback: no stack space for ePass slots | 0 | 11 | 0 |
| fallback: combined stack of a call chain could exceed 512 bytes | 0 | 6 | 0 |
| fallback: write to r10 or an invalid register | 6 | 0 | 0 |

## Linux 6.6.163: known-good set of the 6.6 compiler matrix (2,051 programs)

| | kg66_p0 | kg66_a1 | kg66_b9 |
|---|---|---|---|
| programs in the list | 2051 | 2051 | 2051 |
| accepted with ePass off | 1980 | 1980 | 1980 |
| compiled (of those) | 1648 | 1966 | 1980 |
| fallback (of those) | 332 | 14 | 0 |
| no ePass outcome logged | 0 | 0 | 0 |
| **regressions** | 0 | 0 | 0 |
| control rejects, ePass output accepted | 0 | 0 | 0 |
| fallback: bpf-to-bpf call | 184 | 0 | 0 |
| fallback: call argument register is uninitialized | 63 | 0 | 0 |
| fallback: ld_imm64 of a function | 45 | 0 | 0 |
| fallback: read of an uninitialized register | 39 | 0 | 0 |
| fallback: no stack space for ePass slots | 0 | 9 | 0 |
| fallback: combined stack of a call chain could exceed 512 bytes | 0 | 5 | 0 |
| fallback: write to r10 or an invalid register | 1 | 0 | 0 |

## Linux 6.12.120: BCF, all 10,358 programs of the BCF dataset (6,862 accepted with ePass off)

| | bcf_p0 | bcf_a1 | bcf_b9 |
|---|---|---|---|
| programs in the list | 10358 | 10358 | 10358 |
| accepted with ePass off | 6862 | 6862 | 6862 |
| compiled (of those) | 6847 | 6862 | 6862 |
| fallback (of those) | 15 | 0 | 0 |
| no ePass outcome logged | 0 | 0 | 0 |
| **regressions** | 1300 | 0 | 0 |
| control rejects, ePass output accepted | 0 | 272 | 272 |
| fallback: bpf-to-bpf call | 14 | 0 | 0 |
| fallback: read of an uninitialized register | 1 | 0 | 0 |

## Differential test, 6.12.120 (the original-versus-output harness, 684 known-good objects, 3,228 programs, 12 inputs each, maps compared)

* p0:
    status: {'SKIP_TYPE': 1536, 'EQUAL': 882, 'SKIP_LOAD_A': 487, 'SKIP_NOEPASS': 258, 'SKIP_RUN': 33, 'NONDET_PARTIAL': 21, 'NONDET': 6, 'LOAD_B_FAIL': 3, 'MISMATCH_NONDET_HELPER': 2}
    EQUAL programs: 882 in 255 objects, 10584 equal input runs; by type: {'socket_filter': 290, 'sched_cls': 193, 'xdp': 166, 'raw_tp': 140, 'cgroup_skb': 57, 'syscall': 19, 'lwt_xmit': 7, 'flow_dissector': 6, 'lwt_in': 2, 'lwt_out': 1, 'sched_act': 1}
     RESULT epbt__exit.bpf.o prog xdp MISMATCH_NONDET_HELPER 2 epass=12->12 input=1 why=2 a.err=0 b.err=0 a.ret=0 b.ret=0x3 a.len=14 b.len=14
     RESULT scx__scx_mitosis_mitosis.bpf.o apply_cell_config syscall LOAD_B_FAIL 0 err=-13
     RESULT st__exceptions.bpf.o exception_ext_mod_cb_runtime sched_cls LOAD_B_FAIL 0 err=-22
     RESULT st__exceptions_fail.bpf.o reject_exception_cb_type_4 sched_cls LOAD_B_FAIL 0 err=-22
     RESULT st__verifier_bounds.bpf.o reg_equal_const sched_cls MISMATCH_NONDET_HELPER 3 epass=15->14 input=2 why=3 a.err=0 b.err=0 a.ret=0 b.ret=0 a.len=1200 b.len=1200
* a1:
    status: {'SKIP_TYPE': 1536, 'EQUAL': 1121, 'SKIP_LOAD_A': 487, 'NONDET_PARTIAL': 36, 'SKIP_RUN': 33, 'NONDET': 9, 'SKIP_NOEPASS': 4, 'MISMATCH_NONDET_HELPER': 2}
    EQUAL programs: 1121 in 304 objects, 13452 equal input runs; by type: {'socket_filter': 346, 'sched_cls': 292, 'raw_tp': 191, 'xdp': 181, 'cgroup_skb': 65, 'syscall': 29, 'lwt_xmit': 7, 'flow_dissector': 6, 'lwt_in': 2, 'lwt_out': 1, 'sched_act': 1}
     RESULT bcc__softirqs.bpf.o softirq_exit raw_tp MISMATCH_NONDET_HELPER 12 epass=106->121 map contents differ (3 maps)
     RESULT epbt__exit.bpf.o prog xdp MISMATCH_NONDET_HELPER 3 epass=12->12 input=2 why=2 a.err=0 b.err=0 a.ret=0x3 b.ret=0 a.len=1200 b.len=1200
* b9:
    status: {'SKIP_TYPE': 1536, 'EQUAL': 1125, 'SKIP_LOAD_A': 487, 'NONDET_PARTIAL': 37, 'SKIP_RUN': 33, 'NONDET': 10}
    EQUAL programs: 1125 in 307 objects, 13500 equal input runs; by type: {'socket_filter': 346, 'sched_cls': 296, 'raw_tp': 191, 'xdp': 181, 'cgroup_skb': 65, 'syscall': 29, 'lwt_xmit': 7, 'flow_dissector': 6, 'lwt_in': 2, 'lwt_out': 1, 'sched_act': 1}

## Callback and function-reference programs of the 6.12 known-good set (b9)

| kind | programs | control accepts | compiled | fallback | accepted after ePass | regression | difftest EQUAL | difftest MISMATCH | no test_run (SKIP_TYPE) |
|---|---|---|---|---|---|---|---|---|---|
| bpf_loop | 36 | 36 | 36 | 0 | 36 | 0 | 13 | 0 | 22 |
| bpf_rbtree_add_impl | 22 | 22 | 22 | 0 | 22 | 0 | 22 | 0 | 0 |
| callback calls a subprogram | 4 | 4 | 4 | 0 | 4 | 0 | 0 | 0 | 4 |
| callback shared by >=2 references | 20 | 20 | 20 | 0 | 20 | 0 | 10 | 0 | 9 |
| ctx is a frame address | 27 | 27 | 27 | 0 | 27 | 0 | 10 | 0 | 16 |
| exception callback | 3 | 3 | 3 | 0 | 3 | 0 | 2 | 0 | 1 |
| find_vma | 2 | 2 | 2 | 0 | 2 | 0 | 1 | 0 | 1 |
| for_each_map_elem | 7 | 7 | 7 | 0 | 7 | 0 | 3 | 0 | 4 |
| timer_set_callback | 11 | 11 | 11 | 0 | 11 | 0 | 3 | 0 | 8 |
| user_ringbuf_drain | 3 | 3 | 3 | 0 | 3 | 0 | 0 | 0 | 3 |
| ALL with a function reference or exception callback | 83 | 83 | 83 | 0 | 83 | 0 | 44 | 0 | 38 |


Pristine (p0) for comparison:

| kind | programs | control accepts | compiled | fallback | accepted after ePass | regression | difftest EQUAL | difftest MISMATCH | no test_run (SKIP_TYPE) |
|---|---|---|---|---|---|---|---|---|---|
| bpf_loop | 36 | 36 | 0 | 36 | 0 | 0 | 0 | 0 | 22 |
| bpf_rbtree_add_impl | 22 | 22 | 0 | 22 | 0 | 0 | 0 | 0 | 0 |
| callback calls a subprogram | 4 | 4 | 0 | 4 | 0 | 0 | 0 | 0 | 4 |
| callback shared by >=2 references | 20 | 20 | 0 | 20 | 0 | 0 | 0 | 0 | 9 |
| ctx is a frame address | 27 | 27 | 0 | 27 | 0 | 0 | 0 | 0 | 16 |
| exception callback | 3 | 3 | 3 | 0 | 0 | 3 | 0 | 2 | 1 |
| find_vma | 2 | 2 | 0 | 2 | 0 | 0 | 0 | 0 | 1 |
| for_each_map_elem | 7 | 7 | 0 | 7 | 0 | 0 | 0 | 0 | 4 |
| timer_set_callback | 11 | 11 | 0 | 11 | 0 | 0 | 0 | 0 | 8 |
| user_ringbuf_drain | 3 | 3 | 0 | 3 | 0 | 0 | 0 | 0 | 3 |
| ALL with a function reference or exception callback | 83 | 83 | 3 | 80 | 0 | 3 | 0 | 2 | 38 |


## Linux 6.12.120: the repository's own core-rs/bpftests 

30 of the 34 `.c` files build with `clang -O2 -g -target bpf` on this host (lsm, map1, tailcall, tailcall_us need headers that are not installed). Control (ePass off) accepts 24.

| | bt_p0 | bt_b8 | bt_b9 |
|---|---|---|---|
| accepted with ePass off | 24 | 24 | 24 |
| compiled (of those) | 23 | 24 | 24 |
| fallback (of those) | 1 (`bpf-to-bpf call`: localcall) | 0 | 0 |
| regressions | 0 | 0 | 0 |
| other fallbacks (control-rejected) | `ecall` (asm.c) | `ecall` (asm.c) | `ecall` (asm.c) |

## Linux 6.12.120: tracexec and Calico probe set (480 programs)

| | a1 (Part A) | b8 | b9 |
|---|---|---|---|
| tracexec release (150): compiled / fallback | 102 / 48 | 150 / 0 | 150 / 0 |
| tracexec release: regressions / control-rejected now accepted | 0 / 0 | 8 / 8 | 8 / 8 |
| tracexec debug (150): compiled / fallback | 90 / 60 | 118 / 32 | 118 / 32 |
| tracexec debug: regressions | 0 | 0 | 0 |
| Calico debug (180): compiled / fallback (all 30 control-rejected) | 150 / 30 | 150 / 30 | 150 / 30 |

The 8 tracexec regressions are E2BIG (more than 1,000,000 verified instructions after ePass; the originals verify at 923,889-928,009).
