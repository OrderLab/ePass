# Most expensive accepted programs and the named programs, across four kernels

Kernels: 6.6.163, 6.12.120, 6.18.66, 7.2.8 (hook off). Same loader, same objects (`cost_across_kernels.md`). Ratios are new/old kernel for programs accepted on both.


## BCF dataset (10,358 programs): each kernel's own 100 most expensive accepted programs


**top 100 on 6.6**: 100 programs, 13 distinct bytecodes; accepted on all four: 100

| kernel | accepted | complexity-rejected | other/absent | median insns (accepted) | max | sum |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 | 100 | 0 | 0 | 54545.000 | 268575 | 5776014 |
| 6.12 | 100 | 0 | 0 | 21957.000 | 117665 | 2447885 |
| 6.18 | 100 | 0 | 0 | 27394.000 | 312780 | 5497459 |
| 7.2.8 | 100 | 0 | 0 | 26103.000 | 400490 | 5906803 |

ratio over the programs accepted on all four:

| step | n | p10 | median | p90 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 -> 6.12 | 100 | 0.312 | 0.331 | 0.588 | 0.312 | 1.174 |
| 6.12 -> 6.18 | 100 | 1.003 | 1.235 | 2.941 | 1.001 | 5.694 |
| 6.18 -> 7.2.8 | 100 | 0.876 | 1.000 | 1.034 | 0.162 | 1.343 |

**top 100 on 6.12**: 100 programs, 32 distinct bytecodes; accepted on all four: 70

| kernel | accepted | complexity-rejected | other/absent | median insns (accepted) | max | sum |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 | 100 | 0 | 0 | 37881.000 | 268575 | 4078916 |
| 6.12 | 100 | 0 | 0 | 50699.000 | 117665 | 5289390 |
| 6.18 | 100 | 0 | 0 | 300391.000 | 635490 | 40619926 |
| 7.2.8 | 70 | 30 | 0 | 328848.000 | 874253 | 30520516 |

ratio over the programs accepted on all four:

| step | n | p10 | median | p90 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 -> 6.12 | 70 | 1.160 | 1.596 | 1.701 | 0.438 | 1.736 |
| 6.12 -> 6.18 | 70 | 5.493 | 5.694 | 8.937 | 1.965 | 9.544 |
| 6.18 -> 7.2.8 | 70 | 0.960 | 1.122 | 1.551 | 0.162 | 1.629 |

**top 100 on 6.18**: 100 programs, 31 distinct bytecodes; accepted on all four: 70

| kernel | accepted | complexity-rejected | other/absent | median insns (accepted) | max | sum |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 | 100 | 0 | 0 | 35407.000 | 268575 | 3454718 |
| 6.12 | 100 | 0 | 0 | 46630.500 | 117665 | 4520850 |
| 6.18 | 100 | 0 | 0 | 438736.000 | 635490 | 44788074 |
| 7.2.8 | 70 | 30 | 0 | 498847.000 | 874253 | 39797627 |

ratio over the programs accepted on all four:

| step | n | p10 | median | p90 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 -> 6.12 | 70 | 1.122 | 1.247 | 1.631 | 0.438 | 1.676 |
| 6.12 -> 6.18 | 70 | 8.063 | 9.552 | 12.498 | 2.658 | 17.049 |
| 6.18 -> 7.2.8 | 70 | 1.099 | 1.407 | 1.629 | 0.162 | 1.728 |

**top 100 on 7.2.8**: 100 programs, 39 distinct bytecodes; accepted on all four: 100

| kernel | accepted | complexity-rejected | other/absent | median insns (accepted) | max | sum |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 | 100 | 0 | 0 | 33199.500 | 41796 | 2989521 |
| 6.12 | 100 | 0 | 0 | 33353.000 | 61817 | 3666597 |
| 6.18 | 100 | 0 | 0 | 250902.000 | 580463 | 32493209 |
| 7.2.8 | 100 | 0 | 0 | 548884.000 | 874253 | 59805376 |

ratio over the programs accepted on all four:

| step | n | p10 | median | p90 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 -> 6.12 | 100 | 0.988 | 1.211 | 1.606 | 0.977 | 1.642 |
| 6.12 -> 6.18 | 100 | 5.988 | 9.106 | 12.111 | 5.843 | 17.049 |
| 6.18 -> 7.2.8 | 100 | 1.390 | 2.115 | 2.588 | 1.186 | 3.627 |

The search set `bcf100.tsv` (top 100 on 6.12) equals this run's 6.12 top 100: True (|search set|=100, |this run|=100, common 100).


## Known-good reference set of the compiler matrix (2645 programs, 690 objects): each kernel's own 100 most expensive accepted programs

A program that a kernel does not accept for another reason (missing kfunc on 6.6, renamed kfunc on 7.2.8: the objects were built against 6.12 headers) is counted under other/absent.


**top 100 on 6.6**: 100 programs, 94 distinct bytecodes; accepted on all four: 74

| kernel | accepted | complexity-rejected | other/absent | median insns (accepted) | max | sum |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 | 100 | 0 | 0 | 9783.500 | 837487 | 6022327 |
| 6.12 | 100 | 0 | 0 | 9465.500 | 837487 | 5537476 |
| 6.18 | 82 | 0 | 18 | 9689.500 | 837487 | 5350403 |
| 7.2.8 | 74 | 0 | 26 | 13483.000 | 837487 | 5495144 |

ratio over the programs accepted on all four:

| step | n | p10 | median | p90 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 -> 6.12 | 74 | 0.902 | 1.000 | 1.008 | 0.004 | 1.342 |
| 6.12 -> 6.18 | 74 | 1.000 | 1.000 | 1.069 | 0.124 | 1.640 |
| 6.18 -> 7.2.8 | 74 | 0.972 | 1.000 | 1.041 | 0.197 | 1.776 |

**top 100 on 6.12**: 100 programs, 95 distinct bytecodes; accepted on all four: 57

| kernel | accepted | complexity-rejected | other/absent | median insns (accepted) | max | sum |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 | 78 | 0 | 22 | 17022.000 | 837487 | 5481292 |
| 6.12 | 100 | 0 | 0 | 16245.000 | 837487 | 7438139 |
| 6.18 | 82 | 0 | 18 | 18457.000 | 837487 | 7321385 |
| 7.2.8 | 62 | 0 | 38 | 20119.500 | 837487 | 5579190 |

ratio over the programs accepted on all four:

| step | n | p10 | median | p90 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 -> 6.12 | 57 | 0.960 | 1.000 | 1.007 | 0.602 | 1.342 |
| 6.12 -> 6.18 | 57 | 1.000 | 1.000 | 1.147 | 0.124 | 1.640 |
| 6.18 -> 7.2.8 | 57 | 0.961 | 1.000 | 1.197 | 0.197 | 1.776 |

**top 100 on 6.18**: 100 programs, 94 distinct bytecodes; accepted on all four: 69

| kernel | accepted | complexity-rejected | other/absent | median insns (accepted) | max | sum |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 | 75 | 0 | 25 | 17022 | 837487 | 5791871 |
| 6.12 | 100 | 0 | 0 | 13815.500 | 837487 | 7238216 |
| 6.18 | 100 | 0 | 0 | 13923.500 | 837487 | 7351093 |
| 7.2.8 | 75 | 0 | 25 | 17022 | 837487 | 5600781 |

ratio over the programs accepted on all four:

| step | n | p10 | median | p90 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 -> 6.12 | 69 | 0.962 | 1.000 | 1.005 | 0.004 | 1.342 |
| 6.12 -> 6.18 | 69 | 1.000 | 1.000 | 1.082 | 0.124 | 1.640 |
| 6.18 -> 7.2.8 | 69 | 0.975 | 1.000 | 1.046 | 0.197 | 1.776 |

**top 100 on 7.2.8**: 100 programs, 92 distinct bytecodes; accepted on all four: 92

| kernel | accepted | complexity-rejected | other/absent | median insns (accepted) | max | sum |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 | 92 | 0 | 8 | 5669.000 | 837487 | 5777635 |
| 6.12 | 100 | 0 | 0 | 6149.500 | 837487 | 5391446 |
| 6.18 | 100 | 0 | 0 | 6179.000 | 837487 | 5446821 |
| 7.2.8 | 100 | 0 | 0 | 5835.000 | 837487 | 5619903 |

ratio over the programs accepted on all four:

| step | n | p10 | median | p90 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| 6.6 -> 6.12 | 92 | 0.965 | 1.000 | 1.334 | 0.004 | 1.734 |
| 6.12 -> 6.18 | 92 | 1.000 | 1.000 | 1.067 | 0.815 | 1.640 |
| 6.18 -> 7.2.8 | 92 | 0.886 | 1.000 | 1.000 | 0.443 | 1.776 |

The search set `ref100all.tsv` (top 100 known-good on 6.12) equals this run's 6.12 top 100: False (common 86 of 100).


## Three named programs, and the complexity rows of the compiler matrix (28 rows)

| program (clang 21 -O1) | 6.6 | 6.12 | 6.18 | 7.2.8 |
|---|---:|---:|---:|---:|
| xdp_trafficgen -O1 (xdp_redirect_update_port) | 1000001 (cplx) | 1000001 (cplx) | 82 (ok) | 82 (ok) |
| test_cls_redirect -O1 (cls_redirect) | 1000001 (cplx) | 834548 (ok) | 1000001 (cplx) | 1000001 (cplx) |
| strobemeta -O1 (on_event) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) |

7.2.8 numbers measured earlier (82 for xdp_trafficgen, 1,000,001 for test_cls_redirect) are reproduced; an earlier 7.2.8 figure for strobemeta (170,841) came from a different build of the source, a different bytecode from the object used here; on this object all four kernels hit the limit.


Complexity rows of the compiler matrix (28 rows = `search/sets/cx.tsv`):

| config object / program | 6.6 | 6.12 | 6.18 | 7.2.8 |
|---|---:|---:|---:|---:|
| c21-O0 epbt__test_asm_easy / prog | 294945 (cplx) | 294945 (cplx) | 294945 (cplx) | 215 (rej) |
| c21-O0 st__loop6 / trace_virtqueue_add_sgs | 287 (rej) | 281343 (cplx) | 281387 (cplx) | 281387 (cplx) |
| c21-O0 st__test_cls_redirect_dynptr / cls_redirect | 2574 (rej) | 77674 (cplx) | 77674 (cplx) | 77674 (cplx) |
| c21-O0 st__test_cls_redirect_subprogs / cls_redirect | 314912 (cplx) | 314740 (cplx) | 377894 (cplx) | 384438 (cplx) |
| c21-O1 st__pyperf600_nounroll / on_event | 104237 (cplx) | 104244 (cplx) | 104257 (cplx) | 104257 (cplx) |
| c21-O1 st__strobemeta / on_event | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) |
| c21-O1 xdptools__xdp-trafficgen_xdp_trafficgen / xdp_redirect_update_port | 1000001 (cplx) | 1000001 (cplx) | 82 (ok) | 82 (ok) |
| gcc-O2 epbt__loop2 / prog | 44037 (cplx) | 44037 (cplx) | 44037 (cplx) | 44037 (cplx) |
| gcc-O2 eptp__loop2 / prog | 44037 (cplx) | 44037 (cplx) | 44037 (cplx) | 44037 (cplx) |
| gcc-O2 st__bpf_iter_unix / dump_unix | 21 (rej) | 110535 (cplx) | 43 (rej) | 43 (rej) |
| gcc-O2 st__cpumask_success / test_global_mask_nested_deep_rcu | 65534 (cplx) | 65534 (cplx) | 65534 (cplx) | 65534 (cplx) |
| gcc-O2 st__pyperf100 / on_event | 56704 (rej) | 58833 (rej) | 58878 (rej) | 58807 (rej) |
| gcc-O2 st__pyperf180 / on_event | 105904 (rej) | 116175 (rej) | 116237 (rej) | 116169 (rej) |
| gcc-O2 st__strncmp_bench / strncmp_no_helper | 30727 (cplx) | 30727 (cplx) | 30727 (cplx) | 30727 (cplx) |
| gcc-O2 st__strobemeta / on_event | 296590 (rej) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) |
| gcc-O2 st__strobemeta_nounroll1 / on_event | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) |
| gcc-O2 st__strobemeta_nounroll2 / on_event | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) |
| c21-Oz st__pyperf600_nounroll / on_event | 99595 (cplx) | 99595 (cplx) | 99602 (cplx) | 99602 (cplx) |
| gcc-O1 epbt__loop2 / prog | 44037 (cplx) | 44037 (cplx) | 44037 (cplx) | 44037 (cplx) |
| gcc-O1 eptp__loop2 / prog | 44037 (cplx) | 44037 (cplx) | 44037 (cplx) | 44037 (cplx) |
| gcc-O1 st__bpf_iter_unix / dump_unix | 25 (rej) | 93389 (cplx) | 47 (rej) | 47 (rej) |
| gcc-O1 st__strobemeta_bpf_loop / on_event | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) |
| gcc-Os epbt__loop2 / prog | 65543 (cplx) | 65543 (cplx) | 65543 (cplx) | 65543 (cplx) |
| gcc-Os eptp__loop2 / prog | 65543 (cplx) | 65543 (cplx) | 65543 (cplx) | 65543 (cplx) |
| gcc-Os st__cpumask_success / test_global_mask_nested_deep_array_rcu | 135138 (cplx) | 135138 (cplx) | 135138 (cplx) | 135138 (cplx) |
| gcc-Os st__pyperf600_nounroll / on_event | 107714 (cplx) | 107714 (cplx) | 107720 (cplx) | 107720 (cplx) |
| gcc-Os xdptools__xdp-forward_xdp_forward / xdp_fwd_fib_direct | 35519 (cplx) | 35519 (cplx) | 35519 (cplx) | 35519 (cplx) |
| gcc-Os xdptools__xdp-forward_xdp_forward / xdp_fwd_fib_full | 35519 (cplx) | 35519 (cplx) | 35519 (cplx) | 35519 (cplx) |

status pattern over the 28 rows (6.6, 6.12, 6.18, 7.2.8): cplx/cplx/cplx/cplx: 19; rej/cplx/cplx/cplx: 3; rej/cplx/rej/rej: 2; rej/rej/rej/rej: 2; cplx/cplx/cplx/rej: 1; cplx/cplx/ok/ok: 1

