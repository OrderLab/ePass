# Verification cost of the same objects on 6.6.163, 6.12.120, 6.18.66 and 7.2.8

All tables name the kernels. Same stock static loader on all four (`$EVAL_VERISTAT`, libbpf 1.8), same driver (`lib/vrun.py`), same object files, same day. Extra kernels used to locate the changes (6.14.11, 6.15.11, 6.17.13 and patched 6.14.11) are in `pinning.md`.
7.2.8 = the project kernel tree with the ePass hook off. A diff of its verifier sources against upstream 7.2.8 showed four small additions (an include, an unused helper, a blank line, a call that runs after verification); the numbers were not re-measured on a vanilla 7.2.8 build.

Status of a program on a kernel: **ok** = accepted; **cplx** = rejected for complexity (`BPF program is too large`, `The sequence of 8193 jumps is too complex`; the stack-depth message `combined stack size ... Too large` is not counted); **loop** = `infinite loop detected`; **rej** = any other verifier rejection; **noload** = no verifier log (libbpf/pre-verifier failure); **absent** = the object has no row (it did not open). "insns" = the verifier's `processed N insns` (for a rejected program the count at the rejection; 1,000,001 = limit reached). A rejection class is read from the last lines of the verifier log of each failing program (`results/raw/<set>.<guest>.faillog`).
Sets: `bcf` = the BCF dataset's 1,588 objects / 10,358 programs; `ref` = the compiler matrix's reference objects (690 objects, 3,359 programs; its known-good list = 2,645 of them); `cx` = the 27 objects of the compiler matrix's complexity rows (28 rows) plus c21-O1 `test_cls_redirect`; `tracexec` = the 30 tracexec objects. The raw per-program rows are `results/raw/*.csv`; ratio data per program `results/tables/ratios_<set>.csv`.

## Summary

**Verdicts (complexity = `BPF program is too large` or `8193 jumps`).**

| set | programs | accepted 6.6 / 6.12 / 6.18 / 7.2.8 | complexity-rejected 6.6 / 6.12 / 6.18 / 7.2.8 |
|---|---:|---|---|
| BCF dataset (calico, cilium, ...) | 10,358 | 6,750 / 6,862 / 6,862 / 6,791 | 0 / 0 / 0 / 30 (8 distinct bytecodes) |
| Known-good reference set of the compiler matrix (all programs of its 690 objects) | 3,359 | 2,324 / 2,645 / 2,624 / 2,166 | 2 / 2 / 2 / 2 (the same two: `verifier_loops1:loop_after_a_conditional_jump` and `verifier_search_pruning:short_loop1`, selftests meant to be rejected) |
| Complexity rows of the compiler matrix + the 3 named programs | 81 | 34 / 40 / 41 / 42 | 22 / 26 / 24 / 23 |
| tracexec (the 30 tracexec objects x 10 programs) | 300 | 188 / 244 / 180 / 180 | 112 / 56 / 120 / 120 |

(The reference set differences between kernels, e.g. 2,645 -> 2,166 on 7.2.8, are not complexity: the objects were built for 6.12 headers; 29/22 programs of the 6.6/7.2.8 runs have no row because their object does not open.)

**Instructions processed, BCF set, programs accepted on all four kernels (6,678): median 6,888 (6.6) / 7,668 (6.12) / 11,066 (6.18) / 8,483 (7.2.8).**
The 100 most expensive accepted BCF programs of each kernel (each kernel's own top 100; 13 to 39 distinct bytecodes, mostly `calico_tc_skb_new_flow_entrypoint`): median
54,545 (6.6, max 268,575) / 50,699 (6.12, max 117,665) / 438,736 (6.18, max 635,490) / 548,884 (7.2.8, max 874,253). On the 6.18 top 100 the 6.12 median is 46,630 and the 6.18 median 438,736 (x9.6).

**Ratio of instructions processed between consecutive kernels, BCF, programs accepted on both (new/old):**

| step | n | p10 | median | p90 | max | acyclic CFG median (n) | CFG-cycle median (n) | old >= 50,000 insns: median (n) |
|---|---:|---:|---:|---:|---:|---|---|---|
| 6.6 -> 6.12 | 6,750 | 0.554 | 0.995 | 1.252 | 1.84 | 0.998 (2,105) | 0.879 (4,645) | 0.384 (54) |
| 6.12 -> 6.18 | 6,862 | 1.009 | **1.560** | 4.852 | 17.05 | 1.329 (2,106) | 1.582 (4,756) | **8.06 (57)** |
| 6.18 -> 7.2.8 | 6,790 | 0.571 | 0.970 | 1.189 | 3.63 | 0.915 (2,064) | 0.986 (4,726) | 1.05 (1,158) |

Known-good reference programs: the same ratios are 1.000 at p10, median and p90 for all three steps (n = 2,314 / 2,616 / 2,162); the extremes (0.004 .. 2.75) are single programs.

**Programs that cross the limit** (full lists in `crossings.md`):
6.6 -> 6.12: tracexec 64 programs rejected -> accepted, 8 accepted -> rejected (the clang-21 release builds of de25344 and e50de2f, 995,966-997,865 insns on 6.6.163); complexity rows: test_cls_redirect -O1 rejected -> accepted.
**6.12 -> 6.18: BCF none; tracexec 64 accepted -> rejected (every tracexec program that used more than 500,000 instructions on 6.12: 774,765 to 959,035); test_cls_redirect -O1 accepted (834,548) -> rejected; xdp_trafficgen -O1 rejected -> accepted (1,000,001 -> 82).**
6.18 -> 7.2.8: BCF 30 programs (8 distinct bytecodes, all `calico_tc_skb_new_flow_entrypoint` of the to_hep_fib / to_nat_fib debug builds) accepted (452,656 to 635,490 on 6.18) -> rejected; nothing else.

**Not monotone.** Heavy BCF programs got cheaper from 6.6 to 6.12 (median 0.38 for programs >= 50,000 insns), 8x more expensive from 6.12 to 6.18, and (for the heaviest, the Calico new-flow programs) another 1.4x from 6.18 to 7.2.8, while some programs get cheaper (xdp_trafficgen -O1: 1,000,001 -> 82; the small Calico debug build `calS`: 39,297 on 7.2.8 vs 32,989 on 6.18, but `calI` 83,776 on 6.18 vs 25,664 on 7.2.8).

**Loop classification caveat.** the static back-edge rule (a jump with a negative offset in the program or in any `.text` function of the object) is not a loop test: 1,967 of the 6,862 BCF programs accepted on 6.12 have such a jump but an acyclic CFG. These tables use the CFG cycle test (`scripts/lib.py`, Tarjan) and give the static back-edge rule next to it. Consequence: the 6.12 -> 6.18 growth is not confined to loops (acyclic programs: median 1.33, p90 2.64, max 4.25) and the pinned cause of the 6.12 -> 6.14 part is loop independent (`cause.md`).

**What an LTS-to-LTS upgrade shows.** 6.6.163 -> 6.12.120: none of the 10,358 BCF programs changes class and the heavy ones get cheaper (programs of 50,000+ instructions: median 0.38 of the 6.6 count; the 100 most expensive on 6.6: median 54,545 -> 21,957); tracexec improves (64 programs rejected -> accepted), except that 8 clang-21 release programs that sit at 0.2-0.4 % headroom on 6.6.163 (995,966-997,865) go over the limit on 6.12.
6.12.120 -> 6.18.66: BCF stays at 6,862 accepted and 0 crossings, but the work grows: median x1.56 for all programs, x8.1 for the 57 programs of 50,000+ instructions, the 100 heaviest from a median 47k (max 118k, 12 % of the limit) to 439k (max 635k, 64 %). The programs that break are those that already used a large share of the limit on 6.12: tracexec 64 of 244 accepted programs (774,765 to 959,035 instructions on 6.12, 4-23 % headroom; every program above 500,000) and `test_cls_redirect` -O1 (834,548, 17 % headroom) fail with E2BIG on 6.18; one program goes the other way (`xdp_trafficgen` -O1, 1,000,001 -> 82). Rule of thumb from these sets: a program with less than about 25 % headroom on 6.12 is at risk on 6.18; the typical program is unaffected (reference set: ratio 1.000 at p10/median/p90).
The userspace search on 6.18 repairs 32 of the 64 tracexec programs (the 8 release builds x 4: more than 1,000,000 -> 2,984-5,199 instructions processed, 3 sites, ~40-46 s each, identical behaviour on 6.12 in 8 of 8 objects) and brings `test_cls_redirect` under the limit (663,361 / 638,369 with flips: 34-36 % headroom, thin); the 32 debug-build programs cannot be compiled by ePass and stay broken (`tuner_618.md`). 6.18.66 -> 7.2.8 would additionally reject 30 Calico programs (8 bytecodes) that 6.18 accepts at 45-64 % of the limit.

Programs are compared as the same ELF object; CO-RE relocation can change the loaded instructions per kernel: the loaded program length (`prog_size`) is the same on all four kernels for all 6,678 BCF programs accepted on all four and for the cx and tracexec programs quoted above (same length, not proof of identical bytes).

---

## Set `bcf`: 10358 programs

### Verdicts per kernel

| status | 6.6 | 6.12 | 6.18 | 7.2.8 |
|---|---:|---:|---:|---:|
| ok | 6750 | 6862 | 6862 | 6791 |
| cplx | 0 | 0 | 0 | 30 |
| loop | 0 | 0 | 0 | 0 |
| rej | 3608 | 3496 | 3496 | 3537 |
| noload | 0 | 0 | 0 | 0 |
| absent | 0 | 0 | 0 | 0 |

### Programs accepted on all four kernels: 6678

| kernel | median insns | mean | p90 | max | sum |
|---|---:|---:|---:|---:|---:|
| 6.6 | 6888.000 | 10976.524 | 25696.000 | 268575 | 73301229 |
| 6.12 | 7667.500 | 9790.910 | 22148.000 | 117665 | 65383697 |
| 6.18 | 11066.000 | 35278.284 | 93730.000 | 580463 | 235588383 |
| 7.2.8 | 8483.000 | 42379.068 | 127275.000 | 874253 | 283007419 |

### Status transitions between consecutive kernels (rows: status on the older kernel; columns: status on the newer one)


**6.6 -> 6.12**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 6750 | 0 | 0 | 0 | 0 | 0 |
| rej | 112 | 0 | 0 | 3496 | 0 | 0 |

**6.12 -> 6.18**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 6862 | 0 | 0 | 0 | 0 | 0 |
| rej | 0 | 0 | 0 | 3496 | 0 | 0 |

**6.18 -> 7.2.8**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 6790 | 30 | 0 | 42 | 0 | 0 |
| rej | 1 | 0 | 0 | 3495 | 0 | 0 |

### Headroom: accepted programs close to the one-million limit

| kernel | accepted | >= 100,000 | >= 500,000 | >= 900,000 | max insns |
|---|---:|---:|---:|---:|---:|
| 6.6 | 6750 | 2 | 0 | 0 | 268575 |
| 6.12 | 6862 | 2 | 0 | 0 | 117665 |
| 6.18 | 6862 | 670 | 40 | 0 | 635490 |
| 7.2.8 | 6791 | 740 | 76 | 0 | 874253 |

### Ratio of instructions processed between consecutive kernels (programs accepted on both; new / old)

Two static loop classifications (`scripts/lib.py`): **CFG cycle** = the control-flow graph of the program function (and, when it or a `.text` function contains a bpf-to-bpf call, of any `.text` function of the object) has a cycle (Tarjan SCC; exact for the function, over-approximate for callees); **back-edge** = the static back-edge rule from `ratio_by_loops.py`: a jump with a negative offset in the program or in any `.text` function of the object, called or not. A negative-offset jump is not a loop (clang lays blocks out in any order): e.g. 1,967 of the 6,862 BCF programs accepted on 6.12 have a back-edge by the static back-edge rule but an acyclic CFG. `n` = programs, `distinct` = distinct bytecodes (function + `.text` functions hashed). `=1` = ratio exactly 1.


**6.6 -> 6.12**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 6750 | 1219 | 0.554 | 0.654 | 0.995 | 1.135 | 1.252 | 0.235 | 1.841 | 159 |
| acyclic CFG (no loop) | 2105 | 344 | 0.976 | 0.993 | 0.998 | 1.049 | 1.170 | 0.438 | 1.304 | 142 |
| CFG cycle (loop) | 4645 | 875 | 0.549 | 0.556 | 0.879 | 1.164 | 1.307 | 0.235 | 1.841 | 17 |
| no back-edge (the static back-edge rule) | 138 | 27 | 1.000 | 1.000 | 1.000 | 1.000 | 1.045 | 0.841 | 1.160 | 114 |
| with back-edge (the static back-edge rule) | 6612 | 1192 | 0.554 | 0.654 | 0.994 | 1.137 | 1.253 | 0.235 | 1.841 | 45 |
| acyclic CFG, old >= 10,000 insns | 407 | 84 | 0.970 | 0.981 | 1.015 | 1.141 | 1.223 | 0.438 | 1.255 | 4 |
| CFG cycle, old >= 10,000 insns | 2434 | 636 | 0.336 | 0.767 | 1.105 | 1.214 | 1.380 | 0.235 | 1.841 | 0 |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 2841 | 720 | 0.384 | 0.818 | 1.099 | 1.199 | 1.333 | 0.235 | 1.841 | 4 |
| old >= 50,000 insns | 54 | 8 | 0.328 | 0.328 | 0.384 | 0.408 | 0.408 | 0.328 | 0.525 | 0 |
| old >= 200,000 insns | 2 | 2 | 0.447 | 0.460 | 0.481 | 0.503 | 0.516 | 0.438 | 0.525 | 0 |

**6.12 -> 6.18**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 6862 | 1249 | 1.009 | 1.051 | 1.560 | 2.630 | 4.852 | 0.920 | 17.049 | 164 |
| acyclic CFG (no loop) | 2106 | 345 | 1.000 | 1.036 | 1.329 | 2.122 | 2.637 | 0.920 | 4.253 | 148 |
| CFG cycle (loop) | 4756 | 904 | 1.012 | 1.219 | 1.582 | 3.248 | 5.870 | 0.990 | 17.049 | 16 |
| no back-edge (the static back-edge rule) | 139 | 28 | 1.000 | 1.000 | 1.000 | 1.000 | 1.121 | 0.920 | 1.295 | 113 |
| with back-edge (the static back-edge rule) | 6723 | 1221 | 1.012 | 1.065 | 1.575 | 2.647 | 4.984 | 0.938 | 17.049 | 51 |
| acyclic CFG, old >= 10,000 insns | 415 | 85 | 1.236 | 1.329 | 2.289 | 2.650 | 3.188 | 1.006 | 4.253 | 0 |
| CFG cycle, old >= 10,000 insns | 2178 | 580 | 1.322 | 1.555 | 3.630 | 5.579 | 6.857 | 1.001 | 17.049 | 0 |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 2593 | 665 | 1.290 | 1.450 | 2.851 | 5.200 | 6.554 | 1.001 | 17.049 | 0 |
| old >= 50,000 insns | 57 | 19 | 5.594 | 5.613 | 8.063 | 8.926 | 9.279 | 1.965 | 9.544 | 0 |
| old >= 200,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |

**6.18 -> 7.2.8**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 6790 | 1217 | 0.571 | 0.780 | 0.970 | 1.000 | 1.189 | 0.162 | 3.627 | 1402 |
| acyclic CFG (no loop) | 2064 | 321 | 0.611 | 0.778 | 0.915 | 1.000 | 1.018 | 0.162 | 2.265 | 345 |
| CFG cycle (loop) | 4726 | 896 | 0.551 | 0.780 | 0.986 | 1.000 | 1.220 | 0.303 | 3.627 | 1057 |
| no back-edge (the static back-edge rule) | 107 | 10 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 107 |
| with back-edge (the static back-edge rule) | 6683 | 1207 | 0.566 | 0.778 | 0.969 | 1.000 | 1.192 | 0.162 | 3.627 | 1295 |
| acyclic CFG, old >= 10,000 insns | 675 | 142 | 0.592 | 0.693 | 0.843 | 1.193 | 1.565 | 0.162 | 2.265 | 0 |
| CFG cycle, old >= 10,000 insns | 2946 | 746 | 0.539 | 0.674 | 0.913 | 1.026 | 1.415 | 0.303 | 3.627 | 65 |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 3621 | 888 | 0.542 | 0.679 | 0.896 | 1.039 | 1.506 | 0.162 | 3.627 | 65 |
| old >= 50,000 insns | 1158 | 352 | 0.545 | 0.835 | 1.049 | 1.551 | 2.199 | 0.162 | 3.627 | 0 |
| old >= 200,000 insns | 274 | 99 | 0.961 | 1.110 | 1.392 | 1.673 | 2.243 | 0.162 | 3.034 | 0 |

## Set `ref`: 3359 programs

### Verdicts per kernel

| status | 6.6 | 6.12 | 6.18 | 7.2.8 |
|---|---:|---:|---:|---:|
| ok | 2324 | 2645 | 2624 | 2166 |
| cplx | 2 | 2 | 2 | 2 |
| loop | 0 | 0 | 0 | 0 |
| rej | 1004 | 712 | 733 | 1169 |
| noload | 0 | 0 | 0 | 0 |
| absent | 29 | 0 | 0 | 22 |

### Programs accepted on all four kernels: 1978

| kernel | median insns | mean | p90 | max | sum |
|---|---:|---:|---:|---:|---:|
| 6.6 | 17.000 | 2965.713 | 150.900 | 837487 | 5866180 |
| 6.12 | 17.000 | 2718.258 | 142.300 | 837487 | 5376714 |
| 6.18 | 17.000 | 2740.684 | 142.000 | 837487 | 5421072 |
| 7.2.8 | 17.000 | 2824.250 | 142.300 | 837487 | 5586367 |

### Status transitions between consecutive kernels (rows: status on the older kernel; columns: status on the newer one)


**6.6 -> 6.12**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 2314 | 0 | 0 | 10 | 0 | 0 |
| cplx | 0 | 2 | 0 | 0 | 0 | 0 |
| rej | 304 | 0 | 0 | 700 | 0 | 0 |
| absent | 27 | 0 | 0 | 2 | 0 | 0 |

**6.12 -> 6.18**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 2616 | 0 | 0 | 29 | 0 | 0 |
| cplx | 0 | 2 | 0 | 0 | 0 | 0 |
| rej | 8 | 0 | 0 | 704 | 0 | 0 |

**6.18 -> 7.2.8**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 2162 | 0 | 0 | 440 | 0 | 22 |
| cplx | 0 | 2 | 0 | 0 | 0 | 0 |
| rej | 4 | 0 | 0 | 729 | 0 | 0 |

### Headroom: accepted programs close to the one-million limit

| kernel | accepted | >= 100,000 | >= 500,000 | >= 900,000 | max insns |
|---|---:|---:|---:|---:|---:|
| 6.6 | 2324 | 12 | 5 | 0 | 837487 |
| 6.12 | 2645 | 15 | 7 | 0 | 837487 |
| 6.18 | 2624 | 15 | 7 | 0 | 837487 |
| 7.2.8 | 2166 | 11 | 5 | 0 | 837487 |

### Ratio of instructions processed between consecutive kernels (programs accepted on both; new / old)

Two static loop classifications (`scripts/lib.py`): **CFG cycle** = the control-flow graph of the program function (and, when it or a `.text` function contains a bpf-to-bpf call, of any `.text` function of the object) has a cycle (Tarjan SCC; exact for the function, over-approximate for callees); **back-edge** = the static back-edge rule from `ratio_by_loops.py`: a jump with a negative offset in the program or in any `.text` function of the object, called or not. A negative-offset jump is not a loop (clang lays blocks out in any order): e.g. 1,967 of the 6,862 BCF programs accepted on 6.12 have a back-edge by the static back-edge rule but an acyclic CFG. `n` = programs, `distinct` = distinct bytecodes (function + `.text` functions hashed). `=1` = ratio exactly 1.


**6.6 -> 6.12**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 2314 | 1810 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.004 | 1.734 | 2187 |
| acyclic CFG (no loop) | 2140 | 1679 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.004 | 1.734 | 2040 |
| CFG cycle (loop) | 174 | 131 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.516 | 1.342 | 147 |
| no back-edge (the static back-edge rule) | 1975 | 1536 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.376 | 1.734 | 1908 |
| with back-edge (the static back-edge rule) | 339 | 274 | 1.000 | 1.000 | 1.000 | 1.000 | 1.009 | 0.004 | 1.342 | 279 |
| acyclic CFG, old >= 10,000 insns | 16 | 16 | 0.996 | 1.000 | 1.000 | 1.001 | 1.094 | 0.004 | 1.232 | 9 |
| CFG cycle, old >= 10,000 insns | 32 | 27 | 0.732 | 1.000 | 1.000 | 1.000 | 1.054 | 0.602 | 1.131 | 21 |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 48 | 43 | 0.906 | 1.000 | 1.000 | 1.000 | 1.071 | 0.004 | 1.232 | 30 |
| old >= 50,000 insns | 17 | 16 | 1.000 | 1.000 | 1.000 | 1.005 | 1.063 | 0.004 | 1.232 | 10 |
| old >= 200,000 insns | 7 | 7 | 0.602 | 1.000 | 1.000 | 1.000 | 1.004 | 0.004 | 1.009 | 5 |

**6.12 -> 6.18**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 2616 | 2058 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.124 | 2.745 | 2335 |
| acyclic CFG (no loop) | 2304 | 1794 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.525 | 2.745 | 2122 |
| CFG cycle (loop) | 312 | 264 | 0.905 | 1.000 | 1.000 | 1.000 | 1.020 | 0.124 | 1.978 | 213 |
| no back-edge (the static back-edge rule) | 2106 | 1639 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.525 | 2.745 | 1962 |
| with back-edge (the static back-edge rule) | 510 | 419 | 0.985 | 1.000 | 1.000 | 1.000 | 1.008 | 0.124 | 1.978 | 373 |
| acyclic CFG, old >= 10,000 insns | 12 | 12 | 1.000 | 1.000 | 1.000 | 1.009 | 1.122 | 1.000 | 1.640 | 5 |
| CFG cycle, old >= 10,000 insns | 43 | 38 | 1.000 | 1.000 | 1.000 | 1.021 | 1.189 | 0.835 | 1.752 | 18 |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 55 | 50 | 1.000 | 1.000 | 1.000 | 1.021 | 1.176 | 0.835 | 1.752 | 23 |
| old >= 50,000 insns | 21 | 20 | 1.000 | 1.000 | 1.000 | 1.006 | 1.059 | 0.999 | 1.134 | 8 |
| old >= 200,000 insns | 9 | 9 | 1.000 | 1.000 | 1.000 | 1.004 | 1.006 | 1.000 | 1.006 | 5 |

**6.18 -> 7.2.8**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 2162 | 1718 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.197 | 1.776 | 2076 |
| acyclic CFG (no loop) | 1960 | 1557 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.500 | 1.475 | 1896 |
| CFG cycle (loop) | 202 | 161 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.197 | 1.776 | 180 |
| no back-edge (the static back-edge rule) | 1798 | 1432 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.500 | 1.411 | 1751 |
| with back-edge (the static back-edge rule) | 364 | 286 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.197 | 1.776 | 325 |
| acyclic CFG, old >= 10,000 insns | 12 | 12 | 0.980 | 0.995 | 1.000 | 1.000 | 1.041 | 0.960 | 1.475 | 6 |
| CFG cycle, old >= 10,000 insns | 30 | 25 | 1.000 | 1.000 | 1.000 | 1.000 | 1.526 | 0.981 | 1.776 | 22 |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 42 | 37 | 0.997 | 1.000 | 1.000 | 1.000 | 1.470 | 0.960 | 1.776 | 28 |
| old >= 50,000 insns | 18 | 17 | 0.986 | 0.999 | 1.000 | 1.000 | 1.014 | 0.979 | 1.776 | 11 |
| old >= 200,000 insns | 6 | 6 | 0.999 | 1.000 | 1.000 | 1.000 | 1.000 | 0.998 | 1.000 | 5 |

## Set `cx`: 81 programs

### Verdicts per kernel

| status | 6.6 | 6.12 | 6.18 | 7.2.8 |
|---|---:|---:|---:|---:|
| ok | 34 | 40 | 41 | 42 |
| cplx | 22 | 26 | 24 | 23 |
| loop | 0 | 0 | 0 | 0 |
| rej | 25 | 15 | 16 | 16 |
| noload | 0 | 0 | 0 | 0 |
| absent | 0 | 0 | 0 | 0 |

### Programs accepted on all four kernels: 34

| kernel | median insns | mean | p90 | max | sum |
|---|---:|---:|---:|---:|---:|
| 6.6 | 69.000 | 6264.500 | 255.500 | 210297 | 212993 |
| 6.12 | 69.000 | 6264.500 | 255.500 | 210297 | 212993 |
| 6.18 | 65.500 | 6651.706 | 255.500 | 223482 | 226158 |
| 7.2.8 | 65.500 | 7944.882 | 255.500 | 267450 | 270126 |

### Status transitions between consecutive kernels (rows: status on the older kernel; columns: status on the newer one)


**6.6 -> 6.12**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 34 | 0 | 0 | 0 | 0 | 0 |
| cplx | 1 | 21 | 0 | 0 | 0 | 0 |
| rej | 5 | 5 | 0 | 15 | 0 | 0 |

**6.12 -> 6.18**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 39 | 1 | 0 | 0 | 0 | 0 |
| cplx | 1 | 23 | 0 | 2 | 0 | 0 |
| rej | 1 | 0 | 0 | 14 | 0 | 0 |

**6.18 -> 7.2.8**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 41 | 0 | 0 | 0 | 0 | 0 |
| cplx | 0 | 23 | 0 | 1 | 0 | 0 |
| rej | 1 | 0 | 0 | 15 | 0 | 0 |

### Headroom: accepted programs close to the one-million limit

| kernel | accepted | >= 100,000 | >= 500,000 | >= 900,000 | max insns |
|---|---:|---:|---:|---:|---:|
| 6.6 | 34 | 1 | 0 | 0 | 210297 |
| 6.12 | 40 | 2 | 1 | 0 | 834548 |
| 6.18 | 41 | 1 | 0 | 0 | 223482 |
| 7.2.8 | 42 | 1 | 0 | 0 | 267450 |

### Ratio of instructions processed between consecutive kernels (programs accepted on both; new / old)

Two static loop classifications (`scripts/lib.py`): **CFG cycle** = the control-flow graph of the program function (and, when it or a `.text` function contains a bpf-to-bpf call, of any `.text` function of the object) has a cycle (Tarjan SCC; exact for the function, over-approximate for callees); **back-edge** = the static back-edge rule from `ratio_by_loops.py`: a jump with a negative offset in the program or in any `.text` function of the object, called or not. A negative-offset jump is not a loop (clang lays blocks out in any order): e.g. 1,967 of the 6,862 BCF programs accepted on 6.12 have a back-edge by the static back-edge rule but an acyclic CFG. `n` = programs, `distinct` = distinct bytecodes (function + `.text` functions hashed). `=1` = ratio exactly 1.


**6.6 -> 6.12**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 34 | 33 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 34 |
| acyclic CFG (no loop) | 28 | 28 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 28 |
| CFG cycle (loop) | 6 | 5 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 6 |
| no back-edge (the static back-edge rule) | 8 | 8 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 8 |
| with back-edge (the static back-edge rule) | 26 | 25 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 26 |
| acyclic CFG, old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| CFG cycle, old >= 10,000 insns | 1 | 1 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1 |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 1 | 1 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1 |
| old >= 50,000 insns | 1 | 1 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1 |
| old >= 200,000 insns | 1 | 1 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1 |

**6.12 -> 6.18**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 39 | 38 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.881 | 1.063 | 35 |
| acyclic CFG (no loop) | 33 | 33 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.881 | 1.000 | 30 |
| CFG cycle (loop) | 6 | 5 | 1.000 | 1.000 | 1.000 | 1.000 | 1.031 | 1.000 | 1.063 | 5 |
| no back-edge (the static back-edge rule) | 8 | 8 | 0.999 | 1.000 | 1.000 | 1.000 | 1.000 | 0.997 | 1.000 | 7 |
| with back-edge (the static back-edge rule) | 31 | 30 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.881 | 1.063 | 28 |
| acyclic CFG, old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| CFG cycle, old >= 10,000 insns | 1 | 1 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 0 |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 1 | 1 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 0 |
| old >= 50,000 insns | 1 | 1 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 0 |
| old >= 200,000 insns | 1 | 1 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 1.063 | 0 |

**6.18 -> 7.2.8**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 41 | 40 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.197 | 40 |
| acyclic CFG (no loop) | 34 | 34 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 34 |
| CFG cycle (loop) | 7 | 6 | 1.000 | 1.000 | 1.000 | 1.000 | 1.079 | 1.000 | 1.197 | 6 |
| no back-edge (the static back-edge rule) | 8 | 8 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 8 |
| with back-edge (the static back-edge rule) | 33 | 32 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.197 | 32 |
| acyclic CFG, old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| CFG cycle, old >= 10,000 insns | 1 | 1 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 0 |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 1 | 1 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 0 |
| old >= 50,000 insns | 1 | 1 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 0 |
| old >= 200,000 insns | 1 | 1 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 1.197 | 0 |

## Set `tracexec`: 300 programs

### Verdicts per kernel

| status | 6.6 | 6.12 | 6.18 | 7.2.8 |
|---|---:|---:|---:|---:|
| ok | 188 | 244 | 180 | 180 |
| cplx | 112 | 56 | 120 | 120 |
| loop | 0 | 0 | 0 | 0 |
| rej | 0 | 0 | 0 | 0 |
| noload | 0 | 0 | 0 | 0 |
| absent | 0 | 0 | 0 | 0 |

### Programs accepted on all four kernels: 180

| kernel | median insns | mean | p90 | max | sum |
|---|---:|---:|---:|---:|---:|
| 6.6 | 86.000 | 85.100 | 126.000 | 139 | 15318 |
| 6.12 | 82.000 | 82.133 | 126.000 | 139 | 14784 |
| 6.18 | 82.000 | 82.133 | 126.000 | 139 | 14784 |
| 7.2.8 | 82.000 | 82.133 | 126.000 | 139 | 14784 |

### Status transitions between consecutive kernels (rows: status on the older kernel; columns: status on the newer one)


**6.6 -> 6.12**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 180 | 8 | 0 | 0 | 0 | 0 |
| cplx | 64 | 48 | 0 | 0 | 0 | 0 |

**6.12 -> 6.18**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 180 | 64 | 0 | 0 | 0 | 0 |
| cplx | 0 | 56 | 0 | 0 | 0 | 0 |

**6.18 -> 7.2.8**

| old \ new | ok | cplx | loop | rej | noload | absent |
|---|---:|---:|---:|---:|---:|---:|
| ok | 180 | 0 | 0 | 0 | 0 | 0 |
| cplx | 0 | 120 | 0 | 0 | 0 | 0 |

### Headroom: accepted programs close to the one-million limit

| kernel | accepted | >= 100,000 | >= 500,000 | >= 900,000 | max insns |
|---|---:|---:|---:|---:|---:|
| 6.6 | 188 | 8 | 8 | 8 | 997865 |
| 6.12 | 244 | 64 | 64 | 28 | 959035 |
| 6.18 | 180 | 0 | 0 | 0 | 139 |
| 7.2.8 | 180 | 0 | 0 | 0 | 139 |

### Ratio of instructions processed between consecutive kernels (programs accepted on both; new / old)

Two static loop classifications (`scripts/lib.py`): **CFG cycle** = the control-flow graph of the program function (and, when it or a `.text` function contains a bpf-to-bpf call, of any `.text` function of the object) has a cycle (Tarjan SCC; exact for the function, over-approximate for callees); **back-edge** = the static back-edge rule from `ratio_by_loops.py`: a jump with a negative offset in the program or in any `.text` function of the object, called or not. A negative-offset jump is not a loop (clang lays blocks out in any order): e.g. 1,967 of the 6,862 BCF programs accepted on 6.12 have a back-edge by the static back-edge rule but an acyclic CFG. `n` = programs, `distinct` = distinct bytecodes (function + `.text` functions hashed). `=1` = ratio exactly 1.


**6.6 -> 6.12**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 180 | 90 | 0.941 | 0.941 | 0.953 | 1.000 | 1.000 | 0.417 | 1.030 | 42 |
| acyclic CFG (no loop) | 180 | 90 | 0.941 | 0.941 | 0.953 | 1.000 | 1.000 | 0.417 | 1.030 | 42 |
| CFG cycle (loop) | 0 | 0 | - | - | - | - | - | - | - | - |
| no back-edge (the static back-edge rule) | 0 | 0 | - | - | - | - | - | - | - | - |
| with back-edge (the static back-edge rule) | 180 | 90 | 0.941 | 0.941 | 0.953 | 1.000 | 1.000 | 0.417 | 1.030 | 42 |
| acyclic CFG, old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| CFG cycle, old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 50,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 200,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |

**6.12 -> 6.18**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 180 | 90 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 |
| acyclic CFG (no loop) | 180 | 90 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 |
| CFG cycle (loop) | 0 | 0 | - | - | - | - | - | - | - | - |
| no back-edge (the static back-edge rule) | 0 | 0 | - | - | - | - | - | - | - | - |
| with back-edge (the static back-edge rule) | 180 | 90 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 |
| acyclic CFG, old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| CFG cycle, old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 50,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 200,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |

**6.18 -> 7.2.8**

| subset | n | distinct | p10 | p25 | median | p75 | p90 | min | max | =1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | 180 | 90 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 |
| acyclic CFG (no loop) | 180 | 90 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 |
| CFG cycle (loop) | 0 | 0 | - | - | - | - | - | - | - | - |
| no back-edge (the static back-edge rule) | 0 | 0 | - | - | - | - | - | - | - | - |
| with back-edge (the static back-edge rule) | 180 | 90 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 |
| acyclic CFG, old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| CFG cycle, old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| unknown (no ELF symbol) | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 10,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 50,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |
| old >= 200,000 insns | 0 | 0 | - | - | - | - | - | - | - | - |


---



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


