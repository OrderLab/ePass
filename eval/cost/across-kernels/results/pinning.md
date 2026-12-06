# Where does the cost change? The same sets on extra kernels (pinning the step to a release and a commit)

Vanilla extra kernels (same config method, built with `../../lib/build-extra-kernel.sh` and booted with `../../lib/vm-extra.sh`): 6.14.11, 6.15.11, 6.17.13. The two patched kernels are 6.14.11 with one source change each (`../patches/*.patch`, not upstream code). Loader and objects as in `cost_across_kernels.md`.


## BCF dataset (10,358 programs)

| status | 6.6.163 | 6.12.120 | 6.14.11 | 6.15.11 | 6.17.13 | 6.18.66 | 7.2.8 | 6.14.11 + no nullness elision | 6.14.11 + helper stack args as written (pre-37cce22dbd51) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ok | 6750 | 6862 | 6861 | 6861 | 6861 | 6862 | 6791 | 6861 | 6861 |
| cplx | 0 | 0 | 0 | 0 | 0 | 0 | 30 | 0 | 0 |
| rej | 3608 | 3496 | 3497 | 3497 | 3497 | 3496 | 3537 | 3497 | 3497 |

ratio of instructions processed to 6.12.120, over the 6678 programs accepted on every kernel of this table:

| kernel | n | p10 | median | p90 | min | max | ratio = 1 | programs >= 50k insns on 6.12 | their median ratio |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 6.6.163 | 6678 | 0.802 | 1.006 | 1.807 | 0.543 | 4.256 | 151 | 45 | 0.86 |
| 6.12.120 | 6678 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 6678 | 45 | 1.00 |
| 6.14.11 | 6678 | 1.000 | 1.416 | 4.624 | 0.920 | 10.907 | 167 | 45 | 5.49 |
| 6.15.11 | 6678 | 1.000 | 1.416 | 4.624 | 0.920 | 10.907 | 167 | 45 | 5.49 |
| 6.17.13 | 6678 | 1.000 | 1.416 | 4.624 | 0.920 | 10.907 | 167 | 45 | 5.49 |
| 6.18.66 | 6678 | 1.009 | 1.560 | 4.824 | 0.920 | 17.049 | 155 | 45 | 5.69 |
| 7.2.8 | 6678 | 0.991 | 1.250 | 5.205 | 0.432 | 35.268 | 150 | 45 | 7.59 |
| 6.14.11 + no nullness elision | 6678 | 1.000 | 1.416 | 4.623 | 0.975 | 10.908 | 1005 | 45 | 5.49 |
| 6.14.11 + helper stack args as written (pre-37cce22dbd51) | 6678 | 1.000 | 1.000 | 1.000 | 0.999 | 1.395 | 6654 | 45 | 1.00 |

## tracexec (30 objects x 10 programs = 300 programs)

| status | 6.6.163 | 6.12.120 | 6.14.11 | 6.15.11 | 6.17.13 | 6.18.66 | 7.2.8 | 6.14.11 + no nullness elision | 6.14.11 + helper stack args as written (pre-37cce22dbd51) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ok | 188 | 244 | 260 | 260 | 260 | 180 | 180 | 244 | 244 |
| cplx | 112 | 56 | 40 | 40 | 40 | 120 | 120 | 56 | 56 |
| rej | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

ratio of instructions processed to 6.12.120, over the 180 programs accepted on every kernel of this table:

| kernel | n | p10 | median | p90 | min | max | ratio = 1 | programs >= 50k insns on 6.12 | their median ratio |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 6.6.163 | 180 | 1.000 | 1.049 | 1.062 | 0.971 | 2.400 | 42 | 0 | - |
| 6.12.120 | 180 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 | 0 | - |
| 6.14.11 | 180 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 | 0 | - |
| 6.15.11 | 180 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 | 0 | - |
| 6.17.13 | 180 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 | 0 | - |
| 6.18.66 | 180 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 | 0 | - |
| 7.2.8 | 180 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 | 0 | - |
| 6.14.11 + no nullness elision | 180 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 | 0 | - |
| 6.14.11 + helper stack args as written (pre-37cce22dbd51) | 180 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 180 | 0 | - |

## Complexity rows of the compiler matrix and the three named programs (81 programs)

| status | 6.6.163 | 6.12.120 | 6.14.11 | 6.15.11 | 6.17.13 | 6.18.66 | 7.2.8 | 6.14.11 + no nullness elision | 6.14.11 + helper stack args as written (pre-37cce22dbd51) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ok | 34 | 40 | 41 | 41 | 41 | 41 | 42 | 40 | 40 |
| cplx | 22 | 26 | 26 | 26 | 26 | 24 | 23 | 26 | 26 |
| rej | 25 | 15 | 14 | 14 | 14 | 16 | 16 | 15 | 15 |

ratio of instructions processed to 6.12.120, over the 34 programs accepted on every kernel of this table:

| kernel | n | p10 | median | p90 | min | max | ratio = 1 | programs >= 50k insns on 6.12 | their median ratio |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 6.6.163 | 34 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 34 | 1 | 1.00 |
| 6.12.120 | 34 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 34 | 1 | 1.00 |
| 6.14.11 | 34 | 1.000 | 1.000 | 1.000 | 0.881 | 1.000 | 31 | 1 | 1.00 |
| 6.15.11 | 34 | 1.000 | 1.000 | 1.000 | 0.881 | 1.000 | 31 | 1 | 1.00 |
| 6.17.13 | 34 | 1.000 | 1.000 | 1.000 | 0.881 | 1.000 | 31 | 1 | 1.00 |
| 6.18.66 | 34 | 1.000 | 1.000 | 1.000 | 0.881 | 1.063 | 30 | 1 | 1.06 |
| 7.2.8 | 34 | 1.000 | 1.000 | 1.000 | 0.881 | 1.272 | 30 | 1 | 1.27 |
| 6.14.11 + no nullness elision | 34 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 34 | 1 | 1.00 |
| 6.14.11 + helper stack args as written (pre-37cce22dbd51) | 34 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 34 | 1 | 1.00 |

## Named programs on every kernel

| program | 6.6.163 | 6.12.120 | 6.14.11 | 6.15.11 | 6.17.13 | 6.18.66 | 7.2.8 | 6.14.11 + no nullness elision | 6.14.11 + helper stack args as written (pre-37cce22dbd51) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| xdp_trafficgen -O1 (xdp_redirect_update_port) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 82 (ok) | 82 (ok) | 1000001 (cplx) | 1000001 (cplx) |
| test_cls_redirect -O1 (cls_redirect) | 1000001 (cplx) | 834548 (ok) | 834548 (ok) | 834548 (ok) | 834548 (ok) | 1000001 (cplx) | 1000001 (cplx) | 834548 (ok) | 834502 (ok) |
| strobemeta -O1 (on_event) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) | 1000001 (cplx) |
| test_cls_redirect_subprogs -O0 (cls_redirect) | 314912 (cplx) | 314740 (cplx) | 314740 (cplx) | 314740 (cplx) | 314740 (cplx) | 377894 (cplx) | 384438 (cplx) | 314740 (cplx) | 314740 (cplx) |

## Calico bytecodes on every kernel

| program | 6.6.163 | 6.12.120 | 6.14.11 | 6.15.11 | 6.17.13 | 6.18.66 | 7.2.8 | 6.14.11 + no nullness elision | 6.14.11 + helper stack args as written (pre-37cce22dbd51) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| calico new_flow, small debug build (level-2 sample calS) | 10410 (ok) | 10233 (ok) | 31274 (ok) | 31274 (ok) | 31274 (ok) | 32989 (ok) | 39297 (ok) | 31337 (ok) | 10233 (ok) |
| calico new_flow, largest 7.2.8 step | 38741 (ok) | 61817 (ok) | 520333 (ok) | 520333 (ok) | 520333 (ok) | 498405 (ok) | 772805 (ok) | 520362 (ok) | 61817 (ok) |
| calico new_flow, clang 17 to_hep_fib debug co-re (rejected on 7.2.8) | 35633 (ok) | 47483 (ok) | 440597 (ok) | 440597 (ok) | 440597 (ok) | 635490 (ok) | 1000001 (cplx) | 440623 (ok) | 47483 (ok) |
