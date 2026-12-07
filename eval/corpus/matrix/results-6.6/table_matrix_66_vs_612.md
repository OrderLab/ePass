| config | 6.6.163: evaluated | 6.6: verifier-rejected | 6.6: genuine | 6.12.120: evaluated | 6.12: verifier-rejected | 6.12: genuine |
|---|---|---|---|---|---|---|
| c21-O0 | 1340 | 970 | 47 | 1935 | 645 | 180 |
| c21-O0h | 1720 | 617 | 154 | - | - | - |
| c21-O1 | 2051 | 12 | 12 | 2645 | 22 | 22 |
| c21-Os | 2051 | 17 | 17 | 2645 | 17 | 17 |
| c21-O3 | 2051 | 0 | 0 | 2645 | 0 | 0 |
| c21-Oz | 2045 | 20 | 20 | 2613 | 24 | 24 |
| c21-v1 | 2039 | 2 | 2 | 2526 | 2 | 2 |
| c21-v2 | 2039 | 2 | 2 | 2526 | 2 | 2 |
| c21-v3 | 2051 | 0 | 0 | 2645 | 0 | 0 |
| c17-O2 | 1969 | 5 | 5 | 2490 | 16 | 9 |
| c18-O2 | 2051 | 5 | 5 | 2623 | 16 | 9 |
| c19-O2 | 2051 | 14 | 14 | 2645 | 16 | 16 |
| c20-O2 | 2051 | 0 | 0 | 2645 | 1 | 1 |
| gcc-O1 | 1633 | 90 | 88 | 2280 | 131 | 120 |
| gcc-O2 | 1633 | 104 | 102 | 2280 | 136 | 125 |
| gcc-Os | 1624 | 110 | 108 | 2271 | 143 | 132 |

Known-good programs: 6.6.163 = 2051, 6.12.120 = 2645. `c21-O0` on 6.6 uses the 6.6 tree's own libbpf headers, whose helper pointers are not `const`: clang -O0 then emits `callx` for every helper call (814 of the 970 rejections, cluster K25, excluded from `genuine`); `c21-O0h` is the same -O0 build with the `const` helper declarations (6.12's `bpf_helper_defs.h`, identical helper ids) and is the comparable -O0 row.
