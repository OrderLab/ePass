| backend | maps memlock 6.12 (KiB) | maps memlock 7.2.8 (KiB) | largest map(s) on 6.12 |
|---|---|---|---|
| A | 784 | 784 | .bss.ptrs 516, .bss.keys 260 |
| Ap | 784 | 784 | .bss.ptrs 516, .bss.keys 260 |
| Ad | 4884 | 4884 | .bss.shadow 4100, .bss.ptrs 516 |
| Ade | 4884 | 4884 | .bss.shadow 4100, .bss.ptrs 516 |
| B | 8984 | 8984 | .bss.heap 8200, .bss.ptrs 516 |
| Bn | 8984 | 8984 | .bss.heap 8200, .bss.ptrs 516 |
| C | 8976 | 8976 | hblocks 8192, .bss.ptrs 516 |
| Cc | 8976 | 8976 | hblocks 8192, .bss.ptrs 516 |
| D | 11036 | 11036 | .bss.heap 8200, .bss.shadow 2052 |
| De | 11036 | 11036 | .bss.heap 8200, .bss.shadow 2052 |
| N | 5390 | 5390 | htab 5121, .bss.keys 260 |
| Bch | 8984 | n/a (not in the 7.2.8 run) | .bss.heap 8200, .bss.ptrs 516 |
| Ach | 784 | n/a (not in the 7.2.8 run) | .bss.ptrs 516, .bss.keys 260 |

(arena maps report memlock 0 in fdinfo on both kernels; arena pages are populated on demand and are not in this figure)
