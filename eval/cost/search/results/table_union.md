# Best of the three searches per program (forget only, flips only, forget+flips), Linux 6.12.120

## BCF: the 100 most expensive accepted programs (32 distinct bytecodes)

* forget only: 32 evaluable distinct bytecodes: >=10x: 0, 2x-10x: 32, 1.1x-2x: 0, 2%-1.1x: 0, no gain: 0; ratio min 2.72 median 4.56 max 6.41
* best of the three: 32 evaluable distinct bytecodes: >=10x: 0, 2x-10x: 32, 1.1x-2x: 0, 2%-1.1x: 0, no gain: 0; ratio min 2.72 median 5.15 max 6.55
* the 100 rows (each bytecode counted by its group size), best of three: ratio min 2.72 median 5.33 max 6.55

## Top-100 accepted programs of the compiler matrix's known-good set by 6.12 cost that ePass compiles (searchable ones + entry-function-only build for programs with subprograms)

100 programs; evaluable 82; excluded: struct_ops (not loadable as a plain program): 12; loader cannot load the original (callbacks/BTF func_info): 6

| search | >=10x | 2x-10x | 1.1x-2x | 2%-1.1x | no gain |
|---|---|---|---|---|---|
| forget only | 4 | 0 | 4 | 5 | 69 |
| best of forget / flips / forget+flips (flips on all; combo only on programs >= 1000 baseline insns) | 4 | 5 | 13 | 11 | 49 |
