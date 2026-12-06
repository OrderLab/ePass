| cluster | cause (6.12 name) | genuine | 6.12 instances | 6.12 distinct programs | 6.12 objects | 7.2.8 instances | 7.2.8 distinct programs |
|---|---|---|---|---|---|---|---|
| K01 | O0 CO-RE not lowered (r=<imm>; load [r+0]) | no | 354 | 354 | 148 | 331 | 331 |
| K02 | BTF-less object (-O0/-Oz: anonymous FUNC_PROTO args / lost extern BTF) | no | 111 | 111 | 42 | 127 | 127 |
| K03 | return value range lost (R0 at exit) | yes | 111 | 72 | 43 | 49 | 32 |
| K04 | pointer + unbounded scalar (map_value/fp/ctx) | yes | 60 | 40 | 17 | 48 | 36 |
| K05 | packet access bound lost | yes | 36 | 28 | 20 | 35 | 29 |
| K06 | 'unbounded memory access' (index/size not bounded) | yes | 42 | 36 | 19 | 37 | 33 |
| K07 | helper size/arg min value negative | yes | 22 | 10 | 9 | 20 | 10 |
| K08 | bit-ops / narrow arithmetic on pointers (gcc stack realign, pointer masking) | yes | 3 | 3 | 3 | 27 | 11 |
| K09 | pointer-to-bool idiom (p / -p) applied to a pointer (gcc) | yes | 21 | 11 | 11 | 21 | 10 |
| K10 | stack spill/fill pattern (gcc) | yes | 12 | 8 | 8 | 28 | 14 |
| K11 | verification complexity (jump/insn limits, jump range) | yes | 28 | 20 | 18 | 28 | 19 |
| K12 | uninitialised register read (loop-carried / speculative) | yes | 13 | 13 | 8 | 11 | 11 |
| K13 | loop not proven finite (state repeats) | yes | 14 | 14 | 10 | 17 | 16 |
| K14 | NULL check elided before trusted-pointer helper | yes | 0 | 0 | 0 | 9 | 3 |
| K15 | feature-gated codegen (arena atomics: misaligned / addr-space cast missing) | no | 35 | 7 | 1 | 35 | 7 |
| K16 | BTF/prog-type/arg-type issues (gcc BTF, kfunc/arg types) | yes | 33 | 23 | 15 | 38 | 24 |
| K17 | map-in-map / map creation failure (loader) | no | 12 | 4 | 2 | 6 | 2 |
| K18 | global (non-static) function not inlined: argument/return checks (void* / nullable ptr args; same btf.c logic in 7.2.8) | yes | 80 | 16 | 7 | 0 | 0 |
| K19 | range of BPF_DIV/BPF_MOD result not tracked (6.12 verifier; 7.2.8 tracks it) | yes | 28 | 6 | 6 | 0 | 0 |
| K20 | gcc: map-value pointer idioms the verifier cannot bound (ptr+ptr, accesses at the object end, pointer index) | yes | 54 | 31 | 16 | 0 | 0 |
| K21 | NULL check written as `if p == rZero` (register known to be 0): not a null check on 6.12 (7.2.8 handles it) | yes | 26 | 20 | 15 | 0 | 0 |
| K22 | arena fetch-and/or/xor atomics at -O0 (result kept; x86 JIT has no arena support for them, same in 7.2.8) | yes | 3 | 3 | 1 | 0 | 0 |
| K23 | combined stack of main + callees over 512 bytes (6.12 has no x86 private stack; 7.2.8 does) | yes | 1 | 1 | 1 | 0 | 0 |
| K24 | global function returning void / an arena pointer (6.12: `doesn't return scalar`; 7.2.8 accepts both) | yes | 5 | 2 | 2 | 0 | 0 |
| K99 | other | yes | 67 | 39 | 26 | 49 | 33 |
