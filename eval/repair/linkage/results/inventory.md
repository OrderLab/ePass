# Inventory of bpf-to-bpf subprograms by linkage (kernel 6.12.120 verdicts)

Method: tools/inventory.py parses every object (ELF, .BTF, .BTF.ext func_info, symbol table, call instructions with their relocations) without loading it. Linkage = the BTF_KIND_FUNC linkage after libbpf (a global symbol with hidden/internal visibility counts as static, because libbpf marks it static; confirmed by logs/sanity_612.log). A *subprogram* is a function that is the target of a pseudo call or a callback reference; unreferenced functions (weak helpers that no program uses) are counted separately and not as subprograms. Objects are de-duplicated by content (md5): BCF has 1,588 files but 840 distinct ones, the old corpus 667 files / 542 distinct.

Verdicts on 6.12.120 come from earlier runs on the same kernel (the reference object set, the BCF dataset, the original evaluation programs and the BPFix cases, each loaded with the stock veristat) and, for every program with a subprogram, from a baseline run of this evaluation (results/baseline_612.csv, identical where they overlap).

**Headline (population = programs 6.12.120 accepts or rejects for a verifier reason, four corpora, objects de-duplicated):** 8926 programs; **700 (7.8%) reach at least one bpf-to-bpf subprogram**; of those 491 have only static functions, 146 only global, 63 both. The knob can only matter for these 700 programs (554 with a static function, 209 with a global one); the other 8226 programs have nothing to flip.

## 1. Programs (entry points) that reach subprograms

`pop` = programs 6.12 accepts or rejects for a verifier reason (the population studied); programs that fail in libbpf before the verifier or whose object veristat cannot prepare are `other`.

| set | distinct objects | programs | pop (acc + verifier-rej) | with >=1 subprogram (all) | with >=1 subprogram (pop) | with static | with global | with both | accepted with static | verifier-rejected with global |
|---|---|---|---|---|---|---|---|---|---|---|
| ref | 1052 | 5402 | 3157 | 794 | 573 | 649 | 200 | 55 | 315 | 58 |
| bcf | 840 | 5721 | 4979 | 98 | 90 | 98 | 27 | 27 | 11 | 27 |
| old | 537 | 613 | 569 | 19 | 18 | 4 | 15 | 0 | 3 | 11 |
| bpfix | 234 | 235 | 228 | 25 | 19 | 18 | 8 | 1 | 0 | 6 |
| **all** | | 11971 | 8933 | 936 | 700 | 769 | 250 | 83 | 329 | 102 |

Note on the ref programs count: the inventory counts every function in a program section, 5,402 for 1,073 objects; veristat reports 4,928 of them (objects it cannot open or prepare, e.g. struct_ops/kfunc-module objects, give no row). BCF programs are counted per distinct object, so identical programs compiled into the same bytes appear once.

## 2. Functions (subprograms), by linkage

| set | subprograms | static | global (BTF) | hidden-visibility global (= static after libbpf) | unreferenced (orphans, not counted) | static: BTF prototype legal as global | static: only call sites (no callback refs) | static used as callback (PSEUDO_FUNC) |
|---|---|---|---|---|---|---|---|---|
| ref | 1167 | 884 | 283 | 24 | 386 | 512 | 716 | 168 |
| bcf | 197 | 179 | 18 | 0 | 0 | 88 | 145 | 34 |
| old | 34 | 7 | 27 | 0 | 6 | 7 | 7 | 0 |
| bpfix | 34 | 23 | 11 | 0 | 7 | 7 | 14 | 9 |
| **all** | 1432 | 1093 | 339 | 24 | 399 | 614 | 882 | 211 |

## 3. Static functions whose BTF prototype is NOT legal as a global function on 6.12 (reason, mirrors btf_prepare_func_args)

| reason | static functions (all sets) |
|---|---|
| ret_void | 236 |
| arg_ptr_void | 162 |
| ret_ptr | 97 |
| arg_ptr_fwd | 27 |

## 4. Call sites per subprogram

| set | linkage | functions | call sites (total) | median per function | max |
|---|---|---|---|---|---|
| ref | static | 884 | 2666 | 1.0 | 90 |
| ref | global | 283 | 459 | 1 | 13 |
| bcf | static | 179 | 250 | 1 | 3 |
| bcf | global | 18 | 27 | 1.5 | 2 |
| old | static | 7 | 7 | 1 | 1 |
| old | global | 27 | 82 | 2 | 11 |
| bpfix | static | 23 | 33 | 1 | 3 |
| bpfix | global | 11 | 11 | 1 | 1 |

(Call sites are counted per instruction in the object; a program that reaches the function through several callers verifies it once per path when it is static.)

## 5. Programs with static functions: how many static functions, how many call sites

| set | programs with static | median static fns | max | median static call sites | max |
|---|---|---|---|---|---|
| ref | 649 | 1 | 37 | 2 | 350 |
| bcf | 98 | 5.0 | 5 | 5.0 | 8 |
| old | 4 | 2.0 | 2 | 2.0 | 2 |
| bpfix | 18 | 1.0 | 2 | 1.0 | 5 |

## 6. Supplementary set matrix_extra (not part of the tables above)

85 distinct objects from the compiler matrix's other compile configurations (c21-O0/-O1/-Os/-Oz, gcc-O1/-O2/-Os), chosen because their 6.12 rejection is a complexity message (K11) or sits at/inside a global function (K16/K18/K24): 148 rows. They are used only in step 2b (complexity) and step 3 (global -> static), see static_to_global.md and global_to_static.md. Their inventory rows are in results/inventory_{functions,programs}.csv (set = matrix_extra, object name `cfg~object`).

