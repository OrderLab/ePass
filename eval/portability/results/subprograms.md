# ePass with subprogram support and the repair passes on older kernels; reference set = programs accepted by Linux 6.12.118 with the -mcpu=v4 object (669 programs)

Every number is a verdict of the kernel in the row, measured by `run-kernel.sh base` in a guest booted from the distribution image. "ePass before" = the earlier core (no bpf-to-bpf calls; empty unless PORT_EARLIER_RES is set); "ePass now" = subprograms, callbacks, may_goto, eight repair passes. ePass lowers the v4 object to the kernel level L (v3 for 5.4-6.1, v4 for 6.8/6.12).


## S1. Accepted programs: v4 object, clang rebuilds, ePass before and now


### real tools (lbt+boot): 366 reference programs

| kernel | uname | class (i) rejections (excluded) | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass before (earlier core) | **ePass now** | ePass now + best clang | **ePass now vs best clang** |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Ubuntu 20.04 | 5.4.0-216-generic | 101 | 265 | 187 (71%) | 246 (93%) | 246 (93%) | 195 (74%) | **204 (77%)** | 246 (93%) | worse (-42) |
| Debian 11 | 5.10.0-46-amd64 | 12 | 354 | 259 (73%) | 335 (95%) | 335 (95%) | 268 (76%) | **278 (79%)** | 335 (95%) | worse (-57) |
| Ubuntu 22.04 | 5.15.0-203-generic | 9 | 357 | 311 (87%) | 351 (98%) | 353 (99%) | 328 (92%) | **353 (99%)** | 353 (99%) | equal (+0) |
| Debian 12 | 6.1.0-57-amd64 | 10 | 356 | 310 (87%) | 353 (99%) | 355 (100%) | 331 (93%) | **353 (99%)** | 355 (100%) | worse (-2) |
| Ubuntu 24.04 | 6.8.0-147-generic | 5 | 361 | 361 (100%) | 359 (99%) | 361 (100%) | 361 (100%) | **361 (100%)** | 361 (100%) | equal (+0) |
| Debian 13 | 6.12.118+deb13-amd64 | 0 | 366 | 366 (100%) | 364 (99%) | 366 (100%) | 366 (100%) | **366 (100%)** | 366 (100%) | equal (+0) |

### kernel selftests: 281 reference programs

| kernel | uname | class (i) rejections (excluded) | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass before (earlier core) | **ePass now** | ePass now + best clang | **ePass now vs best clang** |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Ubuntu 20.04 | 5.4.0-216-generic | 95 | 186 | 25 (13%) | 38 (20%) | 38 (20%) | 130 (70%) | **138 (74%)** | 144 (77%) | better (+100) |
| Debian 11 | 5.10.0-46-amd64 | 84 | 197 | 23 (12%) | 36 (18%) | 36 (18%) | 133 (68%) | **141 (72%)** | 142 (72%) | better (+105) |
| Ubuntu 22.04 | 5.15.0-203-generic | 83 | 198 | 42 (21%) | 56 (28%) | 57 (29%) | 152 (77%) | **160 (81%)** | 163 (82%) | better (+103) |
| Debian 12 | 6.1.0-57-amd64 | 78 | 203 | 50 (25%) | 70 (34%) | 71 (35%) | 158 (78%) | **172 (85%)** | 175 (86%) | better (+101) |
| Ubuntu 24.04 | 6.8.0-147-generic | 8 | 273 | 243 (89%) | 242 (89%) | 243 (89%) | 242 (89%) | **242 (89%)** | 243 (89%) | worse (-1) |
| Debian 13 | 6.12.118+deb13-amd64 | 0 | 281 | 281 (100%) | 273 (97%) | 281 (100%) | 280 (100%) | **281 (100%)** | 281 (100%) | equal (+0) |

### all: 669 reference programs

| kernel | uname | class (i) rejections (excluded) | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass before (earlier core) | **ePass now** | ePass now + best clang | **ePass now vs best clang** |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Ubuntu 20.04 | 5.4.0-216-generic | 203 | 466 | 217 (47%) | 292 (63%) | 292 (63%) | 332 (71%) | **349 (75%)** | 398 (85%) | better (+57) |
| Debian 11 | 5.10.0-46-amd64 | 101 | 568 | 289 (51%) | 382 (67%) | 382 (67%) | 411 (72%) | **429 (76%)** | 488 (86%) | better (+47) |
| Ubuntu 22.04 | 5.15.0-203-generic | 96 | 573 | 363 (63%) | 419 (73%) | 423 (74%) | 493 (86%) | **526 (92%)** | 529 (92%) | better (+103) |
| Debian 12 | 6.1.0-57-amd64 | 90 | 579 | 373 (64%) | 438 (76%) | 442 (76%) | 505 (87%) | **541 (93%)** | 546 (94%) | better (+99) |
| Ubuntu 24.04 | 6.8.0-147-generic | 13 | 656 | 624 (95%) | 619 (94%) | 624 (95%) | 623 (95%) | **623 (95%)** | 624 (95%) | worse (-1) |
| Debian 13 | 6.12.118+deb13-amd64 | 0 | 669 | 669 (100%) | 657 (98%) | 669 (100%) | 668 (100%) | **669 (100%)** | 669 (100%) | equal (+0) |


## S2. What ePass does with the reference programs: status and fallback reasons (ePass now, native-ISA row; before = earlier core)

status: applied = ePass output submitted; fallback = ePass refused, the original v4 object is loaded; - = ePass not reached (libbpf failed before loading: class (i)).

| kernel | applied before | fallback before | rejected before | - before | applied now | fallback now | rejected now | - now |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 457 | 134 | 0 | 78 | 584 | 7 | 0 | 78 |
| Debian 11 | 491 | 156 | 0 | 22 | 634 | 13 | 0 | 22 |
| Ubuntu 22.04 | 491 | 156 | 0 | 22 | 634 | 13 | 0 | 22 |
| Debian 12 | 491 | 155 | 0 | 23 | 632 | 14 | 0 | 23 |
| Ubuntu 24.04 | 510 | 158 | 0 | 1 | 664 | 4 | 0 | 1 |
| Debian 13 | 501 | 168 | 0 | 0 | 665 | 4 | 0 | 0 |

Fallback reasons (reference programs; digits normalised):

| reason | Ubuntu 20.04 before | Ubuntu 20.04 now | Debian 11 before | Debian 11 now | Ubuntu 22.04 before | Ubuntu 22.04 now | Debian 12 before | Debian 12 now | Ubuntu 24.04 before | Ubuntu 24.04 now | Debian 13 before | Debian 13 now |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| epass: unsupported: bpf-to-bpf call (at N) | 102 | 0 | 124 | 0 | 124 | 0 | 123 | 0 | 127 | 0 | 127 | 0 |
| epass: unsupported: may_goto (at N) | 15 | 0 | 15 | 0 | 15 | 0 | 15 | 0 | 15 | 0 | 15 | 0 |
| epass: unsupported: ld_immN of a function (callbacks) (at N) | 13 | 0 | 13 | 0 | 13 | 0 | 13 | 0 | 13 | 0 | 13 | 0 |
| epass: unsupported: a subprogram lost its last reference | 0 | 4 | 0 | 10 | 0 | 10 | 0 | 11 | 0 | 2 | 0 | 2 |
| epass: invalid input: write to rN or an invalid register (at N) | 2 | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 | 0 |
| epass: no stack space: no stack space for ePass slots | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 | 0 | 2 |
| epass: invalid input: reserved fields in mov (at N) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 10 | 0 |
| epass: unsupported: sdiv/smod need ISA vN (at N) | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| epass: invalid input: call argument register is uninitialized (at N) | 1 | 0 | 1 | 0 | 1 | 0 | 1 | 0 | 1 | 0 | 1 | 0 |


## S3. Regressions

"strict regression" = the kernel accepts the stock -mcpu=v4 object but rejects the ePass output. "lost to a rebuild" = the kernel accepts the program as built by clang at some -mcpu (v1..v4) but rejects the ePass(v4 object) result; split into ePass fell back (refused, original loaded; not a regression of the output) and ePass applied (the kernel rejects ePass's output).

| kernel | scope | strict regressions (ePass applied) | lost to a rebuild: ePass fell back | lost to a rebuild: ePass applied, output rejected | of those: also rejected by the v4 object (ISA etc.) | of those: v4 object accepted (strict) |
|---|---|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | reference set | 1 | 1 | 48 | 47 | 1 |
| Ubuntu 20.04 | all corpus programs | 1 | 1 | 48 | 47 | 1 |
| Debian 11 | reference set | 0 | 1 | 58 | 58 | 0 |
| Debian 11 | all corpus programs | 0 | 1 | 61 | 61 | 0 |
| Ubuntu 22.04 | reference set | 1 | 2 | 1 | 0 | 1 |
| Ubuntu 22.04 | all corpus programs | 1 | 2 | 1 | 0 | 1 |
| Debian 12 | reference set | 1 | 4 | 1 | 0 | 1 |
| Debian 12 | all corpus programs | 1 | 4 | 1 | 0 | 1 |
| Ubuntu 24.04 | reference set | 1 | 0 | 1 | 0 | 1 |
| Ubuntu 24.04 | all corpus programs | 1 | 0 | 1 | 0 | 1 |
| Debian 13 | reference set | 0 | 0 | 0 | 0 | 0 |
| Debian 13 | all corpus programs | 0 | 0 | 0 | 0 | 0 |

Why the ePass output of a program a rebuild loads is rejected (reference set; ePass applied; grouped by kernel, cause and, where a pass is responsible, the pass).
Pass attribution: the program loads when one pass is switched off (`epass-v4-isaL-no_<pass>`); `nopasses` = all nine repair passes off; `nosub` = subprogram support off (calls fall back).

| kernel | cause | programs | accepted by clang at | pass whose removal fixes it | nopasses fixes | examples |
|---|---|---:|---|---|---|---|
| d11 | fetching atomic (no plain-xadd form; lowering (a)) | 58 | v2 v1 | - | no | biolatency:block_rq_complete, biolatency:block_rq_complete_btf, biopattern:handle__block_rq_complete ... |
| d12 | v: math between map_value pointer and register with unboun | 1 | v4 v3 v2 v1 | stack_promote | yes | strobemeta_bpf_loop:on_event |
| u2004 | fetching atomic (no plain-xadd form; lowering (a)) | 42 | v2 v1 | - | no | biolatency:block_rq_complete, biopattern:handle__block_rq_complete, cachestat:kprobe_account_page_dirtied ... |
| u2004 | iii: infinite loop detected at insn 143 | 1 | v2 v1 | - | no | loop6:trace_virtqueue_add_sgs |
| u2004 | iv: BPF program is too large. Processed 1000001 insn | 1 | v4 v3 v2 v1 | - | no | strobemeta_nounroll2:on_event |
| u2004 | v: R4 unbounded memory access, make sure to bounds check a | 1 | v2 v1 | - | no | ksnoop:kprobe_entry |
| u2004 | v: R7 invalid mem access 'inv' | 2 | v3 v2 v1 | - | no | test_xdp_noinline:balancer_ingress_v4, test_xdp_noinline:balancer_ingress_v6 |
| u2004 | v: math between map_value pointer and register with unboun | 1 | v3 v2 v1 | - | no | strobemeta:on_event |
| u2204 | iv: BPF program is too large. Processed 1000001 insn | 1 | v4 v3 v2 v1 | - | no | strobemeta_nounroll2:on_event |
| u2404 | v: math between map_value pointer and register with unboun | 1 | v4 v3 v2 v1 | stack_promote | yes | strobemeta_bpf_loop:on_event |

Blame summary (programs, all causes):

| kernel | responsible | programs |
|---|---|---:|
| d11 | not a pass (lift / codegen / ISA lowering) | 58 |
| d12 | stack_promote | 1 |
| u2004 | not a pass (lift / codegen / ISA lowering) | 48 |
| u2204 | not a pass (lift / codegen / ISA lowering) | 1 |
| u2404 | stack_promote | 1 |


## S4. Bytecode down-leveler (ePass now, v4 object) vs rebuilding from source at a lower -mcpu (reference set; per program)

rebuild = the program built by clang at the best -mcpu in {v1,v2,v3,v4} for that kernel (a per-program oracle: the most favourable rebuild); v1 / v3 = a single -mcpu for the whole corpus.


### real tools (lbt+boot): 366 programs

| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only | ePass only vs -mcpu=v3 | v3-rebuild only |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 204 | 0 | 42 | 120 | 0 | 42 | 0 | 0 |
| Debian 11 | 278 | 0 | 57 | 31 | 0 | 57 | 0 | 0 |
| Ubuntu 22.04 | 353 | 0 | 0 | 13 | 2 | 0 | 0 | 0 |
| Debian 12 | 353 | 0 | 2 | 11 | 2 | 2 | 0 | 2 |
| Ubuntu 24.04 | 361 | 0 | 0 | 5 | 2 | 0 | 0 | 0 |
| Debian 13 | 366 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |

### kernel selftests: 281 programs

| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only | ePass only vs -mcpu=v3 | v3-rebuild only |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 32 | 106 | 6 | 137 | 106 | 6 | 106 | 5 |
| Debian 11 | 35 | 106 | 1 | 139 | 106 | 1 | 106 | 1 |
| Ubuntu 22.04 | 54 | 106 | 3 | 118 | 107 | 3 | 106 | 3 |
| Debian 12 | 68 | 104 | 3 | 106 | 105 | 3 | 104 | 3 |
| Ubuntu 24.04 | 242 | 0 | 1 | 38 | 1 | 1 | 0 | 1 |
| Debian 13 | 281 | 0 | 0 | 0 | 8 | 0 | 0 | 0 |

### micro-programs: 22 programs

| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only | ePass only vs -mcpu=v3 | v3-rebuild only |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 7 | 0 | 1 | 14 | 0 | 1 | 0 | 0 |
| Debian 11 | 10 | 0 | 1 | 11 | 0 | 1 | 0 | 0 |
| Ubuntu 22.04 | 13 | 0 | 0 | 9 | 1 | 0 | 0 | 0 |
| Debian 12 | 16 | 0 | 0 | 6 | 1 | 0 | 0 | 0 |
| Ubuntu 24.04 | 20 | 0 | 0 | 2 | 2 | 0 | 1 | 0 |
| Debian 13 | 22 | 0 | 0 | 0 | 2 | 0 | 1 | 0 |

### all: 669 programs

| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only | ePass only vs -mcpu=v3 | v3-rebuild only |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 243 | 106 | 49 | 271 | 106 | 49 | 106 | 5 |
| Debian 11 | 323 | 106 | 59 | 181 | 106 | 59 | 106 | 1 |
| Ubuntu 22.04 | 420 | 106 | 3 | 140 | 110 | 3 | 106 | 3 |
| Debian 12 | 437 | 104 | 5 | 123 | 108 | 5 | 104 | 5 |
| Ubuntu 24.04 | 623 | 0 | 1 | 45 | 5 | 1 | 1 | 1 |
| Debian 13 | 669 | 0 | 0 | 0 | 12 | 0 | 1 | 0 |


## S5. Why do the two differ? Programs where only one side loads (reference set, all populations)

"ePass only": first error of the best rebuild (the class of failure that rebuilding does not remove); "rebuild only": ePass status/detail or kernel error after ePass.


**Ubuntu 20.04** - ePass only: 106 {'st': 106}; rebuild only: 49 {'lbt': 42, 'mod': 1, 'st': 6}

ePass only, why the rebuild fails (class, sub-class of the -mcpu=v1 build's first error): 106x ii/v4-isa

rebuild only, why ePass does not load it: 30x applied/ii:atomic-fetch; 12x applied/ii:v4-isa+atomic-fetch; 4x applied/v:precision/bounds; 1x applied/iii:loop; 1x applied/iv:complexity; 1x fallback/epass: no stack space: no stack space for ePass sl

**Debian 11** - ePass only: 106 {'st': 106}; rebuild only: 59 {'lbt': 57, 'mod': 1, 'st': 1}

ePass only, why the rebuild fails (class, sub-class of the -mcpu=v1 build's first error): 105x ii/v4-isa; 1x vii/other

rebuild only, why ePass does not load it: 46x applied/ii:atomic-fetch; 12x applied/ii:v4-isa+atomic-fetch; 1x fallback/epass: no stack space: no stack space for ePass sl

**Ubuntu 22.04** - ePass only: 106 {'st': 106}; rebuild only: 3 {'st': 3}

ePass only, why the rebuild fails (class, sub-class of the -mcpu=v1 build's first error): 105x ii/v4-isa; 1x vii/other

rebuild only, why ePass does not load it: 2x fallback/epass: no stack space: no stack space for ePass sl; 1x applied/iv:complexity

**Debian 12** - ePass only: 104 {'st': 104}; rebuild only: 5 {'lbt': 2, 'st': 3}

ePass only, why the rebuild fails (class, sub-class of the -mcpu=v1 build's first error): 104x ii/v4-isa

rebuild only, why ePass does not load it: 2x fallback/epass: unsupported: a subprogram lost its last ref; 2x fallback/epass: no stack space: no stack space for ePass sl; 1x applied/v:precision/bounds

**Ubuntu 24.04** - ePass only: 0 {}; rebuild only: 1 {'st': 1}


rebuild only, why ePass does not load it: 1x applied/v:precision/bounds

**Debian 13** - ePass only: 0 {}; rebuild only: 0 {}



## S6. Ablations (reference set, accepted programs; native-ISA row)

| kernel | default | nosubprog (calls fall back, as in the earlier core) | all nine repair passes off | no stack_promote | no zext_args | no frame_align | no ptr_bool | no edge_eq | no ext_cse | no ctx_cse | no undef_init | no zext_elim |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 349 | 337 | 344 | 344 | 349 | 349 | 349 | 349 | 349 | 349 | 349 | 349 |
| Debian 11 | 429 | 413 | 429 | 429 | 429 | 429 | 429 | 429 | 429 | 429 | 429 | 429 |
| Ubuntu 22.04 | 526 | 495 | 526 | 526 | 526 | 526 | 526 | 526 | 526 | 526 | 526 | 526 |
| Debian 12 | 541 | 505 | 542 | 542 | 541 | 541 | 541 | 541 | 541 | 541 | 541 | 541 |
| Ubuntu 24.04 | 623 | 624 | 624 | 624 | 623 | 623 | 623 | 623 | 623 | 623 | 623 | 623 |
| Debian 13 | 669 | 669 | 669 | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |


## S7. Output size: ePass(v4 object -> isa) instructions / clang-built object at the same level (programs loaded by both and compiled by ePass)

| kernel | pairs | median | mean | vs -mcpu |
|---|---:|---:|---:|---|
| Ubuntu 20.04 | 243 | 0.981 | 0.974 | v3 |
| Debian 11 | 323 | 0.982 | 0.970 | v3 |
| Ubuntu 22.04 | 420 | 1.000 | 0.983 | v3 |
| Debian 12 | 437 | 1.000 | 0.982 | v3 |
| Ubuntu 24.04 | 619 | 1.000 | 0.932 | v4 |
| Debian 13 | 665 | 1.000 | 0.941 | v4 |
