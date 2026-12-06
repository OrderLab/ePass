# New lowerings: `xadd_dead` (fetch-add with dead result -> plain xadd) and `sdiv_lower` (sdiv/smod below ISA v4)

Reference = Linux 6.12.118 (669 programs). Kernel = the row. ePass lowers the v4 object to v3 (5.4-6.1) or v4 (6.8, 6.12). "base" = without the two lowerings (base flow), "with" = with them (lowerings flow).


## T1. Accepted programs without / with each new pass


### real tools (lbt+boot): 366 reference programs (percent of the loadable denominator = reference minus class-(i) rejections of the v4 object)

| kernel | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass base (neither lowering) | + sdiv_lower only | + xadd_dead only | **+ both** | + both and best clang | **+ both vs best clang** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Ubuntu 20.04 (5.4) | 265 | 187 (71%) | 246 (93%) | 246 (93%) | 204 (77%) | 204 (77%) | 257 (97%) | **257 (97%)** | 258 (97%) | better (+11) |
| Debian 11 (5.10) | 354 | 259 (73%) | 335 (95%) | 335 (95%) | 278 (79%) | 278 (79%) | 347 (98%) | **347 (98%)** | 347 (98%) | better (+12) |
| Ubuntu 22.04 (5.15) | 357 | 311 (87%) | 351 (98%) | 353 (99%) | 353 (99%) | 353 (99%) | 353 (99%) | **353 (99%)** | 353 (99%) | equal (+0) |
| Debian 12 (6.1) | 356 | 310 (87%) | 353 (99%) | 355 (100%) | 353 (99%) | 353 (99%) | 353 (99%) | **353 (99%)** | 355 (100%) | worse (-2) |
| Ubuntu 24.04 (6.8) | 361 | 361 (100%) | 359 (99%) | 361 (100%) | 361 (100%) | 361 (100%) | 361 (100%) | **361 (100%)** | 361 (100%) | equal (+0) |
| Debian 13 (6.12) | 366 | 366 (100%) | 364 (99%) | 366 (100%) | 366 (100%) | 366 (100%) | 366 (100%) | **366 (100%)** | 366 (100%) | equal (+0) |

### kernel selftests: 281 reference programs (percent of the loadable denominator = reference minus class-(i) rejections of the v4 object)

| kernel | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass base (neither lowering) | + sdiv_lower only | + xadd_dead only | **+ both** | + both and best clang | **+ both vs best clang** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Ubuntu 20.04 (5.4) | 186 | 25 (13%) | 38 (20%) | 38 (20%) | 138 (74%) | 138 (74%) | 138 (74%) | **138 (74%)** | 144 (77%) | better (+100) |
| Debian 11 (5.10) | 197 | 23 (12%) | 36 (18%) | 36 (18%) | 141 (72%) | 141 (72%) | 141 (72%) | **141 (72%)** | 142 (72%) | better (+105) |
| Ubuntu 22.04 (5.15) | 198 | 42 (21%) | 56 (28%) | 57 (29%) | 160 (81%) | 160 (81%) | 160 (81%) | **160 (81%)** | 163 (82%) | better (+103) |
| Debian 12 (6.1) | 203 | 50 (25%) | 70 (34%) | 71 (35%) | 172 (85%) | 172 (85%) | 172 (85%) | **172 (85%)** | 175 (86%) | better (+101) |
| Ubuntu 24.04 (6.8) | 273 | 243 (89%) | 242 (89%) | 243 (89%) | 242 (89%) | 242 (89%) | 242 (89%) | **242 (89%)** | 243 (89%) | worse (-1) |
| Debian 13 (6.12) | 281 | 281 (100%) | 273 (97%) | 281 (100%) | 281 (100%) | 281 (100%) | 281 (100%) | **281 (100%)** | 281 (100%) | equal (+0) |

### micro-programs: 22 reference programs (percent of the loadable denominator = reference minus class-(i) rejections of the v4 object)

| kernel | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass base (neither lowering) | + sdiv_lower only | + xadd_dead only | **+ both** | + both and best clang | **+ both vs best clang** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Ubuntu 20.04 (5.4) | 15 | 5 (33%) | 8 (53%) | 8 (53%) | 7 (47%) | 8 (53%) | 8 (53%) | **9 (60%)** | 9 (60%) | better (+1) |
| Debian 11 (5.10) | 17 | 7 (41%) | 11 (65%) | 11 (65%) | 10 (59%) | 11 (65%) | 11 (65%) | **12 (71%)** | 12 (71%) | better (+1) |
| Ubuntu 22.04 (5.15) | 18 | 10 (56%) | 12 (67%) | 13 (72%) | 13 (72%) | 14 (78%) | 13 (72%) | **14 (78%)** | 14 (78%) | better (+1) |
| Debian 12 (6.1) | 20 | 13 (65%) | 15 (75%) | 16 (80%) | 16 (80%) | 17 (85%) | 16 (80%) | **17 (85%)** | 17 (85%) | better (+1) |
| Ubuntu 24.04 (6.8) | 22 | 20 (91%) | 18 (82%) | 20 (91%) | 20 (91%) | 20 (91%) | 20 (91%) | **20 (91%)** | 20 (91%) | equal (+0) |
| Debian 13 (6.12) | 22 | 22 (100%) | 20 (91%) | 22 (100%) | 22 (100%) | 22 (100%) | 22 (100%) | **22 (100%)** | 22 (100%) | equal (+0) |

### all: 669 reference programs (percent of the loadable denominator = reference minus class-(i) rejections of the v4 object)

| kernel | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass base (neither lowering) | + sdiv_lower only | + xadd_dead only | **+ both** | + both and best clang | **+ both vs best clang** |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Ubuntu 20.04 (5.4) | 466 | 217 (47%) | 292 (63%) | 292 (63%) | 349 (75%) | 350 (75%) | 403 (86%) | **404 (87%)** | 411 (88%) | better (+112) |
| Debian 11 (5.10) | 568 | 289 (51%) | 382 (67%) | 382 (67%) | 429 (76%) | 430 (76%) | 499 (88%) | **500 (88%)** | 501 (88%) | better (+118) |
| Ubuntu 22.04 (5.15) | 573 | 363 (63%) | 419 (73%) | 423 (74%) | 526 (92%) | 527 (92%) | 526 (92%) | **527 (92%)** | 530 (92%) | better (+104) |
| Debian 12 (6.1) | 579 | 373 (64%) | 438 (76%) | 442 (76%) | 541 (93%) | 542 (94%) | 541 (93%) | **542 (94%)** | 547 (94%) | better (+100) |
| Ubuntu 24.04 (6.8) | 656 | 624 (95%) | 619 (94%) | 624 (95%) | 623 (95%) | 623 (95%) | 623 (95%) | **623 (95%)** | 624 (95%) | worse (-1) |
| Debian 13 (6.12) | 669 | 669 (100%) | 657 (98%) | 669 (100%) | 669 (100%) | 669 (100%) | 669 (100%) | **669 (100%)** | 669 (100%) | equal (+0) |


## T2. Programs flipped from rejected to accepted by each pass (reference set; "base" = the row with both lowerings off in the lowerings flow)

| kernel | pop | flipped by xadd_dead | flipped by sdiv_lower | needs both | accepted with, rejected without (total) | **regressions** (accepted without the lowerings, rejected with them) |
|---|---|---:|---:|---:|---:|---:|
| Ubuntu 20.04 (5.4) | real tools (lbt+boot) | 53 | 0 | 0 | 53 | 0 |
| Ubuntu 20.04 (5.4) | kernel selftests | 0 | 0 | 0 | 0 | 0 |
| Ubuntu 20.04 (5.4) | micro-programs | 1 | 1 | 0 | 2 | 0 |
| Ubuntu 20.04 (5.4) | all | 54 | 1 | 0 | 55 | 0 |
| Debian 11 (5.10) | real tools (lbt+boot) | 69 | 0 | 0 | 69 | 0 |
| Debian 11 (5.10) | kernel selftests | 0 | 0 | 0 | 0 | 0 |
| Debian 11 (5.10) | micro-programs | 1 | 1 | 0 | 2 | 0 |
| Debian 11 (5.10) | all | 70 | 1 | 0 | 71 | 0 |
| Ubuntu 22.04 (5.15) | real tools (lbt+boot) | 0 | 0 | 0 | 0 | 0 |
| Ubuntu 22.04 (5.15) | kernel selftests | 0 | 0 | 0 | 0 | 0 |
| Ubuntu 22.04 (5.15) | micro-programs | 0 | 1 | 0 | 1 | 0 |
| Ubuntu 22.04 (5.15) | all | 0 | 1 | 0 | 1 | 0 |
| Debian 12 (6.1) | real tools (lbt+boot) | 0 | 0 | 0 | 0 | 0 |
| Debian 12 (6.1) | kernel selftests | 0 | 0 | 0 | 0 | 0 |
| Debian 12 (6.1) | micro-programs | 0 | 1 | 0 | 1 | 0 |
| Debian 12 (6.1) | all | 0 | 1 | 0 | 1 | 0 |
| Ubuntu 24.04 (6.8) | real tools (lbt+boot) | 0 | 0 | 0 | 0 | 0 |
| Ubuntu 24.04 (6.8) | kernel selftests | 0 | 0 | 0 | 0 | 0 |
| Ubuntu 24.04 (6.8) | micro-programs | 0 | 0 | 0 | 0 | 0 |
| Ubuntu 24.04 (6.8) | all | 0 | 0 | 0 | 0 | 0 |
| Debian 13 (6.12) | real tools (lbt+boot) | 0 | 0 | 0 | 0 | 0 |
| Debian 13 (6.12) | kernel selftests | 0 | 0 | 0 | 0 | 0 |
| Debian 13 (6.12) | micro-programs | 0 | 0 | 0 | 0 | 0 |
| Debian 13 (6.12) | all | 0 | 0 | 0 | 0 | 0 |

Control: the row with both lowerings off in the lowerings flow must equal the base flow; mismatches (accepted in one, not the other), reference set:

| kernel | mismatches |
|---|---:|
| Ubuntu 20.04 (5.4) | 0  |
| Debian 11 (5.10) | 0  |
| Ubuntu 22.04 (5.15) | 0  |
| Debian 12 (6.1) | 0  |
| Ubuntu 24.04 (6.8) | 0  |
| Debian 13 (6.12) | 0  |


## T3. With both lowerings vs rebuilding (reference set; per program)


### real tools (lbt+boot): 366 programs

| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only |
|---|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 (5.4) | 245 | 12 | 1 | 108 | 12 | 1 |
| Debian 11 (5.10) | 335 | 12 | 0 | 19 | 12 | 0 |
| Ubuntu 22.04 (5.15) | 353 | 0 | 0 | 13 | 2 | 0 |
| Debian 12 (6.1) | 353 | 0 | 2 | 11 | 2 | 2 |
| Ubuntu 24.04 (6.8) | 361 | 0 | 0 | 5 | 2 | 0 |
| Debian 13 (6.12) | 366 | 0 | 0 | 0 | 2 | 0 |

### kernel selftests: 281 programs

| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only |
|---|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 (5.4) | 32 | 106 | 6 | 137 | 106 | 6 |
| Debian 11 (5.10) | 35 | 106 | 1 | 139 | 106 | 1 |
| Ubuntu 22.04 (5.15) | 54 | 106 | 3 | 118 | 107 | 3 |
| Debian 12 (6.1) | 68 | 104 | 3 | 106 | 105 | 3 |
| Ubuntu 24.04 (6.8) | 242 | 0 | 1 | 38 | 1 | 1 |
| Debian 13 (6.12) | 281 | 0 | 0 | 0 | 8 | 0 |

### micro-programs: 22 programs

| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only |
|---|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 (5.4) | 8 | 1 | 0 | 13 | 1 | 0 |
| Debian 11 (5.10) | 11 | 1 | 0 | 10 | 1 | 0 |
| Ubuntu 22.04 (5.15) | 13 | 1 | 0 | 8 | 2 | 0 |
| Debian 12 (6.1) | 16 | 1 | 0 | 5 | 2 | 0 |
| Ubuntu 24.04 (6.8) | 20 | 0 | 0 | 2 | 2 | 0 |
| Debian 13 (6.12) | 22 | 0 | 0 | 0 | 2 | 0 |

### all: 669 programs

| kernel | both load | ePass only | best-rebuild only | neither | ePass only vs -mcpu=v1 | v1-rebuild only |
|---|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 (5.4) | 285 | 119 | 7 | 258 | 119 | 7 |
| Debian 11 (5.10) | 381 | 119 | 1 | 168 | 119 | 1 |
| Ubuntu 22.04 (5.15) | 420 | 107 | 3 | 139 | 111 | 3 |
| Debian 12 (6.1) | 437 | 105 | 5 | 122 | 109 | 5 |
| Ubuntu 24.04 (6.8) | 623 | 0 | 1 | 45 | 5 | 1 |
| Debian 13 (6.12) | 669 | 0 | 0 | 0 | 12 | 0 |


## T4. Where the rebuild still loads and ePass with both lowerings does not (reference set, all populations)


**Ubuntu 20.04 (5.4)**: 7 programs

3x st applied/v:precision/bounds; 1x lbt applied/v:precision/bounds; 1x st applied/iii:loop; 1x st applied/iv:complexity; 1x st fallback/epass: no stack space: no stack space for ePass sl
- lbt/ksnoop.bpf.o:kprobe_entry [applied/v:precision/bounds] R4 unbounded memory access, make sure to bounds check any array access (loads at v1 v2)
- st/loop6.bpf.o:trace_virtqueue_add_sgs [applied/iii:loop] infinite loop detected at insn 143 (loads at v1 v2)
- st/strobemeta.bpf.o:on_event [applied/v:precision/bounds] math between map_value pointer and register with unbounded min value i (loads at v1 v2 v3)
- st/strobemeta_nounroll2.bpf.o:on_event [applied/iv:complexity] BPF program is too large. Processed 1000001 insn (loads at v1 v2 v3 v4)
- st/test_l4lb_noinline.bpf.o:balancer_ingress [fallback/epass: no stack space: no stack space for ePass sl] unknown opcode d7 (loads at v1 v2 v3)
- st/test_xdp_noinline.bpf.o:balancer_ingress_v4 [applied/v:precision/bounds] R7 invalid mem access 'inv' (loads at v1 v2 v3)
- st/test_xdp_noinline.bpf.o:balancer_ingress_v6 [applied/v:precision/bounds] R7 invalid mem access 'inv' (loads at v1 v2 v3)

**Debian 11 (5.10)**: 1 programs

1x st fallback/epass: no stack space: no stack space for ePass sl
- st/test_l4lb_noinline.bpf.o:balancer_ingress [fallback/epass: no stack space: no stack space for ePass sl] unknown opcode d7 (loads at v1 v2 v3)

**Ubuntu 22.04 (5.15)**: 3 programs

2x st fallback/epass: no stack space: no stack space for ePass sl; 1x st applied/iv:complexity
- st/strobemeta_nounroll2.bpf.o:on_event [applied/iv:complexity] BPF program is too large. Processed 1000001 insn (loads at v1 v2 v3 v4)
- st/test_cls_redirect_subprogs.bpf.o:cls_redirect [fallback/epass: no stack space: no stack space for ePass sl] unknown opcode d7 (loads at v1 v2 v3)
- st/test_l4lb_noinline.bpf.o:balancer_ingress [fallback/epass: no stack space: no stack space for ePass sl] unknown opcode d7 (loads at v1 v2 v3)

**Debian 12 (6.1)**: 5 programs

2x lbt fallback/epass: unsupported: a subprogram lost its last ref; 2x st fallback/epass: no stack space: no stack space for ePass sl; 1x st applied/v:precision/bounds
- lbt/memleak.bpf.o:memleak__kmalloc_node [fallback/epass: unsupported: a subprogram lost its last ref] BPF_LDX uses reserved fields (loads at v1 v2 v3)
- lbt/memleak.bpf.o:memleak__kmem_cache_alloc_node [fallback/epass: unsupported: a subprogram lost its last ref] BPF_LDX uses reserved fields (loads at v1 v2 v3)
- st/strobemeta_bpf_loop.bpf.o:on_event [applied/v:precision/bounds] math between map_value pointer and register with unbounded min value i (loads at v1 v2 v3 v4)
- st/test_cls_redirect_subprogs.bpf.o:cls_redirect [fallback/epass: no stack space: no stack space for ePass sl] unknown opcode d7 (loads at v1 v2 v3)
- st/test_l4lb_noinline.bpf.o:balancer_ingress [fallback/epass: no stack space: no stack space for ePass sl] unknown opcode d7 (loads at v1 v2 v3)

**Ubuntu 24.04 (6.8)**: 1 programs

1x st applied/v:precision/bounds
- st/strobemeta_bpf_loop.bpf.o:on_event [applied/v:precision/bounds] math between map_value pointer and register with unbounded min value i (loads at v1 v2 v3 v4)

**Debian 13 (6.12)**: 0 programs




## T5. Reference-kernel check: ePass on the kernels that need no lowering (strict regressions: stock v4 object accepted, ePass output rejected; reference set)

| kernel | accepted by v4 object | ePass base | ePass with both lowerings | strict regressions base | strict regressions with both |
|---|---:|---:|---:|---:|---:|
| Ubuntu 20.04 (5.4) | 217 | 349 | 404 | 1 | 1 |
| Debian 11 (5.10) | 289 | 429 | 500 | 0 | 0 |
| Ubuntu 22.04 (5.15) | 363 | 526 | 527 | 1 | 1 |
| Debian 12 (6.1) | 373 | 541 | 542 | 1 | 1 |
| Ubuntu 24.04 (6.8) | 624 | 623 | 623 | 1 | 1 |
| Debian 13 (6.12) | 669 | 669 | 669 | 0 | 0 |
