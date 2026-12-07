# Headline: portability to older kernels, reference = Linux 6.12.118 (programs accepted by Debian 13 with the clang-21 -mcpu=v4 object)

669 reference programs (real tools 366, selftests 281, micro 22). Every cell is a verdict of the kernel in the row (guest booted from the distribution image; the vanilla row is a stock 6.6.163 build). Percent = of the loadable denominator (reference programs minus those that kernel rejects for a non-verifier reason such as a missing kfunc/helper/attach target with the v4 object).

* "ePass, earlier core" = the first ePass core (no bpf-to-bpf calls); "ePass, subprograms" = subprograms, callbacks, may_goto and the eight repair passes; "ePass, + lowerings" = that plus `xadd_dead` + `sdiv_lower`. ePass lowers the v4 object to the kernel level (v3 for 5.4-6.1, v4 from 6.6).
* best clang = per-program best of clang -mcpu v1..v4 (an oracle that needs the source and a rebuild).


## real tools (bcc libbpf-tools + libbpf-bootstrap): 366 reference programs

| kernel | uname | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass, earlier core | ePass, subprograms | **ePass, + lowerings** | + lowerings minus best clang |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 5.4.0-216 | 265 | 187 (71%) | 246 (93%) | 246 (93%) | 195 (74%) | 204 (77%) | **257 (97%)** | +11 |
| Debian 11 | 5.10.0-46 | 354 | 259 (73%) | 335 (95%) | 335 (95%) | 268 (76%) | 278 (79%) | **347 (98%)** | +12 |
| Ubuntu 22.04 | 5.15.0-203 | 357 | 311 (87%) | 351 (98%) | 353 (99%) | 328 (92%) | 353 (99%) | **353 (99%)** | +0 |
| Debian 12 | 6.1.0-57 | 356 | 310 (87%) | 353 (99%) | 355 (100%) | 331 (93%) | 355 (100%) | **355 (100%)** | +0 |
| Ubuntu 24.04 | 6.8.0-147 | 361 | 361 (100%) | 359 (99%) | 361 (100%) | 361 (100%) | 361 (100%) | **361 (100%)** | +0 |
| vanilla 6.6.163 | 6.6.163 | 359 | 358 (100%) | 356 (99%) | 358 (100%) | n/a | 358 (100%) | **358 (100%)** | +0 |
| Debian 13 (REFERENCE) | 6.12.118 | 366 | 366 (100%) | 364 (99%) | 366 (100%) | 366 (100%) | 366 (100%) | **366 (100%)** | +0 |

## kernel selftests: 281 reference programs

| kernel | uname | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass, earlier core | ePass, subprograms | **ePass, + lowerings** | + lowerings minus best clang |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 5.4.0-216 | 186 | 25 (13%) | 38 (20%) | 38 (20%) | 130 (70%) | 139 (75%) | **139 (75%)** | +101 |
| Debian 11 | 5.10.0-46 | 197 | 23 (12%) | 36 (18%) | 36 (18%) | 133 (68%) | 142 (72%) | **142 (72%)** | +106 |
| Ubuntu 22.04 | 5.15.0-203 | 198 | 42 (21%) | 56 (28%) | 57 (29%) | 152 (77%) | 162 (82%) | **162 (82%)** | +105 |
| Debian 12 | 6.1.0-57 | 203 | 50 (25%) | 70 (34%) | 71 (35%) | 158 (78%) | 175 (86%) | **175 (86%)** | +104 |
| Ubuntu 24.04 | 6.8.0-147 | 273 | 243 (89%) | 242 (89%) | 243 (89%) | 242 (89%) | 243 (89%) | **243 (89%)** | +0 |
| vanilla 6.6.163 | 6.6.163 | 267 | 238 (89%) | 237 (89%) | 238 (89%) | n/a | 238 (89%) | **238 (89%)** | +0 |
| Debian 13 (REFERENCE) | 6.12.118 | 281 | 281 (100%) | 273 (97%) | 281 (100%) | 280 (100%) | 281 (100%) | **281 (100%)** | +0 |

## compiled-C programs: real tools + micro + selftests that are not inline-asm v4 tests: 562 reference programs

| kernel | uname | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass, earlier core | ePass, subprograms | **ePass, + lowerings** | + lowerings minus best clang |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 5.4.0-216 | 359 | 217 (60%) | 292 (81%) | 292 (81%) | 228 (64%) | 244 (68%) | **299 (83%)** | +7 |
| Debian 11 | 5.10.0-46 | 461 | 289 (63%) | 382 (83%) | 382 (83%) | 307 (67%) | 324 (70%) | **395 (86%)** | +13 |
| Ubuntu 22.04 | 5.15.0-203 | 466 | 363 (78%) | 419 (90%) | 423 (91%) | 389 (83%) | 422 (91%) | **423 (91%)** | +0 |
| Debian 12 | 6.1.0-57 | 472 | 371 (79%) | 436 (92%) | 440 (93%) | 401 (85%) | 440 (93%) | **441 (93%)** | +1 |
| Ubuntu 24.04 | 6.8.0-147 | 549 | 518 (94%) | 513 (93%) | 518 (94%) | 517 (94%) | 518 (94%) | **518 (94%)** | +0 |
| vanilla 6.6.163 | 6.6.163 | 541 | 509 (94%) | 504 (93%) | 509 (94%) | n/a | 509 (94%) | **509 (94%)** | +0 |
| Debian 13 (REFERENCE) | 6.12.118 | 562 | 562 (100%) | 550 (98%) | 562 (100%) | 561 (100%) | 562 (100%) | **562 (100%)** | +0 |

## selftests written as inline asm with v4 instructions (a rebuild at a lower -mcpu cannot remove the instruction): 107 reference programs

| kernel | uname | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass, earlier core | ePass, subprograms | **ePass, + lowerings** | + lowerings minus best clang |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 5.4.0-216 | 107 | 0 (0%) | 0 (0%) | 0 (0%) | 104 (97%) | 106 (99%) | **106 (99%)** | +106 |
| Debian 11 | 5.10.0-46 | 107 | 0 (0%) | 0 (0%) | 0 (0%) | 104 (97%) | 106 (99%) | **106 (99%)** | +106 |
| Ubuntu 22.04 | 5.15.0-203 | 107 | 0 (0%) | 0 (0%) | 0 (0%) | 104 (97%) | 106 (99%) | **106 (99%)** | +106 |
| Debian 12 | 6.1.0-57 | 107 | 2 (2%) | 2 (2%) | 2 (2%) | 104 (97%) | 106 (99%) | **106 (99%)** | +104 |
| Ubuntu 24.04 | 6.8.0-147 | 107 | 106 (99%) | 106 (99%) | 106 (99%) | 106 (99%) | 106 (99%) | **106 (99%)** | +0 |
| vanilla 6.6.163 | 6.6.163 | 107 | 106 (99%) | 106 (99%) | 106 (99%) | n/a | 106 (99%) | **106 (99%)** | +0 |
| Debian 13 (REFERENCE) | 6.12.118 | 107 | 107 (100%) | 107 (100%) | 107 (100%) | 107 (100%) | 107 (100%) | **107 (100%)** | +0 |

## all populations: 669 reference programs

| kernel | uname | denominator | v4 object | clang -mcpu=v1 | best clang -mcpu | ePass, earlier core | ePass, subprograms | **ePass, + lowerings** | + lowerings minus best clang |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Ubuntu 20.04 | 5.4.0-216 | 466 | 217 (47%) | 292 (63%) | 292 (63%) | 332 (71%) | 350 (75%) | **405 (87%)** | +113 |
| Debian 11 | 5.10.0-46 | 568 | 289 (51%) | 382 (67%) | 382 (67%) | 411 (72%) | 430 (76%) | **501 (88%)** | +119 |
| Ubuntu 22.04 | 5.15.0-203 | 573 | 363 (63%) | 419 (73%) | 423 (74%) | 493 (86%) | 528 (92%) | **529 (92%)** | +106 |
| Debian 12 | 6.1.0-57 | 579 | 373 (64%) | 438 (76%) | 442 (76%) | 505 (87%) | 546 (94%) | **547 (94%)** | +105 |
| Ubuntu 24.04 | 6.8.0-147 | 656 | 624 (95%) | 619 (94%) | 624 (95%) | 623 (95%) | 624 (95%) | **624 (95%)** | +0 |
| vanilla 6.6.163 | 6.6.163 | 648 | 615 (95%) | 610 (94%) | 615 (95%) | n/a | 615 (95%) | **615 (95%)** | +0 |
| Debian 13 (REFERENCE) | 6.12.118 | 669 | 669 (100%) | 657 (98%) | 669 (100%) | 668 (100%) | 669 (100%) | **669 (100%)** | +0 |
