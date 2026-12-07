# ePass repair of the rejected (object, kernel) cells, userspace only, no source change

**Provenance (applies to every table in this directory).** tracexec commits (a clone of the public repository; only its BPF C source is compiled, with the flags of `build.rs` + libbpf-cargo, no build script run): `de253446209c4ede28d1c43eb844ab228c5142c0` (v0.8.0, 2024-10-27, the release current in Dec 2024; v0.8.1/0.8.2 have the same BPF source), `e50de2fce440367ec3daae70bb014104a4dbba08` (v0.13.0, the parent of PR #106), `71dc053aa68bbc3d20446e1083c660b558706b7a` (PR #106).
Compilers: Ubuntu clang 17.0.6, 18.1.8, 19.1.7, 20.1.8, 21.1.8 (`-g -O2 -target bpf`, `-D TRACEXEC_TARGET_X86_64 -D MAX_CPUS=64 -D__TARGET_ARCH_x86 -fno-stack-protector`, libbpf BPF headers of the libbpf-sys version in each commit's Cargo.lock; `rel` = no `-DEBPF_DEBUG`, `debug` = with; libbpf linker pass via `bpftool gen object`).
Kernels: vanilla 6.12.120 (guest g612b; the result files keep the name g612d that the scripts use for this kernel), 6.6.163 (g66b), 6.6.66 (g6666; same configuration recipe as the main kernels, clang 21 host compiler, `-Wno-error`), 6.6.63 and 6.6.70 (built the same way and booted as extra guests); JIT on, root loader, `kernel.bpf_stats_enabled` 0 except in the run-time columns of `behaviour.md`.
ePass: the repository's code (`core-rs/` at commit `a2d2898`: the landed core with the optional passes, the repair driver and the search driver `epass-tune`; no lifter option, no study-specific changes; the numbers of the earlier measurements, made on the merged tree with the lifter option `trustframe`, are in the git history of these files); libbpf hook = the repository's libbpf submodule (libbpf 1.6 with the ePass hook and per-program `LIBBPF_EPASS_POPT_<prog>`); stock loader = libbpf 1.8 static.

Objects: the release builds (flags of build.rs, no -mcpu) of tracexec at v0.8.0 (de25344), e50de2f and 71dc053 with clang 17-21. The four big programs of each object are `sys_execve`, `sys_execveat`, `compat_sys_execve`, `compat_sys_execveat` (the other six always load). A cell is repaired when all four load. Kernels: vanilla 6.6.66, 6.6.163, 6.12.120, verifier JIT on, root loader. Debug builds (`-DEBPF_DEBUG`): not repaired, ePass falls back (see below).

* **orig**: stock libbpf, loader configuration of tracexec (rodata `follow_fork=1`, `tracee_pid`, `max_num_cpus`, `cache` map size); processed = heaviest of the 4 programs, 1,000,001 = limit reached (E2BIG).
* **(a) default pipeline**: the repository's ePass (no lifter option) through the libbpf hook (`LIBBPF_ENABLE_EPASS=1`), no search; n/4 = programs ePass compiled, ok = programs the kernel accepts.
* **(b) tuned**: the `forget` search (`epass-tune -b 300 -s 240`, one search per program, kernel verifier as oracle) on top of the baseline `!phi`; numbers from the search driver (rodata at its defaults, +/-125 insns against the loader configuration). **verified** = the tuned directives loaded again through the libbpf hook with the tracexec loader configuration (`ytload-epass`, per-program `LIBBPF_EPASS_POPT_<prog>`): n/4 big programs accepted, heaviest processed.
* **(a-prime) baseline**: the search driver own baseline, ePass re-encoding with the pass `phi` off (`!phi`) and no forgetting: ok = programs the kernel accepts.
* sites = forget sites kept per program (sys_execve/sys_execveat/compat_sys_execve/compat_sys_execveat); loads and search time are summed over the four programs (each search on the guest, shared host: wall time is noisy); insns = largest program, original -> tuned bytecode length.

| kernel | commit | clang | orig | (a) default pipeline | (a-prime) baseline `!phi` (no forgetting) | (b) tuned: ok/4, heaviest | verified | sites | loads | search s | insns orig -> tuned |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.6.66 | 71dc053 (#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 170,238 | 4/4, 170,381 | 1/1/1/1 | 304 | 165.6 | 1,477 -> 1,471 |
| 6.6.66 | 71dc053 (#106) | 18 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 44,804 | 4/4, 44,945 | 2/2/2/2 | 280 | 163.1 | 1,466 -> 1,478 |
| 6.6.66 | 71dc053 (#106) | 19 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 44,655 | 4/4, 44,796 | 2/2/2/2 | 280 | 179.0 | 1,468 -> 1,478 |
| 6.6.66 | 71dc053 (#106) | 20 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,294 | 4/4, 6,438 | 2/2/2/2 | 348 | 136.9 | 1,397 -> 1,382 |
| 6.6.66 | 71dc053 (#106) | 21 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,294 | 4/4, 6,438 | 2/2/2/2 | 348 | 136.9 | 1,395 -> 1,380 |
| 6.6.66 | v0.8.0 | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 179,292 | 4/4, 179,435 | 2/1/2/2 | 299 | 181.1 | 1,472 -> 1,473 |
| 6.6.66 | v0.8.0 | 18 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,034 | 4/4, 6,175 | 3/3/3/3 | 296 | 162.4 | 1,461 -> 1,469 |
| 6.6.66 | v0.8.0 | 19 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,020 | 4/4, 6,161 | 3/3/3/3 | 296 | 156.7 | 1,463 -> 1,469 |
| 6.6.66 | v0.8.0 | 20 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,521 | 4/4, 6,665 | 2/2/2/2 | 348 | 144.6 | 1,387 -> 1,367 |
| 6.6.66 | v0.8.0 | 21 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,518 | 4/4, 6,662 | 2/2/2/2 | 348 | 129.7 | 1,385 -> 1,365 |
| 6.6.66 | e50de2f (pre-#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 14,691 | 4/4, 14,834 | 2/2/2/2 | 300 | 169.6 | 1,475 -> 1,476 |
| 6.6.66 | e50de2f (pre-#106) | 18 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,037 | 4/4, 6,178 | 3/3/3/3 | 296 | 153.8 | 1,464 -> 1,472 |
| 6.6.66 | e50de2f (pre-#106) | 19 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,023 | 4/4, 6,164 | 3/3/3/3 | 296 | 154.0 | 1,466 -> 1,472 |
| 6.6.66 | e50de2f (pre-#106) | 20 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,528 | 4/4, 6,672 | 2/2/2/2 | 348 | 127.6 | 1,393 -> 1,375 |
| 6.6.66 | e50de2f (pre-#106) | 21 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 6,528 | 4/4, 6,672 | 2/2/2/2 | 348 | 125.2 | 1,391 -> 1,373 |
| 6.6.163 | 71dc053 (#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 50,525 | 4/4, 50,668 | 2/2/2/2 | 316 | 275.5 | 1,477 -> 1,484 |
| 6.6.163 | 71dc053 (#106) | 18 | E2BIG (>1,000,000) | n/4=4/4, ok=4/4, heaviest 953,162 | ok=4/4, heaviest 955,375 | 4/4, 28,333 | 4/4, 28,474 | 2/2/2/2 | 284 | 333.1 | 1,466 -> 1,467 |
| 6.6.163 | 71dc053 (#106) | 19 | E2BIG (>1,000,000) | n/4=4/4, ok=4/4, heaviest 950,812 | ok=4/4, heaviest 953,025 | 4/4, 28,265 | 4/4, 28,406 | 2/2/2/2 | 284 | 332.5 | 1,468 -> 1,467 |
| 6.6.163 | 71dc053 (#106) | 20 | E2BIG (>1,000,000) | n/4=4/4, ok=4/4, heaviest 809,066 | ok=4/4, heaviest 797,285 | 4/4, 4,629 | 4/4, 4,773 | 2/2/2/2 | 359 | 285.7 | 1,397 -> 1,382 |
| 6.6.163 | 71dc053 (#106) | 21 | E2BIG (>1,000,000) | n/4=4/4, ok=4/4, heaviest 796,727 | ok=4/4, heaviest 812,019 | 4/4, 4,629 | 4/4, 4,773 | 2/2/2/2 | 364 | 281.4 | 1,395 -> 1,380 |
| 6.6.163 | v0.8.0 | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 3,884 | 4/4, 4,027 | 3/3/3/3 | 316 | 270.4 | 1,472 -> 1,477 |
| 6.6.163 | v0.8.0 | 18 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 5,674 | 4/4, 5,815 | 2/2/2/2 | 324 | 242.2 | 1,461 -> 1,465 |
| 6.6.163 | v0.8.0 | 19 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 5,666 | 4/4, 5,807 | 2/2/2/2 | 331 | 237.7 | 1,463 -> 1,465 |
| 6.6.163 | v0.8.0 | 20 | E2BIG (>1,000,000) | n/4=4/4, ok=4/4, heaviest 833,797 | ok=4/4, heaviest 845,655 | 4/4, 4,856 | 4/4, 5,000 | 2/2/2/2 | 352 | 298.4 | 1,387 -> 1,367 |
| 6.6.163 | e50de2f (pre-#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 3,887 | 4/4, 4,030 | 3/3/3/3 | 316 | 259.7 | 1,475 -> 1,480 |
| 6.6.163 | e50de2f (pre-#106) | 18 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 5,677 | 4/4, 5,818 | 2/2/2/2 | 324 | 215.6 | 1,464 -> 1,468 |
| 6.6.163 | e50de2f (pre-#106) | 19 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 5,669 | 4/4, 5,810 | 2/2/2/2 | 332 | 205.9 | 1,466 -> 1,468 |
| 6.6.163 | e50de2f (pre-#106) | 20 | E2BIG (>1,000,000) | n/4=4/4, ok=4/4, heaviest 857,779 | ok=4/4, heaviest 864,943 | 4/4, 4,863 | 4/4, 5,007 | 2/2/2/2 | 356 | 228.8 | 1,393 -> 1,375 |
| 6.12.120 | 71dc053 (#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 3,037 | 4/4, 3,180 | 2/2/2/2 | 336 | 105.9 | 1,477 -> 1,474 |
| 6.12.120 | v0.8.0 | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 2,964 | 4/4, 3,107 | 2/2/2/2 | 304 | 127.2 | 1,472 -> 1,473 |
| 6.12.120 | v0.8.0 | 20 | E2BIG (>1,000,000) | n/4=4/4, ok=4/4, heaviest 940,721 | ok=4/4, heaviest 953,025 | 4/4, 3,970 | 4/4, 4,114 | 3/3/3/3 | 356 | 206.7 | 1,387 -> 1,368 |
| 6.12.120 | v0.8.0 | 21 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 4,268 | 4/4, 4,412 | 2/2/2/2 | 316 | 148.4 | 1,385 -> 1,363 |
| 6.12.120 | e50de2f (pre-#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 2,969 | 4/4, 3,112 | 2/2/2/2 | 304 | 131.6 | 1,475 -> 1,476 |
| 6.12.120 | e50de2f (pre-#106) | 20 | E2BIG (>1,000,000) | n/4=4/4, ok=4/4, heaviest 966,237 | ok=4/4, heaviest 976,637 | 4/4, 3,975 | 4/4, 4,119 | 3/3/3/3 | 360 | 214.3 | 1,393 -> 1,376 |
| 6.12.120 | e50de2f (pre-#106) | 21 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | ok=0/4 | 4/4, 4,275 | 4/4, 4,419 | 2/2/2/2 | 312 | 172.7 | 1,391 -> 1,371 |

## Summary per kernel (release objects)

| kernel | cells | rejected by the stock kernel | repaired by the default pipeline | repaired by the baseline `!phi` alone | repaired by the search | verified through the libbpf hook | tuned processed (heaviest program) | loads per cell | search s per cell |
|---|---|---|---|---|---|---|---|---|---|
| 6.6.66 | 15 | 15 | 0 | 0 | 15 | 15 | 6,020-179,292 | 280-348 | 125-181 |
| 6.6.163 | 15 | 13 | 6 | 6 | 13 | 13 | 3,884-50,525 | 284-364 | 206-333 |
| 6.12.120 | 15 | 7 | 2 | 2 | 7 | 7 | 2,964-4,275 | 304-360 | 106-214 |

## Lifter coverage of the four big programs (fallback = ePass loads the original; reasons from the hook log; objects x 4 programs)

| objects | options | compiled | fallback and reason |
|---|---|---|---|
| 15 release | default pipeline, no lifter option | 60 | - |
| 15 debug (`-DEBPF_DEBUG`) | default pipeline, no lifter option | 12 | 48 x no stack space: combined stack of a call chain could exceed 512 bytes |

The repository's lifter bounds how far each function reaches below its pointer arguments (frame-reach analysis), so a spill slot fits in every release program. The debug builds still fall back on the combined-stack check: their call chains are within a few bytes of the verifier's 512-byte limit and ePass's own slots could push them over (the check is conservative).

## Debug builds (`-DEBPF_DEBUG`): the same procedure

A cell is repaired when all four big programs load. "compiled" = programs ePass compiled with the default pipeline (of 4 per object); the search of a program that does not compile ends at its first step (`combined stack of a call chain`). Verified = the tuned directives loaded again through the libbpf hook.

| kernel | commit | clang | orig | (a) default pipeline | (b) tuned: ok/4, heaviest | verified | sites | loads | insns orig -> tuned |
|---|---|---|---|---|---|---|---|---|---|
| 6.6.66 | 71dc053 (#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | 4/4, 180,036 | 4/4, 180,195 | 1/1/1/1 | 400 | 1,584 -> 1,566 |
| 6.6.66 | v0.8.0 | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | 4/4, 185,567 | 4/4, 185,726 | 1/1/1/1 | 364 | 1,573 -> 1,561 |
| 6.6.66 | e50de2f (pre-#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | 4/4, 185,570 | 4/4, 185,729 | 1/1/1/1 | 388 | 1,580 -> 1,562 |
| 6.6.163 | 71dc053 (#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | 4/4, 76,256 | 4/4, 76,415 | 2/2/2/2 | 408 | 1,584 -> 1,579 |
| 6.6.163 | v0.8.0 | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | 4/4, 79,135 | 4/4, 79,294 | 2/2/2/2 | 372 | 1,573 -> 1,570 |
| 6.6.163 | e50de2f (pre-#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | 4/4, 79,138 | 4/4, 79,297 | 2/2/2/2 | 396 | 1,580 -> 1,571 |
| 6.12.120 | 71dc053 (#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | 4/4, 3,608 | 4/4, 3,767 | 2/2/2/2 | 432 | 1,584 -> 1,576 |
| 6.12.120 | v0.8.0 | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | 4/4, 3,191 | 4/4, 3,350 | 2/2/2/2 | 400 | 1,573 -> 1,567 |
| 6.12.120 | e50de2f (pre-#106) | 17 | E2BIG (>1,000,000) | n/4=4/4, ok=0/4 | 4/4, 3,189 | 4/4, 3,348 | 2/2/2/2 | 424 | 1,580 -> 1,568 |

| kernel | debug cells | rejected by the stock kernel | compiled by the default pipeline (programs, of 60) | rejected cells repaired by the default pipeline | rejected cells repaired by the search | verified through the libbpf hook | not repairable: ePass does not compile (cells) |
|---|---|---|---|---|---|---|---|
| 6.6.66 | 15 | 15 | 12 | 0 | 3 | 3 | 12 |
| 6.6.163 | 15 | 15 | 12 | 0 | 3 | 3 | 12 |
| 6.12.120 | 15 | 7 | 12 | 0 | 3 | 3 | 4 |
