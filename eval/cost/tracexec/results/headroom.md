# Headroom of the cells that load, stock versus tuned (insns processed by the verifier; limit 1,000,000)

**Provenance (applies to every table in this directory).** tracexec commits (a clone of the public repository; only its BPF C source is compiled, with the flags of `build.rs` + libbpf-cargo, no build script run): `de253446209c4ede28d1c43eb844ab228c5142c0` (v0.8.0, 2024-10-27, the release current in Dec 2024; v0.8.1/0.8.2 have the same BPF source), `e50de2fce440367ec3daae70bb014104a4dbba08` (v0.13.0, the parent of PR #106), `71dc053aa68bbc3d20446e1083c660b558706b7a` (PR #106).
Compilers: Ubuntu clang 17.0.6, 18.1.8, 19.1.7, 20.1.8, 21.1.8 (`-g -O2 -target bpf`, `-D TRACEXEC_TARGET_X86_64 -D MAX_CPUS=64 -D__TARGET_ARCH_x86 -fno-stack-protector`, libbpf BPF headers of the libbpf-sys version in each commit's Cargo.lock; `rel` = no `-DEBPF_DEBUG`, `debug` = with; libbpf linker pass via `bpftool gen object`).
Kernels: vanilla 6.12.120 (guest g612b; the result files keep the name g612d that the scripts use for this kernel), 6.6.163 (g66b), 6.6.66 (g6666; same configuration recipe as the main kernels, clang 21 host compiler, `-Wno-error`), 6.6.63 and 6.6.70 (built the same way and booted as extra guests); JIT on, root loader, `kernel.bpf_stats_enabled` 0 except in the run-time columns of `behaviour.md`.
ePass: the repository's code (`core-rs/` at commit `a2d2898`: the landed core with the optional passes, the repair driver and the search driver `epass-tune`; no lifter option, no study-specific changes; the numbers of the earlier measurements, made on the merged tree with the lifter option `trustframe`, are in the git history of these files); libbpf hook = the repository's libbpf submodule (libbpf 1.6 with the ePass hook and per-program `LIBBPF_EPASS_POPT_<prog>`); stock loader = libbpf 1.8 static.

Heaviest of the 4 big programs. stock = original object (search driver's load, default rodata), baseline = ePass re-encoding without forgetting (`!phi`), tuned = after the `forget` search. headroom = 1,000,000 / processed. Kernels: 6.6.163 and 6.12.120 (6.6.66: no cell loads).

| kernel | commit | clang | stock | headroom | baseline | tuned | headroom | tuned/stock | sites | loads | search s |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.6.163 | v0.8.0 | 21 | 996,001 | 1.00x | 849,108 | 4,853 | 206.1x | 0.005 | 2/2/2/2 | 356 | 291.1 |
| 6.6.163 | e50de2f (pre-#106) | 21 | 997,865 | 1.00x | 880,588 | 4,863 | 205.6x | 0.005 | 2/2/2/2 | 364 | 229.4 |
| 6.12.120 | 71dc053 (#106) | 18 | 779,607 | 1.28x | 795,600 | 3,399 | 294.2x | 0.004 | 2/2/2/2 | 328 | 145.3 |
| 6.12.120 | 71dc053 (#106) | 19 | 774,805 | 1.29x | 793,782 | 3,397 | 294.4x | 0.004 | 2/2/2/2 | 328 | 131.2 |
| 6.12.120 | 71dc053 (#106) | 20 | 923,929 | 1.08x | rejected (E2BIG) | 4,821 | 207.4x | 0.005 | 2/2/2/2 | 312 | 187.8 |
| 6.12.120 | 71dc053 (#106) | 21 | 928,009 | 1.08x | rejected (E2BIG) | 4,813 | 207.8x | 0.005 | 2/2/2/2 | 312 | 189.4 |
| 6.12.120 | v0.8.0 | 18 | 782,480 | 1.28x | 820,604 | 4,754 | 210.3x | 0.006 | 2/2/2/2 | 344 | 155.3 |
| 6.12.120 | v0.8.0 | 19 | 777,796 | 1.29x | 818,786 | 4,749 | 210.6x | 0.006 | 2/2/2/2 | 344 | 171.9 |
| 6.12.120 | e50de2f (pre-#106) | 18 | 782,488 | 1.28x | 820,609 | 4,759 | 210.1x | 0.006 | 2/2/2/2 | 344 | 155.1 |
| 6.12.120 | e50de2f (pre-#106) | 19 | 777,804 | 1.29x | 818,791 | 4,754 | 210.3x | 0.006 | 2/2/2/2 | 344 | 152.9 |
