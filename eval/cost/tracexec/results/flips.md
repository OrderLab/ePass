# Second lever: branch polarity (`flip`), alone and with `forget` (sys_execve of selected release objects, `epass-tune --flips 150`)

**Provenance (applies to every table in this directory).** tracexec commits (a clone of the public repository; only its BPF C source is compiled, with the flags of `build.rs` + libbpf-cargo, no build script run): `de253446209c4ede28d1c43eb844ab228c5142c0` (v0.8.0, 2024-10-27, the release current in Dec 2024; v0.8.1/0.8.2 have the same BPF source), `e50de2fce440367ec3daae70bb014104a4dbba08` (v0.13.0, the parent of PR #106), `71dc053aa68bbc3d20446e1083c660b558706b7a` (PR #106).
Compilers: Ubuntu clang 17.0.6, 18.1.8, 19.1.7, 20.1.8, 21.1.8 (`-g -O2 -target bpf`, `-D TRACEXEC_TARGET_X86_64 -D MAX_CPUS=64 -D__TARGET_ARCH_x86 -fno-stack-protector`, libbpf BPF headers of the libbpf-sys version in each commit's Cargo.lock; `rel` = no `-DEBPF_DEBUG`, `debug` = with; libbpf linker pass via `bpftool gen object`).
Kernels: vanilla 6.12.120 (guest g612b; the result files keep the name g612d that the scripts use for this kernel), 6.6.163 (g66b), 6.6.66 (g6666; same configuration recipe as the main kernels, clang 21 host compiler, `-Wno-error`), 6.6.63 and 6.6.70 (built the same way and booted as extra guests); JIT on, root loader, `kernel.bpf_stats_enabled` 0 except in the run-time columns of `behaviour.md`.
ePass: the repository's code (`core-rs/` at commit `66da5e9`: the landed core with the optional passes, the repair driver and the search driver `epass-tune`; no lifter option, no study-specific changes; the numbers of the earlier measurements, made on the merged tree with the lifter option `trustframe`, are in the git history of these files); libbpf hook = the repository's libbpf submodule (libbpf 1.6 with the ePass hook and per-program `LIBBPF_EPASS_POPT_<prog>`); stock loader = libbpf 1.8 static.

Search driver as in `table_repair.md` (budget 300 loads, 240 s). flips only = `--no-forget --flips 150`; forget + flips = `--flips 150` (flips searched on top of the best forget set). processed = verifier instructions of the best accepted program; "-" = nothing accepted.

| kernel | object | mode | original | baseline (!phi) | best accepted | forget sites | flips kept | flip candidates | loads | search s |
|---|---|---|---|---|---|---|---|---|---|---|
| 6.6.66 | 71dc053_c17_rel | flips only | 1000001 | rejected (1000001) | - | 0 | 0 | 107 | 91 | 84.9 |
| 6.6.66 | 71dc053_c17_rel | forget + flips | 1000001 | rejected (1000001) | 170204 | 1 | 0 | 107 | 167 | 51.6 |
| 6.6.66 | de25344_c18_rel | flips only | 1000001 | rejected (1000001) | - | 0 | 0 | 105 | 89 | 82.6 |
| 6.6.66 | de25344_c18_rel | forget + flips | 1000001 | rejected (1000001) | 5760 | 3 | 1 | 105 | 166 | 32.9 |
| 6.6.66 | e50de2f_c21_rel | flips only | 1000001 | rejected (1000001) | - | 0 | 0 | 105 | 89 | 68.9 |
| 6.6.66 | e50de2f_c21_rel | forget + flips | 1000001 | rejected (1000001) | 6494 | 2 | 0 | 105 | 176 | 28.3 |
| 6.6.163 | e50de2f_c18_rel | flips only | 1000001 | rejected (1000001) | 990468 | 0 | 1 | 105 | 89 | 112.5 |
| 6.6.163 | e50de2f_c18_rel | forget + flips | 1000001 | rejected (1000001) | 5643 | 2 | 0 | 105 | 170 | 49.0 |
| 6.6.163 | e50de2f_c21_rel | flips only | 997830 | 880554 | 735398 | 0 | 3 | 105 | 105 | 115.0 |
| 6.6.163 | e50de2f_c21_rel | forget + flips | 997830 | 880554 | 4487 | 2 | 1 | 105 | 183 | 59.5 |
| 6.12.120 | e50de2f_c18_rel | flips only | 782448 | 820573 | 701624 | 0 | 3 | 105 | 98 | 58.2 |
| 6.12.120 | e50de2f_c18_rel | forget + flips | 782448 | 820573 | 4620 | 2 | 1 | 105 | 175 | 32.9 |
| 6.12.120 | e50de2f_c21_rel | flips only | 1000001 | rejected (1000001) | - | 0 | 0 | 105 | 89 | 69.6 |
| 6.12.120 | e50de2f_c21_rel | forget + flips | 1000001 | rejected (1000001) | 4022 | 2 | 1 | 105 | 170 | 31.6 |
