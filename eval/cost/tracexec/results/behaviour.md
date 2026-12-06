# Does the repaired program still work? Differential behaviour of original versus ePass-repaired tracexec BPF programs

**Provenance (applies to every table in this directory).** tracexec commits (a clone of the public repository; only its BPF C source is compiled, with the flags of `build.rs` + libbpf-cargo, no build script run): `de253446209c4ede28d1c43eb844ab228c5142c0` (v0.8.0, 2024-10-27, the release current in Dec 2024; v0.8.1/0.8.2 have the same BPF source), `e50de2fce440367ec3daae70bb014104a4dbba08` (v0.13.0, the parent of PR #106), `71dc053aa68bbc3d20446e1083c660b558706b7a` (PR #106).
Compilers: Ubuntu clang 17.0.6, 18.1.8, 19.1.7, 20.1.8, 21.1.8 (`-g -O2 -target bpf`, `-D TRACEXEC_TARGET_X86_64 -D MAX_CPUS=64 -D__TARGET_ARCH_x86 -fno-stack-protector`, libbpf BPF headers of the libbpf-sys version in each commit's Cargo.lock; `rel` = no `-DEBPF_DEBUG`, `debug` = with; libbpf linker pass via `bpftool gen object`).
Kernels: vanilla 6.12.120 (guest g612d), 6.6.163 (g66b), 6.6.66 (g6666; same configuration recipe as the main kernels, clang 21 host compiler, `-Wno-error`), 6.6.63 and 6.6.70 (built the same way and booted as extra guests); JIT on, root loader, `kernel.bpf_stats_enabled` 0 except in the run-time columns of `behaviour.md`.
ePass: the integrated experiment tree plus the search driver (`forget`/`flip`/`epass-tune`) plus the changes of this study (lifter option `trustframe`, multi-subprogram support in the search driver, full `func_info` in the driver, function-qualified directives; these changes are not in the repository, see README.md); libbpf hook = libbpf 1.6 with the ePass hook (+ per-program `LIBBPF_EPASS_POPT_<prog>`); stock loader = libbpf 1.8 static.

Method: `tools/src/ytrun.c` is a minimal libbpf loader that sets what tracexec's userspace sets in "spawn a command" mode (rodata `follow_fork=1`, `tracee_pid`, `tracee_pidns_inum`, `max_num_cpus`, `cache` size), loads and attaches every program (fentry/fexit on the exec syscalls incl. the 32-bit compat entries, tp_btf fork, tp exit), starts `scripts/workload.sh` in a stopped child, and dumps the ring buffer as text (pids numbered by first appearance, no event ids or timestamps). The workload is sequential: 15 plain commands (argv/env strings, 300 arguments, open fds on regular files, /dev/null, a relative cwd, a shell exit code), and the execveat (path, fd + AT_EMPTY_PATH, dirfd-relative) and 32-bit compat (`int 0x80` execve and execveat, freestanding i386 helper) entry points: 38 exec events, 119,893 string records, 120,744 lines in total. The comparison masks the loader's comm and bit 0x40 (STR_READ_FAILURE: a non-sleepable program reading a user page that is not resident; it differs between two runs of the same original). Two runs of the same original are identical after that masking (checked on 6.12.120).

The tracee-side events do not depend on the compiler: all 15 release objects of one commit give identical dumps on 6.6.63 (e50de2f and 71dc053 identical to each other; v0.8.0 differs from them in 38 lines, one per exec event, an older event format), so the original of the same commit on 6.6.63 (`results/behaviour/ev/orig.*`, where every original loads) is the reference for every cell. *Repaired* = the object loaded through the libbpf hook with the tuned `LIBBPF_EPASS_POPT_<prog>` of that kernel's own search (`popts/`), all ten programs through ePass.

| kernel | commit | clang | original | repaired | repaired vs original on the same kernel | repaired vs original of the same object on 6.6.63 (mount ids and inode numbers masked: different VMs) |
|---|---|---|---|---|---|---|
| 6.6.66 | 71dc053 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.66 | 71dc053 | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.66 | 71dc053 | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.66 | 71dc053 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.66 | 71dc053 | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.66 | de25344 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.6.66 | de25344 | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.6.66 | de25344 | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.6.66 | de25344 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.6.66 | de25344 | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.6.66 | e50de2f | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.66 | e50de2f | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.66 | e50de2f | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.66 | e50de2f | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.66 | e50de2f | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | 71dc053 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | 71dc053 | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | 71dc053 | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | 71dc053 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | 71dc053 | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | de25344 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.6.163 | de25344 | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.6.163 | de25344 | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.6.163 | de25344 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.6.163 | de25344 | 21 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1401 lines) | identical (1401 lines) |
| 6.6.163 | e50de2f | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | e50de2f | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | e50de2f | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | e50de2f | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.6.163 | e50de2f | 21 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1387 lines) | identical (1387 lines) |
| 6.12.120 | 71dc053 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.12.120 | 71dc053 | 18 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1387 lines) | identical (1387 lines) |
| 6.12.120 | 71dc053 | 19 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1387 lines) | identical (1387 lines) |
| 6.12.120 | 71dc053 | 20 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1387 lines) | identical (1387 lines) |
| 6.12.120 | 71dc053 | 21 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1387 lines) | identical (1387 lines) |
| 6.12.120 | de25344 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.12.120 | de25344 | 18 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1401 lines) | identical (1401 lines) |
| 6.12.120 | de25344 | 19 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1401 lines) | identical (1401 lines) |
| 6.12.120 | de25344 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.12.120 | de25344 | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1401 lines) |
| 6.12.120 | e50de2f | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.12.120 | e50de2f | 18 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1387 lines) | identical (1387 lines) |
| 6.12.120 | e50de2f | 19 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1387 lines) | identical (1387 lines) |
| 6.12.120 | e50de2f | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |
| 6.12.120 | e50de2f | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1387 lines) |

## Counts

| kernel | repaired objects run | identical to the 6.6.63 original | original rejected and repaired object runs | original loads | ... and its events are identical |
|---|---|---|---|---|---|
| 6.6.66 | 15 | 15 | 15 | 0 | 0 |
| 6.6.163 | 15 | 15 | 13 | 2 | 2 |
| 6.12.120 | 15 | 15 | 7 | 8 | 8 |

## Run time of the programs (kernel.bpf_stats_enabled, one workload run, summed `run_time_ns` / `run_cnt`; noisy: shared host, one run each)

| kernel | object | program | original ns/run | repaired ns/run | repaired/original | jited bytes orig -> repaired |
|---|---|---|---|---|---|---|
| 6.6.163 | e50de2f_c21_rel | sys_execve | 20156 | 19650 | 0.97 | 6577 -> 6537 |
| 6.6.163 | e50de2f_c21_rel | compat_sys_execve | 15389 | 15960 | 1.04 | 6608 -> 6570 |
| 6.6.163 | e50de2f_c21_rel | sys_execveat | 586623489 | 589239226 | 1.00 | 6703 -> 6656 |
| 6.6.163 | e50de2f_c21_rel | compat_sys_execveat | 40440 | 15158 | 0.37 | 6735 -> 6688 |
| 6.12.120 | e50de2f_c18_rel | sys_execve | 3868 | 14738 | 3.81 | 6936 -> 6994 |
| 6.12.120 | e50de2f_c18_rel | compat_sys_execve | 11612 | 5249 | 0.45 | 6966 -> 7027 |
| 6.12.120 | e50de2f_c18_rel | sys_execveat | 152548076 | 510260104 | 3.34 | 7062 -> 7108 |
| 6.12.120 | e50de2f_c18_rel | compat_sys_execveat | 11041 | 15098 | 1.37 | 7094 -> 7145 |
| 6.12.120 | de25344_c18_rel | sys_execve | 13186 | 13051 | 0.99 | 6924 -> 6978 |
| 6.12.120 | de25344_c18_rel | compat_sys_execve | 12484 | 12103 | 0.97 | 6954 -> 7011 |
| 6.12.120 | de25344_c18_rel | sys_execveat | 632317552 | 628189278 | 0.99 | 7050 -> 7092 |
| 6.12.120 | de25344_c18_rel | compat_sys_execveat | 10930 | 11742 | 1.07 | 7082 -> 7129 |

## Run-time cost, repeated (6.12.120, e50de2f clang 18 release, original vs repaired, 7 alternating runs each, median ns per program run over the whole workload; `results/behaviour/runtime_g612d/`)

| program | original median | min-max | repaired median | min-max | repaired/original |
|---|---|---|---|---|---|
| sys_execve | 13134 | 11878-24116 | 14688 | 11754-16451 | 1.12 |
| compat_sys_execve | 11321 | 4428-12012 | 11341 | 10500-15209 | 1.00 |
| sys_execveat | 157761802 | 145948362-159293166 | 158403076 | 143536451-162208554 | 1.00 |
| compat_sys_execveat | 10970 | 4714-12078 | 11406 | 8030-15253 | 1.04 |
| sys_exit_execve | 7331 | 3462-8150 | 8019 | 6727-11245 | 1.09 |
| trace_fork | 8437 | 6467-17447 | 8554 | 6411-10206 | 1.01 |
| handle_exit | 7495 | 6606-8594 | 8493 | 6707-9267 | 1.13 |

`sys_execveat` is dominated by tracexec itself: for a *native* execveat it reads envp from the wrong register at these commits and walks tens of thousands of garbage pointers (150 ms per call, in the original as well). The two forget sites sit in the fd-bitmap callbacks, which run once per fd-bitmap word / set bit per exec; on this workload the repaired `sys_execve` costs about 12% more than the original (median), the others 0-13% (within the spread). One kernel, one object, VM on a shared host.

