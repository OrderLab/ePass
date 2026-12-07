# Does the repaired program still work? Differential behaviour of original versus ePass-repaired tracexec BPF programs

**Provenance (applies to every table in this directory).** tracexec commits (a clone of the public repository; only its BPF C source is compiled, with the flags of `build.rs` + libbpf-cargo, no build script run): `de253446209c4ede28d1c43eb844ab228c5142c0` (v0.8.0, 2024-10-27, the release current in Dec 2024; v0.8.1/0.8.2 have the same BPF source), `e50de2fce440367ec3daae70bb014104a4dbba08` (v0.13.0, the parent of PR #106), `71dc053aa68bbc3d20446e1083c660b558706b7a` (PR #106).
Compilers: Ubuntu clang 17.0.6, 18.1.8, 19.1.7, 20.1.8, 21.1.8 (`-g -O2 -target bpf`, `-D TRACEXEC_TARGET_X86_64 -D MAX_CPUS=64 -D__TARGET_ARCH_x86 -fno-stack-protector`, libbpf BPF headers of the libbpf-sys version in each commit's Cargo.lock; `rel` = no `-DEBPF_DEBUG`, `debug` = with; libbpf linker pass via `bpftool gen object`).
Kernels: vanilla 6.12.120 (guest g612b; the result files keep the name g612d that the scripts use for this kernel), 6.6.163 (g66b), 6.6.66 (g6666; same configuration recipe as the main kernels, clang 21 host compiler, `-Wno-error`), 6.6.63 and 6.6.70 (built the same way and booted as extra guests); JIT on, root loader, `kernel.bpf_stats_enabled` 0 except in the run-time columns of `behaviour.md`.
ePass: the repository's code (`core-rs/` at commit `a2d2898`: the landed core with the optional passes, the repair driver and the search driver `epass-tune`; no lifter option, no study-specific changes; the numbers of the earlier measurements, made on the merged tree with the lifter option `trustframe`, are in the git history of these files); libbpf hook = the repository's libbpf submodule (libbpf 1.6 with the ePass hook and per-program `LIBBPF_EPASS_POPT_<prog>`); stock loader = libbpf 1.8 static.

Method: `tools/src/ytrun.c` is a minimal libbpf loader that sets what tracexec's userspace sets in "spawn a command" mode (rodata `follow_fork=1`, `tracee_pid`, `tracee_pidns_inum`, `max_num_cpus`, `cache` size), loads and attaches every program (fentry/fexit on the exec syscalls incl. the 32-bit compat entries, tp_btf fork, tp exit), starts `scripts/workload.sh` in a stopped child, and dumps the ring buffer as text (pids numbered by first appearance, no event ids or timestamps). The workload is sequential: 15 plain commands (argv/env strings, 300 arguments, open fds on regular files, /dev/null, a relative cwd, a shell exit code), and the execveat (path, fd + AT_EMPTY_PATH, dirfd-relative) and 32-bit compat (`int 0x80` execve and execveat, freestanding i386 helper) entry points: 38 exec events, 119,893 string records, 120,744 lines in total. The comparison masks the loader's comm and bit 0x40 (STR_READ_FAILURE: a non-sleepable program reading a user page that is not resident; it differs between two runs of the same original). Two runs of the same original are identical after that masking (checked on 6.12.120).

The tracee-side events do not depend on the compiler (the original objects of one commit give identical dumps; v0.8.0 differs from the two later commits in the event format), so the original of the same commit on 6.12.120 (clang 18 release build, `<g612d>/orig.<commit>_c18_rel`; it loads there) is the reference for every cell of every kernel. *Repaired* = the object loaded through the libbpf hook with the tuned `LIBBPF_EPASS_POPT_<prog>` of that kernel's own search (`popts/`), all ten programs through ePass.

| kernel | commit | clang | original | repaired | repaired vs original on the same kernel | repaired vs the 6.12.120 original of the same commit (mount ids and inode numbers masked: different VMs) |
|---|---|---|---|---|---|---|
| 6.6.66 | 71dc053 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.66 | 71dc053 | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.66 | 71dc053 | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.66 | 71dc053 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.66 | 71dc053 | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.66 | de25344 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.6.66 | de25344 | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.6.66 | de25344 | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.6.66 | de25344 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.6.66 | de25344 | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.6.66 | e50de2f | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.66 | e50de2f | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.66 | e50de2f | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.66 | e50de2f | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.66 | e50de2f | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | 71dc053 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | 71dc053 | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | 71dc053 | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | 71dc053 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | 71dc053 | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | de25344 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.6.163 | de25344 | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.6.163 | de25344 | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.6.163 | de25344 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.6.163 | de25344 | 21 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1493 lines) | identical (1493 lines) |
| 6.6.163 | e50de2f | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | e50de2f | 18 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | e50de2f | 19 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | e50de2f | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.6.163 | e50de2f | 21 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1479 lines) | identical (1479 lines) |
| 6.12.120 | 71dc053 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.12.120 | 71dc053 | 18 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1479 lines) | identical (1479 lines) |
| 6.12.120 | 71dc053 | 19 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1479 lines) | identical (1479 lines) |
| 6.12.120 | 71dc053 | 20 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1479 lines) | identical (1479 lines) |
| 6.12.120 | 71dc053 | 21 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1479 lines) | identical (1479 lines) |
| 6.12.120 | de25344 | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.12.120 | de25344 | 18 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1493 lines) | identical (1493 lines) |
| 6.12.120 | de25344 | 19 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1493 lines) | identical (1493 lines) |
| 6.12.120 | de25344 | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.12.120 | de25344 | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1493 lines) |
| 6.12.120 | e50de2f | 17 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.12.120 | e50de2f | 18 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1479 lines) | identical (1479 lines) |
| 6.12.120 | e50de2f | 19 | 10 loaded / 10 attached | 10 loaded / 10 attached | identical (1479 lines) | identical (1479 lines) |
| 6.12.120 | e50de2f | 20 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |
| 6.12.120 | e50de2f | 21 | LOAD FAILED (E2BIG) | 10 loaded / 10 attached | original does not load | identical (1479 lines) |

## Counts

| kernel | repaired objects run | identical to the 6.12.120 original of the same commit | original rejected and repaired object runs | original loads | ... and its events are identical |
|---|---|---|---|---|---|
| 6.6.66 | 15 | 15 | 15 | 0 | 0 |
| 6.6.163 | 15 | 15 | 13 | 2 | 2 |
| 6.12.120 | 15 | 15 | 7 | 8 | 8 |

## Run time of the programs (kernel.bpf_stats_enabled, one workload run, summed `run_time_ns` / `run_cnt`; noisy: shared host, one run each)

| kernel | object | program | original ns/run | repaired ns/run | repaired/original | jited bytes orig -> repaired |
|---|---|---|---|---|---|---|
| 6.6.163 | e50de2f_c21_rel | sys_execve | 19796 | 22479 | 1.14 | 6577 -> 6537 |
| 6.6.163 | e50de2f_c21_rel | compat_sys_execve | 15158 | 15439 | 1.02 | 6608 -> 6570 |
| 6.6.163 | e50de2f_c21_rel | sys_execveat | 619480961 | 600857529 | 0.97 | 6703 -> 6656 |
| 6.6.163 | e50de2f_c21_rel | compat_sys_execveat | 24626 | 15544 | 0.63 | 6735 -> 6688 |
| 6.12.120 | e50de2f_c18_rel | sys_execve | 17135 | 27309 | 1.59 | 6936 -> 6994 |
| 6.12.120 | e50de2f_c18_rel | compat_sys_execve | 12804 | 5611 | 0.44 | 6966 -> 7027 |
| 6.12.120 | e50de2f_c18_rel | sys_execveat | 676284956 | 670055635 | 0.99 | 7062 -> 7108 |
| 6.12.120 | e50de2f_c18_rel | compat_sys_execveat | 11892 | 12132 | 1.02 | 7094 -> 7145 |
| 6.12.120 | de25344_c18_rel | sys_execve | 13849 | 16605 | 1.20 | 6924 -> 6978 |
| 6.12.120 | de25344_c18_rel | compat_sys_execve | 12464 | 12704 | 1.02 | 6954 -> 7011 |
| 6.12.120 | de25344_c18_rel | sys_execveat | 703735360 | 664579620 | 0.94 | 7050 -> 7092 |
| 6.12.120 | de25344_c18_rel | compat_sys_execveat | 5225 | 12112 | 2.32 | 7082 -> 7129 |
## Run-time cost, repeated (6.12.120, e50de2f clang 18 release, original vs repaired, 7 alternating runs each, median ns per program run over the whole workload)

| program | original median | min-max | repaired median | min-max | repaired/original |
|---|---|---|---|---|---|
| sys_execve | 14244 | 7943-21440 | 14839 | 13540-19407 | 1.04 |
| compat_sys_execve | 10690 | 10449-70652 | 10720 | 10560-14417 | 1.00 |
| sys_execveat | 653540158 | 620236184-672395501 | 642068704 | 623392046-662646660 | 0.98 |
| compat_sys_execveat | 10484 | 10354-10625 | 10500 | 10404-12839 | 1.00 |
| sys_exit_execve | 7689 | 5057-9767 | 8015 | 7257-8631 | 1.04 |
| trace_fork | 7077 | 3987-7850 | 7635 | 7134-8054 | 1.08 |
| handle_exit | 7538 | 6156-8268 | 7805 | 7396-8468 | 1.04 |

`sys_execveat` is dominated by tracexec itself: for a *native* execveat it reads envp from the wrong register at these commits and walks tens of thousands of garbage pointers (about 650 ms per call, in the original as well). The two forget sites sit in the fd-bitmap callbacks, which run once per fd-bitmap word / set bit per exec; on this workload the repaired `sys_execve` costs 4 % more than the original (median of 7 runs on an otherwise idle guest), the other programs 0 to 8 % (within the spread).
The same measurement with 21 alternating runs gives 1.09 for `sys_execve` (13,271 against 14,500 ns, spread 12,319 to 16,400 and 8,097 to 21,244), 1.00 for `compat_sys_execve`, `sys_execveat` and `compat_sys_execveat`, 1.02 to 1.06 for the others. A first set of 7 runs made while two searches ran on the same guest gave 0.93 for `sys_execve`: the ratio is known to within about +-10 % only (one kernel, one object, a VM on a shared host; the merged tree's measurement gave 1.12).


