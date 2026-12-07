# Verdicts of the unmodified tracexec BPF object (stock libbpf loader, `ytload-stock`, tracexec spawn-command rodata)

**Provenance (applies to every table in this directory).** tracexec commits (a clone of the public repository; only its BPF C source is compiled, with the flags of `build.rs` + libbpf-cargo, no build script run): `de253446209c4ede28d1c43eb844ab228c5142c0` (v0.8.0, 2024-10-27, the release current in Dec 2024; v0.8.1/0.8.2 have the same BPF source), `e50de2fce440367ec3daae70bb014104a4dbba08` (v0.13.0, the parent of PR #106), `71dc053aa68bbc3d20446e1083c660b558706b7a` (PR #106).
Compilers: Ubuntu clang 17.0.6, 18.1.8, 19.1.7, 20.1.8, 21.1.8 (`-g -O2 -target bpf`, `-D TRACEXEC_TARGET_X86_64 -D MAX_CPUS=64 -D__TARGET_ARCH_x86 -fno-stack-protector`, libbpf BPF headers of the libbpf-sys version in each commit's Cargo.lock; `rel` = no `-DEBPF_DEBUG`, `debug` = with; libbpf linker pass via `bpftool gen object`).
Kernels: vanilla 6.12.120 (guest g612d), 6.6.163 (g66b), 6.6.66 (g6666; same configuration recipe as the main kernels, clang 21 host compiler, `-Wno-error`), 6.6.63 and 6.6.70 (built the same way and booted as extra guests); JIT on, root loader, `kernel.bpf_stats_enabled` 0 except in the run-time columns of `behaviour.md`.
ePass: the repository's code (`core-rs/` at commit `a2d2898`: the landed core with the optional passes, the repair driver and the search driver `epass-tune`; no lifter option, no study-specific changes; the numbers of the earlier measurements, made on the merged tree with the lifter option `trustframe`, are in the git history of these files); libbpf hook = the repository's libbpf submodule (libbpf 1.6 with the ePass hook and per-program `LIBBPF_EPASS_POPT_<prog>`); stock loader = libbpf 1.8 static.

Kernels (all vanilla, same config recipe, CONFIG_BPF_JIT on, unprivileged BPF off, root loader): 6.12.120 (g612d), 6.6.163 (g66b), 6.6.66 (g6666), 6.6.63 and 6.6.70 (built the same way, booted as extra guests; they bracket the backport: 6.6.63 is the last release without it, 6.6.64..6.6.69 have it, 6.6.70 has the revert). Verdict of the **heaviest of the 4 big programs** (`sys_execve`, `sys_execveat`, `compat_sys_execve`, `compat_sys_execveat`; the other 6 of 10 programs of the object always load with < 300 insns). Cell = `OK <insns processed>` (all 10 programs load) or `REJECT` (`E2BIG`, -7, `BPF program is too large. Processed 1000001 insn`: the 4 big programs fail). Processed counts are taken from `processed N insns` of the verifier log. clang = Ubuntu 26.04 packages (the Dec-2024 CI used the clang 18 of Ubuntu 24.04, 18.1.3; the experiment used 18.1.8) 17.0.6, 18.1.8, 19.1.7, 20.1.8, 21.1.8; flags exactly those of build.rs + libbpf-cargo (`-g -O2 -target bpf`, no -mcpu); `rel` = release (no `-DEBPF_DEBUG`), `debug` = with `-DEBPF_DEBUG` (what `cargo build` of a debug profile does).

| tracexec commit | clang | build | 6.6.63 | 6.6.66 | 6.6.70 | 6.6.163 | 6.12.120 |
|---|---|---|---|---|---|---|---|
| v0.8.0 (2024-10-27) de25344 | 17 | rel | OK 22,027 | E2BIG (4/10 progs; 1,000,001) | OK 22,027 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| v0.8.0 (2024-10-27) de25344 | 17 | debug | OK 22,220 | E2BIG (4/10 progs; 1,000,001) | OK 22,220 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| v0.8.0 (2024-10-27) de25344 | 18 | rel | OK 10,524 | E2BIG (4/10 progs; 1,000,001) | OK 10,524 | E2BIG (4/10 progs; 1,000,001) | OK 782,605 |
| v0.8.0 (2024-10-27) de25344 | 18 | debug | OK 11,225 | E2BIG (4/10 progs; 1,000,001) | OK 11,225 | E2BIG (4/10 progs; 1,000,001) | OK 821,756 |
| v0.8.0 (2024-10-27) de25344 | 19 | rel | OK 10,447 | E2BIG (4/10 progs; 1,000,001) | OK 10,447 | E2BIG (4/10 progs; 1,000,001) | OK 777,921 |
| v0.8.0 (2024-10-27) de25344 | 19 | debug | OK 11,876 | E2BIG (4/10 progs; 1,000,001) | OK 11,876 | E2BIG (4/10 progs; 1,000,001) | OK 950,000 |
| v0.8.0 (2024-10-27) de25344 | 20 | rel | OK 9,508 | E2BIG (4/10 progs; 1,000,001) | OK 9,508 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| v0.8.0 (2024-10-27) de25344 | 20 | debug | OK 9,766 | E2BIG (4/10 progs; 1,000,001) | OK 9,766 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| v0.8.0 (2024-10-27) de25344 | 21 | rel | OK 9,408 | E2BIG (4/10 progs; 1,000,001) | OK 9,408 | OK 996,130 | E2BIG (4/10 progs; 1,000,001) |
| v0.8.0 (2024-10-27) de25344 | 21 | debug | OK 9,657 | E2BIG (4/10 progs; 1,000,001) | OK 9,657 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| pre-#106 (v0.13.0) e50de2f | 17 | rel | OK 22,030 | E2BIG (4/10 progs; 1,000,001) | OK 22,030 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| pre-#106 (v0.13.0) e50de2f | 17 | debug | OK 22,231 | E2BIG (4/10 progs; 1,000,001) | OK 22,231 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| pre-#106 (v0.13.0) e50de2f | 18 | rel | OK 10,527 | E2BIG (4/10 progs; 1,000,001) | OK 10,527 | E2BIG (4/10 progs; 1,000,001) | OK 782,613 |
| pre-#106 (v0.13.0) e50de2f | 18 | debug | OK 11,256 | E2BIG (4/10 progs; 1,000,001) | OK 11,256 | E2BIG (4/10 progs; 1,000,001) | OK 821,792 |
| pre-#106 (v0.13.0) e50de2f | 19 | rel | OK 10,450 | E2BIG (4/10 progs; 1,000,001) | OK 10,450 | E2BIG (4/10 progs; 1,000,001) | OK 777,929 |
| pre-#106 (v0.13.0) e50de2f | 19 | debug | OK 11,907 | E2BIG (4/10 progs; 1,000,001) | OK 11,907 | E2BIG (4/10 progs; 1,000,001) | OK 950,036 |
| pre-#106 (v0.13.0) e50de2f | 20 | rel | OK 9,517 | E2BIG (4/10 progs; 1,000,001) | OK 9,517 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| pre-#106 (v0.13.0) e50de2f | 20 | debug | OK 9,777 | E2BIG (4/10 progs; 1,000,001) | OK 9,777 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| pre-#106 (v0.13.0) e50de2f | 21 | rel | OK 9,417 | E2BIG (4/10 progs; 1,000,001) | OK 9,417 | OK 997,994 | E2BIG (4/10 progs; 1,000,001) |
| pre-#106 (v0.13.0) e50de2f | 21 | debug | OK 9,668 | E2BIG (4/10 progs; 1,000,001) | OK 9,668 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| PR #106 71dc053 | 17 | rel | OK 20,518 | E2BIG (4/10 progs; 1,000,001) | OK 20,518 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| PR #106 71dc053 | 17 | debug | OK 22,448 | E2BIG (4/10 progs; 1,000,001) | OK 22,448 | E2BIG (4/10 progs; 1,000,001) | E2BIG (4/10 progs; 1,000,001) |
| PR #106 71dc053 | 18 | rel | OK 9,764 | E2BIG (4/10 progs; 1,000,001) | OK 9,764 | E2BIG (4/10 progs; 1,000,001) | OK 779,732 |
| PR #106 71dc053 | 18 | debug | OK 10,946 | E2BIG (4/10 progs; 1,000,001) | OK 10,946 | E2BIG (4/10 progs; 1,000,001) | OK 793,885 |
| PR #106 71dc053 | 19 | rel | OK 9,712 | E2BIG (4/10 progs; 1,000,001) | OK 9,712 | E2BIG (4/10 progs; 1,000,001) | OK 774,930 |
| PR #106 71dc053 | 19 | debug | OK 11,599 | E2BIG (4/10 progs; 1,000,001) | OK 11,599 | E2BIG (4/10 progs; 1,000,001) | OK 915,248 |
| PR #106 71dc053 | 20 | rel | OK 8,811 | E2BIG (4/10 progs; 1,000,001) | OK 8,811 | E2BIG (4/10 progs; 1,000,001) | OK 924,058 |
| PR #106 71dc053 | 20 | debug | OK 9,104 | E2BIG (4/10 progs; 1,000,001) | OK 9,104 | E2BIG (4/10 progs; 1,000,001) | OK 955,111 |
| PR #106 71dc053 | 21 | rel | OK 8,711 | E2BIG (4/10 progs; 1,000,001) | OK 8,711 | E2BIG (4/10 progs; 1,000,001) | OK 928,138 |
| PR #106 71dc053 | 21 | debug | OK 8,995 | E2BIG (4/10 progs; 1,000,001) | OK 8,995 | E2BIG (4/10 progs; 1,000,001) | OK 959,177 |

## What the public sources claim, what was checked, what was reproduced

| claim (blog post / issues / changelogs) | checked against | reproduced here |
|---|---|---|
| Linux 6.6.64..6.6.69 stopped loading tracexec (E2BIG) after a backported security fix made verification more expensive; reported 2025-01-04 (issue #55, 6.6.68); reverted in 6.6.70 | issue #55 (GitHub API), `ChangeLog-6.6.64` (commit ecc2aeeaa08a, "bpf: support non-r10 register spill/fill to/from stack in precision tracking"), `ChangeLog-6.6.70` (revert 199f04528737), verifier source of the five trees (`results/backport_presence.txt`) | **yes**: all 15 release objects load on 6.6.63 and 6.6.70 (v0.8.0, clang 18: 10,524 insns on both) and fail with E2BIG on 6.6.66 (limit reached, so the cost is at least 95x higher) |
| the fix came back in 6.6.140 (May 2026) together with verifier performance backports | `ChangeLog-6.6.140` (e4da60feca4d, same title; `482d548d40b0` fixes it); 6.6.163 tree contains the machinery | **the Dec-2024 release still does not load on 6.6.163**: 13 of 15 release objects fail with E2BIG; the two that load (v0.8.0 and e50de2f with clang 21) are at 996,130 and 997,994 insns, 0.4% and 0.2% below the limit (6.6.63: 9,408) |
| with clang 20/21 the same source hit E2BIG (issue #105, 2025-09-02: 1,000,001 insns, max_states_per_insn 55, total_states 62283); bisected to LLVM 627746581b8f; clang 19 and earlier fine | issue #105 comments (llvmorg-20-init good, 20.1.0 bad); `clang --version` of the five compilers | **yes, on 6.12.120**: e50de2f (pre-fix) with clang 20 and 21 -> E2BIG (1,000,001: max_states_per_insn 51-55, total_states 63,187, same order as the issue), clang 18/19 load at 782,613 / 777,929. **Extra, not in the public account: clang 17 fails with both commits** (E2BIG) |
| PR #106 (71dc053, merged 2025-09-04: move the use of the map-element pointer `fd_event` up in `read_send_path` so the verifier does not track the spilled pointer across the function) fixes #105 | PR/issue JSON; `git show 71dc053` | **on 6.12.120 yes** (clang 20: 924,058, clang 21: 928,138, i.e. only 8% / 7% below the limit; clang 18/19: 779,732 / 774,930) **but not on 6.6.163** (every build, 71dc053 included, fails) and clang 17 still fails everywhere |
| 6.19.4/6.19.5 broke the hand-written fd-bitmap loop (`bpf_loop` + `find_next_bit`); worked around by `bpf_iter_bits` | blog text only | **not reproduced** (no 6.19 kernel was built). Note: for e50de2f / clang 21 the tuner puts its two `forget` sites in exactly that loop (`read_fds_impl`, `read_fdset_word`), see `table_repair.md` |

Reading: the tool sits on the limit on every kernel with the precision-tracking change (6.6.64-69, 6.6.140+ and 6.12.120, which has it natively, `results/backport_presence.txt`): 6.12.120 processes 0.78-0.96 M instructions for the builds that load, 6.6.163 0.996-0.998 M for the only two that load, while 6.6.63/6.6.70 need 8,676-22,030 for the same objects (about 100x less). Any compiler or kernel change therefore tips it over, which is exactly the author's account.
