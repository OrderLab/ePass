# The repository's code: optional passes on the landed core (Linux 6.12.120 and 6.6.163)

The numbers here were measured on the code that is in this repository: "landed" is the core with its defect fixes and call and
callback support (commit `306dc84`); "series" is the same core with the optional passes, the repair driver and the search driver
(commit `3c6fa60`), default pipeline, every default-on pass on. Loader: `veristat` linked with the repository's libbpf
(`third-party/ePass-libbpf`) and `libepass`; the control is the same loader with ePass off. Every verdict is the kernel's.
Produced with `../matrix/scripts/gr.sh`, `epass_cmp.py`, `run_rej.sh`, `evalset.py` and `run_difftest.sh`; the per-program CSVs
are not in the tree.

## Linux 6.12.120

| | landed | series |
|---|---|---|
| known-good set (2,645): accepted with ePass off | 2,569 | 2,569 |
| compiled / fallback | 2,569 / 0 | 2,569 / 0 |
| **regressions** | 0 | 0 |
| instructions in -> out (compiled programs) | 447,172 -> 414,735 | 447,172 -> 428,106 (+3.2%) |
| verifier instructions processed, sum (control 7,613,120) | 7,222,605 | 7,441,058 (+3.0%) |
| ratio processed ePass / control, p10 / p50 / p90 / max | 0.76 / 1.00 / 1.10 / 2.03 | 0.67 / 1.00 / 1.11 / 2.54 |
| BCF accepted (6,862): compiled / regressions | 6,862 / 0 | 6,862 / 0 |
| BCF programs the kernel rejects that load with ePass | 272 | 284 |
| BCF instructions out / verifier processed (accepted) | 12,329,070 / 69,989,947 | 12,504,447 (+1.4%) / 71,928,289 (+2.8%) |
| differential test (3,228 programs, 12 inputs): equal / mismatch | 1,125 / 0 | 1,125 / 0 |
| repository `core-rs/bpftests` (24 accepted): compiled / regressions | 24 / 0 | 24 / 0 |

Two programs of the differential test differ only through `bpf_get_prandom_u32` (`verifier_bounds`), with and without ePass.
One program regressed on the first build of the series (`scx_mitosis mitosis_enqueue`: r0 read after a call to a function that
returns nothing); the first commit of the series fixes it.

Where the cost on the known-good set comes from:

| pipeline | instructions out | verifier processed |
|---|---|---|
| default (all default-on passes) | 428,106 | 7,441,058 |
| `!stack_promote` | 415,062 | 7,227,797 |
| the eight zero-cost passes off | 414,769 | 7,222,653 |
| ... and gopt `norefine` | 414,739 | 7,222,612 |
| landed core | 414,735 | 7,222,605 |

`stack_promote` accounts for +13,044 instructions and +213,261 processed (+3.0%); the other seven zero-cost passes for +293 and
+5,144; `refine_spills` for +30 and +41; the lowerings for nothing on 6.12.

## Linux 6.6.163, known-good set (2,051)

| | landed | series |
|---|---|---|
| accepted with ePass off / compiled / fallback | 1,980 / 1,980 / 0 | 1,980 / 1,980 / 0 |
| **regressions** | 0 | 0 |
| instructions out / verifier processed (control 5,447,441) | 343,299 / 5,383,641 | 356,267 (+3.8%) / 5,581,771 (+3.7%) |

## Compiler matrix: the 1,171 rejections on Linux 6.12.120 (13 compiler configurations)

| pipeline | repaired (loads) | genuine, of 659 |
|---|---|---|
| landed core, default pipeline | 12 | 12 |
| series, default pipeline | **245** | 241 |
| series, `!stack_promote` | 121 | 121 |
| series, `divmod_range` | **273** | 269 |
| tree the other tables were measured on, default / `divmod_range` | 246 / 274 | 242 / 270 |

Three instances differ from the tree the other tables were measured on (the same three in both pipelines):

| configuration, program | before | repository | cause |
|---|---|---|---|
| clang-21 -O0 `test_cls_redirect_dynptr` `cls_redirect` | loads | rejected ("The sequence of 8193 jumps is too complex") | with `stack_promote` two functions gain a slot, which turns on the combined-stack check; every frame of the chain is now known exactly, and at 32-byte rounding the chain is 544 bytes, over 512, so the program is compiled again without `stack_promote`, and that output is too complex for the verifier |
| clang-21 -O0 `test_core_extern` `handle_sys_enter` | loads | falls back (`reserved fields or an unknown opcode`) | the program contains a `call` with `BPF_X` (opcode 0x8d), which 6.12 rejects; the earlier tree rewrote it into an ordinary call, so the kernel loaded a different program. The repository's lifter refuses it |
| clang-21 -O1 `scx_panda_main` `panda_select_cpu` | falls back (`no stack space`) | loads | the frame-reach analysis bounds what a callee reaches in its caller's frame; the earlier tree counted the whole frame as used |

## tracexec (6.12.120; 150 release and 150 debug programs)

| | landed | series |
|---|---|---|
| release: compiled / fallback | 150 / 0 | 150 / 0 |
| release: over 1,000,000 verifier instructions after ePass (accepted without it) | 8 | the same 8 |
| release: rejected without ePass, loaded with it | 8 | 8 |
| debug: compiled / fallback (`combined stack of a call chain`) | 118 / 32 | 102 / 48 |
| debug: regressions | 0 | 0 |

The 16 extra debug fallbacks load or fail exactly as without ePass: `ctx_cse` keeps a context value live longer, two functions
gain a spill slot, which turns on the combined-stack check, and the unchanged frames already exceed 512 bytes at 32-byte rounding.

## Search driver: base pipeline (6.12.120; `epass-tune -b 400 -s 240 --diff`)

| set | programs | same result | different | with the default pipeline as base: best needs more / less verifier work |
|---|---|---|---|---|
| BCF dataset, the 32 programs with the most verifier work | 32 (all load after the search with either base) | 3 | 29 | 22 / 7 (sum of best results 444,073 with `!phi`, 534,884 with the default pipeline, +20%) |
| complexity rejections of the compiler matrix | 25 | 25 | 0 | one program repaired by the search with either base |

## Not re-measured on the repository's code

The loop, certificate, proof-transfer, linkage, portability and search-driver tables, the tracexec repair, and `divmod_range`
on the known-good sets. Those tables come from the earlier tree (`merged_tree.md`), whose default pipeline differs from the
repository's on the three instances above.
