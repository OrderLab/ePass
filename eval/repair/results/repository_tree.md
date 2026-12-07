# The repository's code: optional passes on the landed core (Linux 6.12.120 and 6.6.163)

The numbers here were measured on the code that is in this repository: "landed" is the core with its defect fixes and call and
callback support (commit `306dc84`); "series" is the same core with the optional passes, the repair driver and the search driver
(commit `3c6fa60`), default pipeline, every default-on pass on. Loader: `veristat` linked with the repository's libbpf
(`third-party/ePass-libbpf`) and `libepass`; the control is the same loader with ePass off. Every verdict is the kernel's.
Produced with `../matrix/scripts/gr.sh`, `epass_cmp.py`, `run_rej.sh`, `evalset.py` and `run_difftest.sh`; the per-program CSVs
are not in the tree. The sections from "Repair by class" on were measured afterwards on the same code, with the loaders and
drivers built from it (the repair driver `epass-load`, `veristat` with the hook, the `runprog` helper), against the values the same
tables had on the merged tree.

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

## Repair by class on the 1,171 compiler-matrix rejections (6.12.120)

`../matrix/results/table_repair_612.md` holds the full tables; the loop ran on the 418 genuine instances the default pipeline leaves
(`../matrix/lists/loop_input.txt`). "merged tree" is the value the table had before.

| | merged tree | repository tree | cause |
|---|---|---|---|
| class 1, default pipeline: instances (genuine) | 246 (242) | 245 (241) | the three instances above; the repository tree's class 1 run was repeated for the ablation: all 1,171 verdicts, outcomes and output lengths equal |
| class 2, `divmod_range` | +28 | +28 | same |
| loop loads beyond the default pipeline: guard / narrowed | 26 / 19 | 17 / 30 | nine guard repairs are reported as narrowing, two programs load by narrowing that did not (below) |
| **class 3 (not repaired by classes 1 and 2): guard / narrowed** | 21 / 19 (40) | **12 / 30 (42)** | same |
| distinct programs repaired after class 1 / 1+2 / 1+2+3 (of 754) | 186 / 192 / 208 | 185 / 191 / 208 | class 1: `cls_redirect` and `core_extern` out, `panda_select_cpu` in; classes 1+2+3: `panda_select_cpu` and `xdp_ingress_v6` (a new narrowing load, below) replace the two |
| genuine (of 317) | 183 / 189 / 205 | 182 / 188 / 205 | same |
| genuine outside -O0 (of 201) | 74 / 80 / 100 | 75 / 81 / 101 | `panda_select_cpu` is outside -O0 and `cls_redirect` / `core_extern` are -O0 programs that other configurations do not repair |
| compiled by ePass (all rejections / genuine) | 1,052 / 637 | 1,062 / 648 | 14 instances that fell back with "no stack space" now compile (frame-reach analysis); four now fall back ("reserved fields or an unknown opcode" three times, "an incoming argument register reaches a call of unknown signature" once) |

Repairs that moved in the loop (same inputs; the directive strings are identical where a class is the only change):

| configuration, program | merged tree | repository tree | cause |
|---|---|---|---|
| c21-O0 `test_tc_dtime`: `egress_fwdns_prio101`, `egress_host`, `ingress_fwdns_prio101` | guard | narrowing | guard in a function entered through 2 to 3 call paths, bound taken from the path that failed (the driver prints it) |
| gcc-O1 `test_tc_dtime`: the same three programs | guard | narrowing | same |
| gcc-O1, gcc-O2, gcc-Os `setget_sockopt` `skops_sockopt` | guard | narrowing | same |
| c21-O0 `test_parse_tcp_hdr_opt` `xdp_ingress_v6` | not loaded | narrowing `loop_counter(1445)` | the merged tree could not place the counter slot ("a frame address reaches code of the program, so the whole frame counts as used"); frame-reach analysis |
| gcc-O1 `strobemeta_bpf_loop` `on_event` | not loaded | narrowing `loop_counter(7)` | merged tree: "combined stack of a call chain could exceed 512 bytes"; frames of the chain are exact now |
| c21-O0 `test_cls_redirect_dynptr` `cls_redirect` | class 1 | not loaded | see the first table above |
| c21-O0 `test_core_extern` `handle_sys_enter` | class 1 | not loaded (`unknown opcode 8d`) | see the first table above |
| c21-O1 `scx_panda_main` `panda_select_cpu` | not repaired by the loop (fell back) | class 1 | see the first table above |

The other 405 instances have the same class and the same directive. 369 instances stay unrepaired (370 before).

## BPFix, the original programs and the version-induced corpus

| | merged tree | repository tree | cause |
|---|---|---|---|
| BPFix (235 cases): stock accepted / rejected | 0 / 235 | 0 / 235 | same (stock verdicts do not depend on ePass) |
| BPFix: default pipeline alone loads | 9 | 9 | same cases, through the hook loader and through the driver |
| BPFix loop: pipeline / exact / guard / narrowed | 9 / 0 / 15 / 8 = 32 | 9 / 0 / 15 / 8 = 32 | every case has the same outcome and directive |
| BPFix correct source (30): loop | 9 / 0 / 0 / 4 = 13 | 9 / 0 / 0 / 4 = 13 | same |
| BPFix bugs (191): loop; without a guard | 0 / 0 / 15 / 4 = 19; 0 | 0 / 0 / 15 / 4 = 19; 0 | same |
| BPFix environment (14) | 0 | 0 | same |
| original programs on 6.12 (36 objects): guard / narrowing / exact / accepted by stock / not loaded | 8 / 4 / 4 / 4 / 16 | 8 / 4 / 4 / 4 / 16 | same, every directive equal |
| original programs on 6.6: guard / narrowing / exact / not loaded | 16 / 4 / 0 / 16 | 16 / 4 / 0 / 16 | same |
| version-induced corpus on 6.12, 55 real programs: class 1 / + loop / + proof transfer / rejected | 5 / 32 / 53 / 2 | 5 / 32 / 53 / 2 | same programs, same directives |
| same on 6.6, 71 real programs | 16 / 38 / 59 / 12 | 16 / **46 / 67 / 4** | eight `bcc ksnoop` (6) and `bcc tcptop` (2) programs load by the loop: their directives name instructions inside subprograms, which the merged tree's 6.6 run (made before the directive-scope fix) applied nowhere |
| synthetic witnesses and C selftests, 6.12 (81): pipeline / + loop | 19 / 23 | 19 / 23 | same |
| synthetic witnesses and C selftests, 6.6 (110): pipeline / + loop | 33 / 40 | 33 / 41 | `arg_tag_nonnull_ptr_good`, same cause |
| proof transfer loads, 6.12 / 6.6 | 21 / 21 | 21 / 21 | same programs and directives |

Proof transfer reads the newer verifier's ranges in the main function only. Cost on this corpus: none. Of the programs the loop leaves,
5 of 81 (6.12.120) and 12 of 94 (6.6.163) have subprograms; they are rejected with and without the restriction (for the programs
in both lists the outcomes and directives are identical to the merged tree's), and none of the 21 transfer loads on either kernel has a
subprogram.

## Certificates and controls (7.2.8 as analyser; `../certify/results/certificates_merged.md`)

| | merged tree | repository tree | cause |
|---|---|---|---|
| guard repairs certified on 6.12.120 (version-induced 52, original programs 6, syncookie 2) | 60 of 60 | 60 of 60 | the same 60 repairs and directives |
| on 6.6.163 (all `clamp` and `loop_counter` repairs of the version-induced lists and the original programs) | 64 of 64 | 73 of 73 (71 guards + 2 narrowings the analyser also accepts) | the nine new 6.6 loop loads are certified |
| refused certificates | 0 | 0 | the two refusals of the pre-fix tree stay fixed |
| compiler-matrix guards (6.12.120) | not run | 6 of 17 certified, 11 not testable | 5 are `bcc cpufreq` (K19), 1 is syncookie; for the other 11 the analyser rejects the original |
| BPFix guards (6.12.120) | not run | 0 of 15 certified, 15 not testable | 7.2.8 rejects all 15 originals |
| controls (i) bound forced to 0 and (ii) tightened by K+1: rejected for every certified bounded guard (6.12.120; 6.6.163) | 54 and 54 (48 version-induced + 6 original programs; (ii) not applicable to the 2 syncookie guards); 46 + 14 | 62 and 62 (48 + 6 + 2 syncookie + 6 compiler matrix); 52 + 14 | counts follow the certified bounded guards; none accepted |
| controls (iii) non-null on a nullable lookup, (iv) loop-counter narrowing, a firing guard | refused 1 of 1, 1 of 1; fires 43 of 400 | the same | same raw output |

Counting. Guard = a repair the driver does not report as narrowing. On the repository tree every repair that is not a guard and
carries a check is reported as narrowing: 42 repairs on 6.12.120 (30 compiler matrix, 8 BPFix, 4 original programs), none with an
analyser verdict (7.2.8 rejects the original), and 6 on 6.6.163 (2 version-induced, accepted by the analyser in the poisoned
variant; 4 original programs, not testable).

## Per-pass ablation and the differential test of loop outputs (6.12.120)

| pass switched off | repaired of 1,171, merged tree | repository tree | lost (merged tree) | lost (repository tree) |
|---|---|---|---|---|
| none (default pipeline) | 246 | 245 | | |
| `stack_promote` | 117 | 121 | 129 | 124 |
| `edge_eq` | 164 | 163 | 82 | 82 |
| `ptr_bool` | 227 | 226 | 19 | 19 |
| `zext_args` | 231 | 230 | 15 | 15 |
| `ctx_cse` | 243 | 242 | 3 | 3 |
| `ext_cse` | 245 | 244 | 1 | 1 |
| `frame_align`, `undef_init` | 246 | 245 | 0 | 0 |

The merged tree's loader was run again for every pass (the values in the merged-tree column are those runs; they equal the published
table) and the sets of lost instances were compared: they are equal in every row except `stack_promote`, where five instances are no
longer accounted for: `test_cls_redirect_dynptr` and `test_core_extern` at -O0 (the two class 1 differences: not repaired at all
now), and three K21 instances (`profiler2 kprobe__vfs_symlink` gcc-O2, `profiler3 kprobe_ret__do_filp_open` gcc-O2 and gcc-Os): the
merged tree fell back without `stack_promote` ("combined stack of a call chain could exceed 512 bytes"), the repository tree
compiles and loads them.

Differential test of the repairs that have no analyser (the published harness, the helper built against the repository tree's
driver): the 16 test-runnable repairs (12 `test_tc_dtime` builds at c21-O0 and gcc-O1, 3 at gcc-O2, and `softirq_exit`) are equal to
the reference build on every input (504 and 19 inputs; retval, `ctx_out` and every `.bss` variable), as before. In the repository
tree 10 of the 16 are guards and 6 are narrowings (the six moved ones above).

## `divmod_range` on the known-good sets

| | merged tree | repository tree |
|---|---|---|
| 6.12.120 (2,569 accepted with ePass off): regressions / programs changed | 0 / 12 (+3 .. +52 instructions) | 0 / 12 (+3 .. +52; the same 12 programs; output 428,106 -> 428,194 instructions) |
| 6.6.163 (1,980): regressions / programs changed | not run | 0 / 12 (+3 .. +52) |

On 6.6.163 `epbt__simple_product` takes 202,492 verifier instructions with `divmod_range` (212 with the default pipeline, 178 with
ePass off); it still loads. The same program takes 386 on 6.12.120.

## Not re-measured on the repository's code

The linkage, portability and search-driver tables, the tracexec repair, the BCF loop numbers, the loop on BPFix and the version-induced
corpus on a kernel other than 6.12.120 and 6.6.163, and the 6.6 compiler-matrix counts. Those tables come from the earlier tree
(`merged_tree.md`), whose default pipeline differs from the repository's on the three instances above.
