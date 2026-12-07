# Merged tree against the separately measured trees (Linux 6.x)

The merged tree is the set of separately developed and measured trees merged into one. Each row compares a measurement made on its own tree ("experiment tree on its own") with the same measurement on the merged tree. "same" means equal in every digit shown. "RS" = the spill fix (`refine_spills`, always on): the only piece of the merge that changes default output on the known-good sets (checked with `--gopt norefine`, which reproduces the separate trees' numbers exactly in the repair and search runs). Raw outputs of these runs are not staged; the tables of the individual experiments are in the neighbouring directories.

The repair-by-class, loop, BPFix, original-program, version-induced, certificate, ablation and `divmod_range` rows were repeated later on the repository's code; `repository_tree.md` has each of those values next to the one given here, and the tables of `../matrix/`, `../loop/` and `../certify/` hold the repository tree's.

## Repair evaluation (Linux 6.12.120)
| measurement | experiment tree on its own | merged tree | cause |
|---|---|---|---|
| known-good 2,645: control accepts | 2,569 | 2,569 | same |
| compiled / fallback of the control-accepted | 2,555 / 14 | 2,555 / 14 | same (the 14 are the same programs; the text of the reason is longer after an emit change) |
| **regressions** | 0 | **0** |  |
| instructions in -> out | 419,572 -> 401,554 | 419,572 -> 401,659 | +105 (+0.026%), 43 programs longer by 1..16: RS |
| verifier insns processed, sum epass / control | 6,841,449 / 6,956,160 | 6,842,613 / 6,956,160 | +1,164 (+0.017%): RS |
| ratio median / p90 / max | 1.00 / 1.12 / 2.54 | 1.00 / 1.12 / 2.54 | same |
| `divmod_range` on: regressions, programs changed | 0, 12 (+3..+52 insns) | 0, 12 (+3..+52) | same |
| 1,171 rejections: class 1 (default pipeline) | 246 (genuine 242 of 659; outside -O0 123 of 479) | 246 (242; 123) | same, instance by instance (0 verdict differences); 42 instances have an output 1..6 insns longer: RS |
| class 1+2 (`divmod_range`) | 274 (genuine 270) | 274 (270) | same, 0 verdict differences |
| distinct genuine programs repaired 1 / 1+2 / 1+2+3 | 183 / 189 / 201 | 183 / 189 / 201 | same |
| loop (`epass-load`) over the 417 genuine instances the pipeline leaves | 111 loaded = 20 narrowed + 8 guard + 83 driver artefacts | 30 loaded = 19 narrowed + 9 guard + 2 pipeline, 0 artefacts | the driver now sends function type information (`func_info`): the 83 artefacts (80 K18 + 3 K16) and 1 narrowing (`arena_htab_asm`) are no longer loads; +2 (`connect_force_port4/6`: the earlier driver could not open the object, the later one does); +1 guard (`test_tcp_custom_syncookie`, the planner's `ptr_room` rule) |
| differential (a): repaired vs reference build | 100 testable, 98 match, 2 harness-unloadable | 100, 98, 2 | same |
| differential (b): known-good programs whose output changed | 1,191 testable, 1,132 match, 13 non-det, 46 ref-unloadable, 0 flagged | 1,192, 1,131, 13, 46, **2 flagged** | harness artefact: `.bss` of `refcounted_kptr` differs between three runs of the stock loader on the reference object; in the separate run `glob: n/a` for the same programs; one more program is changed (RS) |
| differential (c): I-style, original vs output | 3,228 programs, 1,122 EQUAL (13,464 runs), 0 MISMATCH | 3,228, 1,122 (13,464), 0 | same |
| differential (d): K19 xdp / own K19 programs | 21/21 match / 5/5 match | 21/21 / 5/5 | same |
| host interpreter screen (extra), 2,626 compiled dumps | 145 mismatches in three of the separate trees | 145, the same set | interpreter limits, not new |
| compile time, host, 2,644 dumps, one thread (extra) | N 1.82-1.94 s, R 1.86-1.90 s, W 1.85-1.88 s | 1.86-1.93 s | no measurable difference; peak RSS 257 -> 263 MB |
| **Linux 6.6.163**: class 1 / genuine / outside -O0 | 199 / 196 / 96 | 201 / 197 / 97 | +2: RS (with `--gopt norefine` both are rejected again) |
| 6.6.163: K21 repaired | 13 of 15 | 14 of 15 | RS (`xdping_client`) |
| 6.6.163: with `divmod_range` | 222 (genuine 219) | 224 (220) | RS |
| 6.6.163: known-good set (the 6.6 matrix, 2,051) | not run | 1,980 control-accepted, 1,970 compiled, 10 fallback, **0 regressions** |  |

Note on the loop row: it is the merged tree before the directive-scope fix. After the fix the loop loads 40 of the 417 instances (19 narrowed + 21 guard), see `../loop/results/directive_scope_before_after.md`; that file is the number source for the loop. Likewise the certificate rows below were measured before that fix: the corrected certificate counts are in `../certify/results/certificates_merged.md` and the correction in the loop directory.

## Portability (reference = 669 programs accepted by Debian 13, 6.12.118; see ../../portability)
| measurement | experiment tree on its own | merged tree | cause |
|---|---|---|---|
| Debian 13, 6.12.118: stock v4 / ePass | 669 / 669 | 669 / 669 | same |
| **vanilla 6.12.120** | not run | 667 / 667, 0 regressions | 2 `numamove` fentry targets absent from this kernel's BTF |
| vanilla 6.6.163: stock / ePass, regressions | 615 / 615, 0 (614, 1 before the fix) | 615 / 615, 0; `--gopt norefine`: 614, regression `strobemeta_bpf_loop` | same; the fix is RS and its attribution reproduces |
| Debian 12, 6.1.0-57 | 373 / 543, 0 | 373 / 543, 0 | same |
| Debian 11, 5.10.0-46 | 289 / 500, 0 | 289 / 500, 0 | same |
| all 844 corpus programs accepted by ePass: 6.1 / 5.10 / 6.6.163 | 555 / 511 / 624 | 559 / 515 / 628 | +4 on each: `verifier_may_goto_1` (`may_goto_simple`, `may_goto_batch_0/1/2`): the rule that a `may_goto` with equal edges is not emitted, which the portability tree could not lower |
| `xadd_dead` / `sdiv_lower` kernel-level check, BPF_PROG_TEST_RUN (1,029 + 30 cases, isa v3 and v1; 5.10, 6.1, 6.6, 6.12) | all outputs equal to 6.12 native | all equal | same |
| 5.4 / 5.15 / 6.8 | measured | **not re-run** | the 5.4, 5.15 and 6.8 guests were not booted (time); 6.1 and 5.10 were |

## Version-induced corpus and certified guards (Linux 6.12.120 and 6.6.163; certificates were not re-run in this comparison, see ../certify/results/certificates_merged.md)
| measurement | experiment tree on its own | merged tree | cause |
|---|---|---|---|
| real V programs (55) on 6.12.120: pipeline alone / loop adds / proof transfer adds / rejected | 1 / 27 / 25 / 2 | 5 / 27 / 21 / 2 (53 load in both) | 4 null-check programs now load by the pipeline alone: the `edge_eq` rule (cluster K21), so the `clamp(const:..)` rung is not needed |
| real V programs (71) on 6.6.163: pipeline / loop / proof transfer / rejected | 12 / 22 / 25 / 12 | 16 / 22 / 21 / 12 | same cause |
| 6.6.163: loads that were loader artefacts (no func_info) | 5 selftests + 4 original evaluation programs | 0 | sending `func_info` |
| synthetic (76) and selftest-C (6) on 6.12.120 | pipeline 19 + loop 4; 58 rejected | same | same |
| guard repairs certified by 7.2.8 (6.12.120) | 56 of 56 | 50 byte-identical to the certified bytes of the separate tree (those certificates hold); 4 `const` guards no longer exist (the `edge_eq` rule); 2 `bcc cpufreq do_sample` differ by `xadd_dead` (identical with `-P '!xadd_dead'`) | **certificates not re-run at this point**: bytes compared with the separate tree |
| same on 6.6.163 | 54 of 54 | 50 identical, 4 `const` | same |
| original evaluation programs on both kernels | 6 + 14 guard repairs certified | 10 / 10 and 14 / 14 byte-identical | same |
| poisoned vs benign bytecode identical except the poison pair | 56 + 54 of 110 | 56 / 56 and 54 / 54 (merged tree) |  |
| old-kernel half of the protocol: benign loads, poison loads (6.12.120) | 76 / 76, 24 | 76 / 76, 24 | same; 76 / 76 benign test runs identical |
| controls (i) bound 0 rejected by 7.2.8, (ii) bound tightened by headroom + 1 rejected, nonnull on a nullable lookup | 94 / 94, 94 / 94 | **not re-run** | need the 7.2.8 oracle |
| `map_val_*` guards on 6.6.163 | `> 99` after the `ptr_room` fix (`> 95` before) | `jgt 99` in all 8; load | same |

## BPFix and the original evaluation programs (6.12.120)
| measurement | experiment tree on its own | merged tree | cause |
|---|---|---|---|
| BPFix stock: accepted / rejected / not loadable | 0 / 235 / 0 | 0 / 235 / 0 | same |
| pipeline alone loads | 9 | 9 (same cases) | same |
| pipeline + loop: pipeline / exact / guard / narrowed = total | 7 / 0 / 15 / 8 = 30 | 9 / 0 / 15 / 8 = 32 | 2 `async-stack-depth` selftests load in the driver now (sending `func_info`) |
| loaded only by a driver artefact | 6 | 0 | sending `func_info` |
| bug cases (191) loaded without a guard | 0 | 0 | same |
| `stackoverflow-77762365` / `-79095876` narrowing bound | 4096 / 2000 | 4108 / 2016 | the `ptr_room` rule (the 7.2.8 values); the old bounds were 12 / 16 too tight |
| original evaluation programs: `maskings1_full` guard | 1023 (first driver), 1022 (patched driver) | 1023 | the repair ladder plus the `ptr_room` rule |
| original evaluation programs: `map_val_rejected` | loads by `remat` with the patched driver only | loads by `remat` alone | the fixed log parser |
| original evaluation programs (36 object files): guard / narrowing / exact / artefact / not loaded | patched driver: 8 / 4 / 4 / 8 / 12 | 8 / 4 / 4 / 4 (accepted by stock) / 16 | `b2b`, `test_asm` are honestly not loaded now |
| original evaluation programs on 6.6.163 | patched driver: guard 16, narrowing 4, artefact 4, not loaded 12 | 16 / 4 / 0 / 16 | same cause |

## BCF and the search driver (6.12.120; see ../../cost)
| measurement | experiment tree on its own | merged tree | cause |
|---|---|---|---|
| BCF accepted set (6,862): compiled / fallback / regressions | 6,862 / 0 / 0 | 6,862 / 0 / 0 | same |
| rejected set that load | 284 | 284 (identical verdict for all 10,358 programs) | same |
| instructions in -> out | 12,102,555 -> 12,497,462 | -> 12,504,369 | +6,907 (+0.055%): RS (`norefine` gives 12,497,462) |
| verifier insns processed sum / p90 | 71,794,099 / 1.20 | 71,933,754 / 1.21 | +139,655 (+0.19%): RS |
| tuner, 32 distinct top-100 BCF programs | 32 / 32 improved 2.72x-6.41x | identical (`base_processed`, `best_processed`, sites, insns) in 32 / 32 | same |
| complexity rejections fixed by flips (5 distinct) | pyperf600 c21-O1 514,029; c21-Oz 684,661; loop2 gcc-O2 68,804; gcc-O1 67,533; gcc-Os 90,018 | same 5, same counts; + `strobemeta_bpf_loop` gcc-O1 9,244 (new) | sending `func_info` lets the driver search it |
| accepted by re-codegen alone (5) | 11,298 / 10,462 / 6,299 / 98 / 780,643 | 11,298 / 10,839 / 6,065 / 98 / 780,643 | RS for the two that differ |
| iterator selftests (4), entry-function-only search vs the subprogram-aware search | 213.3x, 294.5x, 292.6x, 292.6x | identical | the later subprogram-aware search subsumes the earlier one, whose patch was dropped |
| ref100: four >= 2x rows | biostacks x2 4.10x, readahead x2 3.41x | identical | same |
| ref100, 100 rows | 75 no gain / 8 <1.1x / 6 / 4 / 7 no-search | 80 / 9 / 6 / 4 / 1 loader | 7 callback programs now searched; 4 rows 1-4 baseline insns (RS) |

## tracexec (frame-extent assumption on for every row; see ../../cost)
| measurement | experiment tree on its own | merged tree | cause |
|---|---|---|---|
| rejected cells repaired (6.12.120 / 6.6.163 / 6.6.66) | 7 / 13 / 15 = 35 | 7 / 13 / 15 = 35 | same |
| default pipeline alone | 2 / 6 / 0 = 8 | 2 / 6 / 0 = 8 | same |
| tuned heaviest, verified heaviest, sites, instructions (all 35 cells) | per-cell table of the separate tree | identical in every cell | same |
| search loads | 280-368 | identical except 4 cells of 6.6.163 (324 / 331 / 322 / 331 vs 323 / 332 / 324 / 332) | non-determinism of the search loop (time cap / order), results equal |
| behaviour: repaired objects attach, events identical to 6.6.63 originals | 35 of 35 | 35 of 35; + 3 cells on 6.12.120 where the original loads: identical on the same kernel | same |
| run time of repaired programs (+12% `sys_execve`) | measured | **not re-measured** | needs quiet timing |
| without the frame-extent assumption (default) | 4 big programs fall back (`no stack space`) | same (checked on `e50de2f_c21_rel`, 6.12.120) | same |
