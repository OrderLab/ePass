# cost/search: the search driver on Linux 6.12.120

**What is measured.** For each program of a set the search driver (`$EPASS_TUNE`) loads the original object, then the ePass baseline (re-encoded, `!phi`, nothing forgotten), lists
candidate sites, and searches over two semantics-preserving rewrites with the 6.12.120 verifier as the oracle: `forget` (at a merge point, pass a value through an identity the
verifier cannot see through, so states that differ only in that value become equal) and `flip` (invert a branch and swap its successors). A change counts when the program still verifies
and `processed N insns` drops by at least 2 %. Gains are quoted against the baseline (the original's number is in the tables too).

**Sets** (`sets/*.tsv`; columns id, set, object path under the object tree, program, program type, instructions processed, note, optional reference object):

| set | rows | what |
|---|---|---|
| `bcf100`, `bcf100u` | 100, 32 | the 100 most expensive accepted BCF programs on 6.12 that ePass compiles, and their 32 distinct bytecodes (`*_groups.tsv` maps each row to its bytecode) |
| `ref100` | 100 | the 100 most expensive programs of the compiler matrix's known-good set that the driver can search (no calls or callbacks, no struct_ops); `ref100all` is the plain top 100, `ref100sp` the 51 with subprograms, `ref100np` 7 with callbacks |
| `cx`, `cxu`, `cxspu` | 28, 25, 6 | the complexity rejections of the compiler matrix on 6.12 (28 rows, 25 distinct bytecodes), and those with subprograms |
| `old`, `oldu` | 45, 18 | the `complex`, `complex3` and `loop1` programs of the original evaluation (build variants of three programs) |
| `fl_*`, `combo_*` | | the same sets for the flip-only and the forget+flip batches |

**Run** (guests from `kernels/`; the objects must exist, see `scripts/make-sets.py` for how the sets and their object copies are made):

```
. eval/env.sh
cost/search/stage-to-guest.sh g612b cxu bcf100u ref100 fl_cxu fl_bcf100u fl_ref100 combo_cxu combo_bcf100u combo_ref100 oldu fl_oldu combo_oldu
kernels/gssh g612b "cd ~/$EVAL_GUEST_DIR/cost/search && sudo env HOME=\$HOME EVAL_GUEST_DIR=$EVAL_GUEST_DIR ./guest/run-batches.sh forget flips combo old"
kernels/gscp g612b -r ":~/$EVAL_GUEST_DIR/cost/search/raw" "$EVAL_RAW/cost/search/tune_raw"     # then arrange as tune_raw/<set>/<id>.txt
python3 -I cost/search/scripts/make-tune-tables.py        # results/tune/<set>.csv|md, results/summary_tune.md
python3 -I cost/search/scripts/make-complexity-table.py   # results/table_complexity.md|csv
python3 -I cost/search/scripts/make-union-table.py        # results/table_union.md
python3 -I cost/search/scripts/final-stats.py > cost/search/results/final_stats.txt
```

The guest-side scripts (`guest/`) run one program at a time under `nice`; `MAXSECS`, `BUDGET`, `TUNER` and `PIN` are environment overrides. Batch options are those of the measured
runs (forget budget 400, flips `--no-forget --flips 200 --no-loops`, combined budget 300 `--flips 200`). The `entry` batch (entry-function-only search for programs with subprograms
or callbacks) needs a driver that can search such programs.
`python3 -I` is used throughout; the scripts add `../../lib` to the import path themselves.

**Result files.** `results/summary_tune.md` (distribution of improvements per set and search), `results/tune/<set>.md|csv` (one row per program: baseline, tuned, sites, loads, time, differential test),
`results/table_complexity.md|csv` (what each search does with every complexity rejection), `results/table_union.md` (best of the three searches; the full top 100 of the known-good set),
`results/final_stats.txt` (headline numbers), `results/l2/` (summaries of level-2 verifier logs of the programs that do not improve: which registers and slots differ between the states
that are not pruned; the logs themselves are not included).

**Headline numbers (6.12.120, repository tree: the repository's `epass-tune`, commit `a2d2898`; programs with kfunc calls: see the caveats).** BCF, 32 distinct bytecodes: all improve by forgetting, 2.7x to 6.4x (median 4.6x), median 5 sites kept, +44 instructions,
284 loads, 7.3 s, run-time ratio of tuned to baseline median 1.000 (0.987 to 1.021; guest otherwise idle). Reference set: of 99 evaluable programs 19 improve (4 by 2x to 10x), 80 do not, one cannot be loaded; none of the programs
costing 100,000 instructions or more improves by forgetting; flips alone improve 52 of the 99. Entry-function-only search on programs with subprograms: four iterator selftests improve 213x to 294x.
Complexity rejections of the compiler matrix (25 distinct bytecodes, 21 of them complexity rejections): re-codegen alone accepts 4, flips fix 6 (forgetting alone fixes one of those, `strobemeta_bpf_loop` at gcc -O1: 89,522 instead of 9,244), 11 stay rejected,
4 are not complexity rejections. The `complex` programs of the original evaluation: 0 of 18 distinct bytecodes fixed. The merged tree (before the optional passes were landed) gave the same BCF, reference and iterator numbers; see below for the differences.

**Caveats and corrections.**

* The tables in `results/` were re-measured with the repository's search driver (earlier versions of these tables came from an experiment tree that did not yet send function type information; without it the verifier treats global functions
  as static). Against the merged tree (the earlier tree with the optional passes in one place): the 32 BCF results are identical (`orig`, `base_processed`, `best_processed`, sites, instructions, loads) and the same holds for the base-pipeline comparison of the driver
  (`../../repair/results/repository_tree.md`); the 100 reference rows are 80 no gain / 9 below 1.1x / 6 at 1.1x to 2x / 4 at 2x to 10x / 1 not loadable, as in the merged tree (two baselines differ: `trace_virtqueue_add_sgs` 11,986 against 12,316 processed and
  `pyperf600_bpf_loop` 4,074 against 4,174, the baseline bytecode is 2 and 12 instructions shorter); the four iterator selftests are identical (213.3x, 294.5x, 292.6x, 292.6x). The complexity rows: the same six distinct bytecodes
  are fixed by flips as in the merged tree (514,029; 684,661; 68,804; 67,533; 90,018 instructions, and `strobemeta_bpf_loop` at gcc -O1, 1,000,001 to 9,244), but re-codegen alone accepts **4 programs, not 5**: `test_cls_redirect_dynptr` at clang -O0 is accepted
  at 6,065 instructions by the merged tree and rejected by the repository's code (`../../repair/results/repository_tree.md`: with `stack_promote` two functions gain a slot, the combined-stack check turns on, the program is compiled again without it and that output is too complex), and
  11 stay rejected instead of 10.
* The search driver gives ePass the prototype of every kfunc a program calls, read from the kernel's BTF as the libbpf hook does. The driver of commit `a2d2898` did
  not: it refused 11 of the 51 reference programs with subprograms (`scx_cake` x 3, `scx_pandemonium` x 2, `scx_mitosis` x 5, `cpumask_success`) and two complexity rows
  (`cpumask_success` at gcc -O2 and -Os) (`unsupported: an incoming argument register reaches a call of unknown signature or an optional argument`), and it compiled other
  programs with kfunc calls differently from the hook. Those rows were searched again with the driver that reads the prototypes (same options). The 11 programs compile:
  9 are struct_ops programs the loader cannot load as plain programs, `scx_mitosis` `apply_cell_config` loads (baseline 4,490, no gain), `cpumask_success`
  `test_global_mask_nested_deep_array_rcu` improves by forgetting from 1,889 to 1,826 (1 site; flips: no gain). The two complexity rows stay rejected under every search
  (gcc -O2: the baseline is rejected for another reason at 164 instructions, `doesn't point to kptr`; gcc -Os: too complex at 159,705). Five baselines change:
  `pyperf600_iter` (6,739 to 6,736; forgetting keeps 3 sites, 5,944, 1.13x, where it kept 2, 6,405, 1.05x; flips 4,603 to 4,593), the two `xdp_flowtable` programs
  (460,330 to 460,326, 3 instructions shorter; flips 239,744 to 239,740) and two struct_ops programs (26 and 2 instructions shorter). The other programs with kfunc calls
  in the sets (12 programs with subprograms, among them the four iterator selftests, and `test_cls_redirect_dynptr` at clang -O0 in the complexity sets) gave the same
  counts with that driver; their rows are those of the earlier run.
* Complexity rejections of the compiler matrix: forgetting alone fixes one of them (`strobemeta_bpf_loop`, which flips also fix); which rows each search fixes or leaves rejected is in `results/table_complexity.md`.
* The `complex` programs of the original evaluation stay rejected under every search (0 of 18 distinct bytecodes): a precise counter plus a packet pointer whose offset differs each iteration;
  forgetting the counter turns the explosion into the pending-branch limit, and forgetting the pointer offset loses a bound that is needed. `complex3` ends in `infinite loop detected` for clang 19 and later builds
  (`r1 == r3` after `r3 = r1` is not taken as always true); that is a path that has to be deleted, which no pass here does.
* Calico "too large" builds: 0 rows on 6.12 (the 30 rows of 7.2.8 are accepted at 46,000 to 57,000 instructions).
* The search budget was 400 loads and 240 s per program: programs with more than 1000 candidates were only partly probed.
* Programs with bpf-to-bpf calls or callbacks could not be searched by the driver of the main runs (`candidates: unsupported`); 12 of the top 100 are struct_ops and cannot be loaded as plain programs.
* Stack and xor idioms need a privileged loader (or the `rand` fallback); unprivileged loading was not tested. Forgetting at an iterator loop header makes the loop about 3x slower in a test run
  (the idiom runs every iteration; measured on 7.2.8, not repeated on 6.12); at merges inside straight-line code it costs 2 to 3 instructions per executed site.
* The idioms (half-slot round trip, xor twice, `u - u` start value) were also checked on 6.12 with synthetic programs (same counts as on 7.2.8 in 173 of 194 comparable rows; the others are
  `may_goto`/iterator rows, +11 to +58 instructions, and call chains limited by the 8-frame limit of 6.12). Those synthetic sources are not included.
