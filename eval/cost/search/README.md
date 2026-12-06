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

**Headline numbers (6.12.120).** BCF, 32 distinct bytecodes: all improve by forgetting, 2.7x to 6.4x (median 4.6x), median 5 sites kept, +44 instructions, 284 loads, 8.4 s, run-time ratio of
tuned to baseline median 0.998. Reference set: of 93 evaluable programs 18 improve (4 by 2x to 10x), 75 do not; none of the programs costing 100,000 instructions or more improves by forgetting;
flips alone improve 50 of the 100 rows. Entry-function-only search on programs with subprograms: four iterator selftests improve 213x to 294x.

**Caveats and corrections.**

* The tables in `results/` come from the experiment tree before the repair driver sent function type information (without it the verifier treats global functions as static). After
  integrating the changes: the 32 BCF results are identical (`base_processed`, `best_processed`, sites, instructions); the four iterator selftests are identical (213.3x, 294.5x, 292.6x,
  292.6x); the 100 reference rows become 80 no gain / 9 below 1.1x / 6 at 1.1x to 2x / 4 at 2x to 10x / 1 not loadable, because the seven callback programs are now searched; the
  complexity rejections fixed by flips are **6 distinct bytecodes, not 5**: the same five with identical counts (514,029; 684,661; 68,804; 67,533; 90,018 instructions) plus
  `strobemeta_bpf_loop` at gcc -O1 (1,000,001 to 9,244), which the driver can search once it sends function type information. `results/table_complexity.md` still lists it as "not a complexity rejection".
  Re-codegen alone accepts 5 programs (counts differ from the table for two of them), forgetting fixes none, 9 stay rejected, 5 are not complexity rejections (25 distinct in all).
* Complexity rejections of the compiler matrix: forgetting fixes none of them; which rows each search fixes or leaves rejected is in `results/table_complexity.md`.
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
