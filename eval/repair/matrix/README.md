# matrix: repair of the compiler matrix's rejections

The compiler matrix (`corpus/matrix`) rebuilds the same sources under 16 compiler configurations. The reference build (clang-21
-O2 -mcpu=v4) gives 2,645 programs that 6.12.120 accepts (the known-good set); the 15 other configurations give 1,171 verifier
rejections of those programs (754 distinct programs; 317 distinct programs are *genuine* false rejections, i.e. the rejected build is
the same program as the reference build). This directory measures what the ePass pipeline does with them.

Cluster ids (`K03` ... `K24`, `K99`) are the cause clusters of the matrix (`corpus/matrix`): for example K03 return-value range lost
before exit, K04 pointer plus a scalar with unbounded minimum, K19 division/remainder range (6.12 only), K21 null check against a
register known to be zero (6.12 only).

## What is measured

| measurement | script | result |
|---|---|---|
| known-good set with ePass on, against the control: compiled, fallback, **regressions**, instructions, verifier work | `gr.sh`, `epass_cmp.py`, `kg_table.py` | `results/table_known_good_612.md`, `known_good_summary.txt` (the run before two fixes had 5 regressions: `known_good_summary_before_fixes.txt`) |
| the 1,171 rejections: control (all must fail), default pipeline (class 1), `divmod_range` (class 2) | `run_rej.sh`, `evalset.py`, `check_ctl.py` | `results/eval_pipeline.csv`, `eval_divmod.csv`, `control_check.txt` |
| repair tables by group, cluster, configuration, with class 3 from the loop | `repair_tables.py` | `results/table_repair_612.md` |
| per-pass ablation (one default-on pass off at a time) | `run_abl.sh`, `evalset.py`, `abl_table.py` | `results/table_ablation_612.md` |
| cost of repaired programs (instructions, verifier work, compile time) | `cost_table.py` | `results/table_cost_612.md` (`compile_time_repaired.csv` is an input) |
| what remains and why (verifier message of the compiled-but-rejected programs) | `left.sh`, `leftover.py`, `remaining.py` | `results/remaining_612.md` |
| differential test, repaired program against the reference build of the same source | `dt_prepare.py`, `run_dt.sh`, `guest/dtrun.py`, `dt_compare.py` | `results/dt_compare_repaired.txt`, `dt_repaired.csv` |
| differential test, known-good programs whose output changed, against the reference build | same | `results/dt_compare_known_good_changed.txt` |
| differential test, original against ePass output, every test-runnable known-good program | `run_difftest.sh`, `difftest_summary.py` (tool `tools/difftest_io.c`) | `results/diff_summary_known_good.txt` |
| differential test for `divmod_range` (matrix programs, and our own division-shaped programs `difftest/divmod_range.bpf.c`) | same | `results/dt_compare_divmod_matrix.txt`, `dt_compare_divmod_own.txt` |
| Linux 6.6.163 counts (control, class 1, class 2) | `run_rej66.sh`, `evalset66.py` | `results/table_repair_66_counts.md` |
| the core before and after the landing of its fixes (known-good 6.12 and 6.6, BCF) | `epass_cmp.py`, `ba_table.py` | `../results/landed_core_before_after.md` |

Results of the known-good set (6.12.120, 2,645 programs, 2,569 accepted with ePass off): 2,555 compile, 14 fall back (no stack
space for ePass slots), **0 regressions**; instructions -4.3%; verifier instructions processed median 1.00, p90 1.12, max 2.54.
Results of the rejections (repository tree): class 1 repairs 245 instances; `divmod_range` adds 28 (all K19); the loop adds 42 (12
guards, 30 narrowings; see `../loop/results/directive_scope_before_after.md` section 6; the class 3 columns of `table_repair_612.md`
use that run, `results/loop_class3.csv`). The merged tree gave 246 / 28 / 40 (`../results/repository_tree.md` has both).

Caveats. (1) `table_repair_612.md` rows labelled 7.2.8 and the 7.2.8 columns of `table_known_good_612.md` are from an earlier tree
run on the 7.2.8 kernel; their inputs are not staged. (2) The ablation was repeated on the repository tree (`table_ablation_612.md`); the cost table's compile-time column was produced
before the merge of the experiment trees, and `table_known_good_612.md` and `table_cost_612.md` are merged-tree tables (the merge changes
default output only through the spill fix, +0.026% instructions on the known-good set; the repository tree's known-good numbers are in
`../results/repository_tree.md`). (3) The compile times were measured on the host with the offline compiler (median of 15 runs); the script that
made `compile_time_repaired.csv` is not staged. (4) Differential tests compare what the 46 packets / 10 contexts reach; the class 3
outputs are tested separately in `loop/`.

## Running

    . eval/env.sh
    repair/tools/build-loaders.sh
    S=repair/matrix/scripts; L=$EVAL_ROOT/repair/matrix/lists; KG=$EVAL_ROOT/corpus/matrix/results/known_good.txt
    # known-good set: control, then ePass on (labels ref_control / ref_epass)
    $S/gr.sh veristat-epass ref ref_control base "$KG" --no-pass2
    $S/gr.sh veristat-epass ref ref_epass   epass "$KG" --no-pass2
    python3 -I $S/epass_cmp.py ref ref_epass ref_control $EVAL_RAW/repair/matrix/results/raw
    python3 -I $S/kg_table.py $EVAL_RAW/repair/matrix/results/cmp_ref_epass.csv table_known_good_612.md
    # the rejections: control, class 1, class 2 (labels ctl / pipeline / divmod)
    $S/run_rej.sh base ctl; $S/run_rej.sh epass pipeline; $S/run_rej.sh epass divmod divmod_range
    python3 -I $S/evalset.py pipeline $(cat $L/cfgs.txt); python3 -I $S/evalset.py divmod $(cat $L/cfgs.txt)
    python3 -I $S/check_ctl.py pipeline
    # class 3: the loop on the genuine instances the pipeline leaves (list: $L/loop_input.txt)
    repair/loop/scripts/run_loop.sh a $L/loop_input.txt 3
    python3 -I repair/loop/scripts/loop_table.py a pipeline
    python3 -I $S/repair_tables.py pipeline divmod $EVAL_RAW/repair/matrix/results/loop_a.csv
    # ablation, cost, what remains
    $S/run_abl.sh; for p in stack_promote zext_args frame_align ptr_bool edge_eq ext_cse ctx_cse undef_init; do
        python3 -I $S/evalset.py abl_$p $(cat $L/cfgs.txt) >/dev/null; done
    python3 -I $S/abl_table.py pipeline
    cp repair/matrix/results/compile_time_repaired.csv $EVAL_RAW/repair/matrix/results/; python3 -I $S/cost_table.py pipeline divmod
    $S/left.sh divmod divmod_range; python3 -I $S/remaining.py divmod
    # differential tests
    python3 -I $S/dt_prepare.py repaired pipeline rep; $S/run_dt.sh rep; python3 -I $S/dt_compare.py rep

Optional 7.2.8 comparison rows: set `EVAL_NEWER_KG_CMP`, `EVAL_NEWER_KG_LIST` (`kg_table.py`) and `EVAL_NEWER_REJ_EVAL`,
`EVAL_NEWER_KG_LIST` (`repair_tables.py`) to the files of a run on that kernel; `EVAL_NEWER_ROWS` is an optional per-instance
comparison for `loop_table.py`. Without them those columns are left out.

Inputs from `corpus/matrix` (`$EVAL_MATRIX_DIR`, default `corpus/matrix`): `results/known_good.txt` and `results/rejected.csv` (for 6.6:
`results-6.6/known_good.txt`, `results-6.6/rejected.csv`), and the object trees `$EVAL_OBJS/<configuration>/` (6.6: `$EVAL_OBJS/kernel-6.6/`).
The per-configuration rejection lists handed to the loader are made from `rejected.csv` by `mkfilters` in `scripts/common.sh`.

Time: a known-good run is some minutes; the 13-configuration rejection runs and the ablation (nine such runs) are the long ones;
the loop runs 417 instances with a 240 s cap each and 3 in parallel. Timings were not recorded precisely.

## Files

* `scripts/`: `common.sh` (variables), `gr.sh` (run a loader over an object tree in a guest), `run_*.sh`, `left.sh`, the Python
  table makers; `parse_runs.py`, `configs.py` and `epass_cmp.py` import each other from their own directory.
* `guest/`: the scripts that run inside the guest (`vrun.py` drives a loader over a directory; `dtrun.py` drives the differential test).
* `difftest/`: the test inputs (`inputs/*.txt`, made by `scripts/mk_inputs.py` with a fixed seed) and `divmod_range.bpf.c`.
* `lists/`: `cfgs.txt` (the 13 configurations with rejections), `loop_input.txt` (the 417 genuine instances left by classes 1 and 2).
* `results/`: the tables and per-instance CSVs of our run (`eval_*.csv` one row per rejected instance, `cmp_ref_epass.csv` one row per
  known-good program, `loop_class3.csv` the corrected loop run).
