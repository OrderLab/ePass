# linkage: static versus global subprograms

Whether a subprogram is verified once with unknown arguments (global) or once per call path (static) is one bit in the program's
BTF (`BTF_KIND_FUNC` linkage); the instructions are the same. `tools/btf_flip.py` rewrites exactly that field of the `.BTF`
section of an object (only those bytes change; for a hidden-visibility global it also clears `st_other`, which libbpf would
otherwise undo), so a linkage can be flipped without recompiling. This directory measures the flip in both directions.

## Results (6.12.120, stock static veristat; a 6.6.163 data point in `results/kernel_66.md`)

* **global to static as a repair** (`results/global_to_static.md`): 174 programs are rejected at or inside a global function;
  109 load after the flip. On the compiler matrix's own global-function rejections it repairs 79 of 86 (22 of 25 source programs);
  the BCF dataset 0 of 27 (the message is the same after the flip). Zero cost at run time; it removes the function as an `freplace`
  target and raises verifier work.
* **static to global as a cost knob** (`results/static_to_global.md`): 95 of 327 programs have a static function that can be flipped and
  still loads, 40 (12%) improve by more than 1% (median ratio 0.84 among the improvers; best 212,018 to 8,800 and 371,213 to
  28,606 processed instructions); none of the real complexity rejections is fixed. Hazards: a sleepable helper under an RCU read
  lock is rejected in a static function and accepted in a global one on 6.12, and one flipped program made the load spend its time in
  the stack-depth walk of `check_max_stack_depth_subprog`, an un-memoised walk of the call tree without a signal check
  (estimated 100 minutes, not killable); the scripts guard against variants with too large a call tree. Use sacrificial guests.
* `results/inventory.md`: how many programs have subprograms at all (700 of 8,926).

The flip is a stand-alone patcher, not part of the pipeline.

## Tools

`tools/`: `elfbtf.py` (ELF/BTF/BTF.ext parser with the call graph), `btf_flip.py` (the patcher; `--selftest`),
`inventory.py`, `mk_baseline.py`, `mk_s2.py` (static to global batches), `mk_s3.py` (global to static batches),
`mk_btffix.py`, `analyze_*.py`, `zclass.py` (message classes), `zlib_z.py` (shared helpers), `zrun.py` (guest side: load
jobs with the stock veristat, one JSON line per job), `run_batch.sh`, `callpaths.py` (call-tree size), `test_sanity.sh`,
`stackwalk_timing.sh`. `sanity/`: the small programs the sanity checks use. They read `$EVAL_OBJS` (object trees),
`$EVAL_ORIGINAL_OBJ`, `$EVAL_BPFIX_OBJ`, `$EVAL_BCF_OBJ`, write below `$EVAL_RAW/repair/linkage`, and run guests through
`kernels/gssh` (default guest `EVAL_GUEST_LINKAGE`).

The table generators (`report_s2.py`, `report_s3.py`, `inventory_summary.py`, `compare_66.py`) are not staged: the tables in
`results/` are the output of our run.

## Reproduction

The scripts were run on a 6.12.120 guest (`EVAL_GUEST_LINKAGE`) with the objects of the corpora; nothing here uses ePass code (the patcher,
the stock static `veristat` and the kernel are the whole chain), so the tables were the same when the rest of the evaluation was
repeated on the repository tree: the inventory, `baseline_612.csv`, `s2_programs_all.csv`, `s2_functions_all.csv`, the 245 global to static
variants (174 programs, 109 load) and the 55 repaired -O0 variants gave the recorded verdicts and instruction counts. Run order (every step after
the inventory loads programs in the guest only; use a sacrificial guest, see the hazards above):

```
. eval/env.sh; Z=$EVAL_RAW/repair/linkage; mkdir -p $Z/results/raw $Z/work/batches
cp repair/linkage/lists/matrix_extra_rows.csv $Z/work/     # compiler-matrix rejections added to the inventory (see below)
bash tools/test_sanity.sh                                  # gate: a flip takes effect (needs the kernels/ headers; ends with btf_flip.py --selftest)
python3 -I tools/inventory.py                              # results/inventory_*.csv, no kernel needed
python3 -I tools/mk_baseline.py;  ZOPTS=--validated bash tools/run_batch.sh baseline start;  bash tools/run_batch.sh baseline fetch
python3 -I tools/analyze_baseline.py                       # results/baseline_612.csv
python3 -I tools/mk_s3.py s3;     bash tools/run_batch.sh s3 start;     bash tools/run_batch.sh s3 fetch;   python3 -I tools/analyze_s3.py
python3 -I tools/mk_s2.py single s2all;  ZOPTS=--validated bash tools/run_batch.sh s2all start;  bash tools/run_batch.sh s2all fetch
python3 -I tools/mk_s2.py all s2all_all $Z/results/raw/s2all.6.12.jsonl $Z/work/batches/s2all
ZOPTS=--validated bash tools/run_batch.sh s2all_all start;  bash tools/run_batch.sh s2all_all fetch
python3 -I tools/mk_s2.py single s2b --cx;  ZOPTS=--validated bash tools/run_batch.sh s2b start;  bash tools/run_batch.sh s2b fetch       # step 2b
python3 -I tools/mk_s2.py all s2b_all $Z/results/raw/s2b.6.12.jsonl $Z/work/batches/s2b --cx
ZOPTS=--validated bash tools/run_batch.sh s2b_all start;  bash tools/run_batch.sh s2b_all fetch
python3 -I tools/mk_btffix.py;    ZOPTS=--validated bash tools/run_batch.sh btffix start;  bash tools/run_batch.sh btffix fetch    # the -O0 objects
python3 -I tools/analyze_s2.py all s2all s2all_all
```

`run_batch.sh <batch> status` shows a running batch (each batch takes under a minute to three minutes of guest time; the step-2 batch of single flips
is the longest). The baseline batch must be started with `ZOPTS=--validated`: without it the column `btf_err` of `baseline_612.csv` is empty for accepted
programs, and the two accepted programs whose `.BTF` the kernel refuses are counted among the 329 programs with a static function instead of being left out
(327, as in `results/static_to_global.md`). The step-2 batches use it too, because the table of "did the verifier really validate the function as
global" reads their level-2 re-runs.
The guard against variants with a very large call tree (`WORK_LIMIT` in `zlib_z.py`) skips the seven single flips and the all-static flip of the
selftest `verifier_liveness_exp`; the table of step 2b in `static_to_global.md` has a row for that program (seven complexity rejections) that these
scripts do not reproduce, because loading the all-static variant hangs the kernel.
`lists/matrix_extra_rows.csv` (148 rows) lists the compiler-matrix rejections the inventory adds: the rows of `corpus/matrix/results/rejected.csv`
in clusters K11, K16, K18 and K24 (146) and two `arg_tag_dynptr` rows of cluster K99.
