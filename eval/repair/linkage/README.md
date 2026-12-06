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
`results/` are the output of our run. The scripts here were not run in this tree (syntax-checked only).
