# loop: the log-driven repair loop (class 3), and the directive-scope fix

`epass-load` (`$EPASS_LOAD`) loads a program with a stock libbpf, parses the verifier's rejection, applies one repair (a
zero-cost `remat`, a guard `clamp(...)`, or a narrowing such as `loop_counter` or a size clamp with a lower bound), reloads, and
repeats for up to 12 rounds. A repair is described by a *directive* that names an instruction by its index in the whole
program. The loop is run on the genuine instances that the default pipeline leaves (`../matrix/lists/loop_input.txt`, 417
instances) and on the version-induced corpus, the BPFix cases and the original evaluation programs.

## The fix and the corrected counts

Before the fix `clamp` and `remat` compared the whole-program index with function-local numbers in every function (see
`results/known_limits.md`). `results/directive_scope_before_after.md` documents the fix: with the build before the fix and the
fixed build on the same 920 jobs, the compiler matrix's class 3 went from 23 (guard 4, narrowed 19) to 40 (guard 21, narrowed 19),
distinct programs repaired by classes 1+2+3 from 204 to 208; 5 earlier guard repairs carried 9 guards in the wrong function and remain
repairs without them; all 159 single-function loads are byte-identical. **The number source for the loop is its section 6, the
repository tree**: class 3 is 42 (guard 12, narrowed 30) because a guard in a function entered through several call paths is now
reported as narrowing (nine repairs moved) and two programs load by narrowing that did not; distinct programs 208, BPFix, the original
programs and the version-induced corpus are unchanged. The comparison against the reference build and the certificates for the
multi-function repairs are in the same file.

Only guards that the analyser (7.2.8) can judge are certified (`../certify`). Guards in a function with several call sites take
their bound from the failing site and run at every site; this is a known limit (`results/known_limits.md`).

## Running

    . eval/env.sh
    export EPASS_LOAD_BEFORE=<repair driver built before the fix>   # EPASS_LOAD is the fixed build
    export EPASS_TOOL_BEFORE=<offline compiler built before the fix> # EPASS_TOOL is the fixed build
    S=repair/loop/scripts
    python3 -I $S/mk_jobs.py                     # stage/jobs.txt, stage/files.txt below $EVAL_RAW/repair/loop (needs the object sets, see below)
    $S/run_before_after.sh all $EVAL_RAW/repair/loop/stage/jobs.txt 3     # guest: loop with both builds, raw dump of each original
    $S/run_jobs.sh all $EVAL_RAW/repair/loop/stage/jobs.txt 3             # the same with the one build under test ($EPASS_LOAD): raw/all/*.out
    python3 -I $S/analyze_placement.py raw/all work/all.jsonl             # host: where did each guard land (compiles only, nothing loaded)
    # the multi-function certificates are made with ../certify/guest (cert.py, binpair2.py) and summarised by cert_summary.py
    python3 -I $S/before_after_table.py

The Python scripts use the relative directories `stage/ raw/ work/ results/` below `$EVAL_RAW/repair/loop` (they change into it).
The object sets that `mk_jobs.py` reads: the matrix trees (`$EVAL_OBJS/<configuration>`), the certify work directory
(`certify/scripts/stage-objects.sh`), BPFix (`$EVAL_BPFIX_OBJ`) and the original evaluation programs (`$EVAL_ORIGINAL_OBJ`); entries
whose object is missing are skipped, so the job count is only 920 with all of them present.

Differential test without an analyser (the repairs that 7.2.8 cannot judge): `scripts/mk_dt_inputs.py` writes the inputs,
`lists/nooracle_jobs.txt` lists the 26 jobs, `guest/nooracle_guest.sh` runs them in a guest with the helper in `runprog/` built
against each of the two builds, `scripts/nooracle_compare.py` compares them with the reference build input by input (return value,
`ctx_out`, every `.bss` variable; each object read in its own layout, `scripts/elf_bss.py`), and `scripts/guard_vars.py` says which
inputs reach each guarded variable. The shipping of objects and the collection of the outputs for this step were done by hand and
are not scripted here.

## Files

* `scripts/`: job list (`mk_jobs.py`), runners (`run_loop.sh` for the matrix list, `run_jobs.sh` for a job list and one build,
  `run_before_after.sh` for two builds), analysis
  (`analyze_placement.py`, `before_after_table.py`, `loop_table.py`), no-oracle differential test.
* `guest/`: `loop_worker.sh`, `job.sh`, `before_after_guest.sh`, `nooracle_guest.sh` run inside the guest.
* `probe/shared_callee_two_sites.bpf.c`: the probe for a static callee verified at two call sites (the limit above).
* `runprog/`: Rust source of the test-run helper (guest only; not built in this tree).
* `lists/`: the loop inputs other than the matrix's (BPFix cases, original evaluation programs, the no-oracle jobs).
* `results/`: `directive_scope_before_after.md`, `known_limits.md`.
