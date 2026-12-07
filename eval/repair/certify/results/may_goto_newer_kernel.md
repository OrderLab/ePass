# `may_goto` on the newer kernel: what the pipeline drops, and whether that costs acceptance

The pipeline never emits a `may_goto` whose two edges agree (a `may_goto +0`, or a ladder that collapses to it), because 6.12 rejects
`may_goto +0` ("invalid may_goto off 0 imm 0"). This note checks the rule against the 7.2.8 kernel, which accepts that form.
Method: the opcode (`0xe5` with `src_reg` 0) was scanned in the executable sections of the object trees (`scripts/scan_may_goto.py`,
`scripts/mk_mg_list.py`); every program of every object that contains it was loaded stock (`epass-load --raw`) and through the
default pipeline (`--apply ''`) on the 7.2.8 guest and on the 6.12.120 guest, and the programs that can be test-run were run with
`BPF_PROG_TEST_RUN` (`guest/bpfrun.py`, pinned to one CPU because three of them return the CPU id).

Results.

1. **Ten program names lose a `may_goto`, all of them kernel selftests** (`verifier_may_goto_1`: `may_goto_simple`, `_batch_0`,
   `_batch_1`, `_batch_2`; `verifier_may_goto_2`: `may_goto_c_code`; `verifier_bpf_fastcall`: `may_goto_interaction`, `_x86_64`,
   `_arm64`; `verifier_stack_ptr`: `stack_check_size_512_with_may_goto` and `..._jit`).
2. **No program that 7.2.8 accepts as stock is rejected after the pipeline because of this rule.** Over every program that could be
   run (the reference trees, the portability reference set and 250 further object variants with 2,047 programs), the programs that
   load stock and the ones that load after the pipeline differ only by programs that fail for other reasons; the five stock
   programs that 6.12.120 rejects for `may_goto +0` load after the pipeline.
3. **The drop is correct on 7.2.8 because that kernel deletes `may_goto +0` and the ladders that collapse to it itself, after
   verification** (`bpf_opt_remove_nops`; checked with `bpftool prog dump xlated`). Return values are equal in every pair that can
   be compared (10 of 10 on 7.2.8, 5 of 5 on 6.12.120 where stock loads).
4. **Where the pipeline drops more than the kernel does** (`may_goto_batch_2`, `may_goto_interaction*`, `stack_check_*`, and any
   `may_goto +1` that only skipped an instruction the pipeline deletes as dead) the effect is on the loop budget only: on 6.12.120 a
   loop with such a `may_goto` stops after 4,194,304 iterations as stock and after 8,388,608 after the pipeline, because the
   `may_goto`s of a function share one iteration budget.

The 10 programs ("insns" = instructions processed by the verifier):

| program (object) | may_goto offsets: stock -> pipeline | 7.2.8 stock | 7.2.8 pipeline | 6.12.120 stock | 6.12.120 pipeline | test-run retval 7.2.8 stock / pipeline | test-run retval 6.12 stock / pipeline |
|---|---|---|---|---|---|---|---|
| may_goto_simple (built for 7.2.8: verifier_may_goto_1) | +0,+0 -> none | loads, 7 insns | loads, 2 insns | REJECTED (invalid may_goto off 0 imm 0), 1 insns | loads, 2 insns | 1 / 1 | n/a / 1 |
| may_goto_batch_0 (built for 7.2.8: verifier_may_goto_1) | +0,+0,+0,+0 -> none | loads, 11 insns | loads, 2 insns | REJECTED (invalid may_goto off 0 imm 0), 1 insns | loads, 2 insns | 1 / 1 | n/a / 1 |
| may_goto_batch_1 (built for 7.2.8: verifier_may_goto_1) | +2,+1,+0,+2,+1,+0 -> none | loads, 17 insns | loads, 2 insns | REJECTED (invalid may_goto off 0 imm 0), 7 insns | loads, 2 insns | 1 / 1 | n/a / 1 |
| may_goto_batch_2 (built for 7.2.8: verifier_may_goto_1) | +2,+0 -> none | loads, 10 insns | loads, 2 insns | REJECTED (invalid may_goto off 0 imm 0), 4 insns | loads, 2 insns | 2 / 2 | n/a / 2 |
| may_goto_c_code (built for 7.2.8: verifier_may_goto_2) | +1,+0,+11,+7,+4,+15,+9,+5 -> +17,+10,+5,+15,+9,+5 | loads, 48 insns | loads, 44 insns | REJECTED (invalid may_goto off 0 imm 0), 40 insns | loads, 44 insns | 0 / 0 | n/a / 0 |
| may_goto_interaction_x86_64 (built for 7.2.8: verifier_bpf_fastcall) | +1 -> none | loads, 8 insns | loads, 2 insns | loads, 8 insns | loads, 2 insns | 1 / 1 | 1 / 1 |
| may_goto_interaction_arm64 (built for 7.2.8: verifier_bpf_fastcall) | +1 -> none | loads, 8 insns | loads, 2 insns | loads, 8 insns | loads, 2 insns | 1 / 1 | 1 / 1 |
| may_goto_interaction (built for 6.12: verifier_bpf_fastcall) | +1 -> none | loads, 8 insns | loads, 2 insns | loads, 8 insns | loads, 2 insns | 1 / 1 | 1 / 1 |
| stack_check_size_512_with_may_goto (built for 7.2.8: verifier_stack_ptr) | +1 -> none | loads, 8 insns | loads, 2 insns | loads, 8 insns | loads, 2 insns | 42 / 42 | 42 / 42 |
| stack_check_size_512_with_may_goto_jit (built for 7.2.8: verifier_stack_ptr) | +1 -> none | loads, 8 insns | loads, 2 insns | loads, 8 insns | loads, 2 insns | 42 / 42 | 42 / 42 |
