# Known limits of the log-driven loop on programs with more than one function

Result of reading every place where an instruction index is produced or consumed on the repair path (verifier log, planner,
directive, passes, linker). Statements marked (measured) have a test or a probe behind them; the others are read from the source.
Status on the repository tree (the directive-scope fix is in it; `directive_scope_before_after.md`).

## Fixed

* `clamp` (all forms) and `remat` compared a whole-program index with function-local origins in every function. They now resolve a
  directive in the function that owns the index (`Options::func_start` / `func_end`, `util::resolve_directive`); a directive that
  names no instruction is an error, which the driver treats like a directive that produced code identical to an earlier attempt
  (it is dropped and the ladder advances). Eight new unit tests fail on the build before the fix and pass after it (measured).
* `forget` with a single qualified item (`AT:REG@START`) parsed the qualifier and dropped it, so it applied in every function with
  a phi at that local index. The search driver only emits qualified sets, so no search result was affected.

## Changed on the repository tree

* **A guard in a function that more than one call path enters** takes its bound from the failing path, but the one guard runs on every
  path and can cut valid calls on another. The driver now reports such a repair as **narrowing** (the round line says "the guard's
  function is entered through N call paths, its bound comes from the one that failed"). The probe `probe/shared_callee_two_sites.bpf.c`
  is reported as narrowing in either order of the two sites (measured: `clamp(size:34:1:64:0)` and `clamp(size:33:1:16:0)`, both
  "NARROWING repair applied"); nine repairs that were guards in `directive_scope_before_after.md` sections 1 to 5 (six
  `test_tc_dtime`, three `setget_sockopt`) are narrowings now, with the same directive strings. The repair itself is unchanged: the
  guard still takes the failing path's bound.
* **Reading the newer verifier's ranges (proof transfer)**: the range table has one register file per instruction and cannot tell the
  call frames of a subprogram apart, so the planner now uses it for instructions of the main function only. Cost on the
  version-induced corpus: none measured. 5 of the 81 programs on 6.12.120 and 12 of the 94 on 6.6.163 that the loop leaves have
  subprograms, all are rejected with and without the restriction, and none of the 21 + 21 proof-transfer loads has a subprogram;
  the loads are the same programs with the same directives as before.

## Not fixed

| limit | what it means | evidence |
|---|---|---|
| a trap inside a subprogram | a trap returns from that subprogram only and the caller carries on; it is not an abort of the program | read from the source; certificates are unaffected |
| `loop_counter` in programs with subprograms | each function has its own counter, zeroed at its entry, so the budget is per activation, not per run | no measured `loop_counter` repair has subprograms (measured) |
| planner fallback to instruction 0 | when the failing instruction has no origin the planner names instruction 0 | 36 of 920 jobs had an origin-less failure, all of classes that plan no directive; no final directive names index 0 (measured) |
| several directive items with the same index | instructions that `clamp` inserts carry the origin of the instruction they protect, so a second item with that index could resolve to an inserted one | not observed |

## Frames and subprograms verified more than once

The 6.12 verifier prints the complete entry state of a callee at the first instruction of every visit, so the register state before
a failing instruction in a callee is that of the current visit; the log parser keeps registers per frame (measured on the probe
above: the planner's bound is the failing site's bound in either order of the call sites).
