# Known limits of the log-driven loop on programs with more than one function

Result of reading every place where an instruction index is produced or consumed on the repair path (verifier log, planner,
directive, passes, linker). Statements marked (measured) have a test or a probe behind them; the others are read from the source.
Status as of the directive-scope fix (`directive_scope_before_after.md`).

## Fixed

* `clamp` (all forms) and `remat` compared a whole-program index with function-local origins in every function. They now resolve a
  directive in the function that owns the index (`Options::func_start` / `func_end`, `util::resolve_directive`); a directive that
  names no instruction is an error, which the driver treats like a directive that produced code identical to an earlier attempt
  (it is dropped and the ladder advances). Eight new unit tests fail on the build before the fix and pass after it (measured).
* `forget` with a single qualified item (`AT:REG@START`) parsed the qualifier and dropped it, so it applied in every function with
  a phi at that local index. The search driver only emits qualified sets, so no search result was affected.

## Not fixed

| limit | what it means | evidence |
|---|---|---|
| guard in a function with several call sites | the planner takes the bound from the failing call site, but the one guard runs at every call site and can cut off valid calls at another site while the loop reports a guard rather than a narrowing | (measured) on a purpose-built probe with a static callee verified at two call sites (the other site's valid inputs 40, 63, 100 return 0); six of the 21 repairs added by the fix have guards in functions with 2-3 call sites, there with a site-independent bound and an equal differential test |
| a trap inside a subprogram | a trap returns from that subprogram only and the caller carries on; it is not an abort of the program | read from the source; certificates are unaffected |
| `loop_counter` in programs with subprograms | each function has its own counter, zeroed at its entry, so the budget is per activation, not per run | no measured `loop_counter` repair has subprograms (measured) |
| reading the newer verifier's ranges in a program with subprograms | call frames are merged into one register file and a range at an instruction is the union over all visits (all call sites) | no measured proof-transfer repair has subprograms (measured) |
| planner fallback to instruction 0 | when the failing instruction has no origin the planner names instruction 0 | 36 of 920 jobs had an origin-less failure, all of classes that plan no directive; no final directive names index 0 (measured) |
| several directive items with the same index | instructions that `clamp` inserts carry the origin of the instruction they protect, so a second item with that index could resolve to an inserted one | not observed |

## Frames and subprograms verified more than once

The 6.12 verifier prints the complete entry state of a callee at the first instruction of every visit, so the register state before
a failing instruction in a callee is that of the current visit; the log parser keeps registers per frame (measured on the probe
above: the planner's bound is the failing site's bound in either order of the call sites).
