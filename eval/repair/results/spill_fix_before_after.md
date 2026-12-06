# The spill fix (`refine_spills`): the write-back placed where the value is dead

`refine_spills` (always on) stores a refined reload back into its stack slot on the bounding edge of a constant compare, so that
kernels that do not track an unbounded scalar through a spill (6.1 to 6.8) keep the bound. The first version placed the store
wherever some path reached a later reload, including a path around a loop through the value's own definition, where the value is
dead and the slot may belong to a spilled phi. The fix places the store only where the value is live. The defect needs the `phi` pass
switched off (the search driver does that by default); on every corpus measured the shape occurred (2,251 of 9,616 BCF programs
have such a block) but no phi there was spilled, so no reported result was affected.

## The miscompile, checked on the kernel

A 15-instruction loop (the reproducer is a test in the repository), compiled with the build before and the build after the fix
(`--gopt ra_colors=6|7 --popt '!phi'`), loaded as a `BPF_PROG_TYPE_SYSCALL` program by `tools/rawrun.c` in a guest and run once with
`BPF_PROG_TEST_RUN` with `ctx = (50, 1000)`:

| | 6.12.120 | 6.6.163 |
|---|---|---|
| original program | loads, returns 1000 | loads, returns 1000 |
| before the fix, 6 and 7 register colours | **loads, returns 50** (both) | **loads, returns 50** (both) |
| after the fix, 6 and 7 register colours | loads, returns 1000 (both) | loads, returns 1000 (both) |

Both kernels accept the miscompiled program. With `ctx = (200, 1000)` all three return 7 on 6.12.

## Effect on the measured sets (the fix changes nothing but dead stores)

| 6.12.120 known-good set (2,645 programs) | before | after | no write-back at all |
|---|---:|---:|---:|
| compiled / fallback (of the 2,569 control-accepted) | 2,555 / 14 | 2,555 / 14 | 2,555 / 14 |
| regressions | 0 | 0 | 0 |
| instructions out (in: 419,572) | 401,659 | 401,652 | 401,554 |
| verifier instructions processed (control: 6,956,160) | 6,842,613 | 6,841,887 | 6,841,449 |

* The write-back costs 105 instructions before and 98 after: the fix removes the 7 stores made where the value is dead (4 programs
  change bytes). 6.6.163: 6 dead-value stores removed in 3 programs.
* The compiler matrix's 1,171 rejections: 246 repaired by the default pipeline (242 genuine), 0 verdict differences; on 6.6.163 201
  (197 genuine) before and after; the two repairs that need `refine_spills` still load. BCF (10,358 programs): 6,862 compiled, 0
  fallbacks, 0 regressions, 284 of the rejected load, identical outputs.
* Differential test of the known-good programs whose output changed: 1,192 testable, 1,133 match, 0 mismatch (before: 1,131 match and
  2 harness flags that are an artefact of the harness, see `merged_tree.md`).
* Host counts over the dumped inputs (6.12 known-good, 6.6 known-good and rejections, BCF): stores that clobber a spilled phi: 0 in
  every set; stores where the value is dead: 7 (6.12 known-good), 6 (6.6 known-good), 0 elsewhere.
