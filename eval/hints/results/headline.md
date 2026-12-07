# Loop and merge scenarios on Linux 6.12.120: stock verifier, in-band idiom, hint

Cells are verifier instructions processed (limit 1,000,000) and the instructions the idiom or hint adds at run time.
Figures in brackets are the same measurement on Linux 7.2.8 (the stock side from `reference-7.2.8/`, the hint side from the
earlier 7.2.8 prototype, `reference-7.2.8/vm-*-final.log`). "In-band" = a bytecode idiom on the unmodified kernel;
"hint" = the patched kernel (`kernel/hints.patch`) with one record per merge point or loop.

| Scenario | Stock 6.12 | In-band idiom, stock kernel | Hint, patched kernel | Programs (tables) |
|---|---|---|---|---|
| Counted loop, N = 10^6 | rejected (1,000,001) | **32** [21]; +1 instruction per iteration (`may_goto`) | **23** [13]; +1 per iteration | `l5d1_1000000` (tables/l5.md); `l3a_1000000` (tables/hint-vs-stock-v2.md) |
| Nested loop 1000 x 1000 | rejected | **249** [51] | **75** [33] | `l2f_1000x1000` (tables/l2f_l2h.md); `l3f_1000x1000` (hint-vs-stock-v2.md) |
| Offset loop, MAX = 262,144 | rejected (8193 jumps, 122,883) | **61** [44]; +2 per iteration | **40** [22]; +0 | `l6d_262144` (tables/l6.md); `l6a_262144` (hint-vs-stock-v2.md) |
| 24 diamonds, merged value indexes an array | rejected (1,000,001) | **331-371** [same]; +2 to +4 per merge | **259** [259]; +0 | `pfs_24`, `pfsm_24`, `pfx_24`, `pfg_24` (tables/p1f.md); `p1x_24` (hint-vs-stock-v2.md) |
| Global callee needs the caller's range | rejected (15) | guard in the callee, **19** [19]; +1 compare per call | contract, **16** [16]; +0 | `p2_idx_global_chk` (tables/p2.md); `p2_idx_global` with `s1-p2-pre.hint` (tables/s1-v2.md) |

Caveats.
* The loop and merge rows cost 10 to 42 more instructions on 6.12 than on 7.2.8 for the in-band idiom and the hint alike: 6.12 has no
  static register liveness, so dead registers also have to converge (one extra loop iteration). 182 of the 206 programs measured on both
  kernels give identical verdicts, instruction counts and messages; the 24 that differ are listed in `tables/*.md` (rows marked **NO**
  in the full comparison, or with differing numbers in the short one).
* The hint removes a small residual (one to four instructions per merge, one `may_goto` per iteration, restructuring the loop) and does
  not enable anything the in-band idioms cannot already do, except that a contract states a fact about the callers.
* When clang strength-reduces `grid[i][j]` into a pointer that advances by 1000 (`l3e_*`), no scalar range hint converges: rejected
  with "8193 jumps" as on 7.2.8.
* A plain loop (no `may_goto`) with a hint at the header is rejected by design ("infinite loop detected"): the hint carries no termination argument.
* `tables/hint-vs-stock-v2.md` holds the values of `harness/pairs.py` output for the logs `vm-ab`, `vm-c3`, `vm-c4` (32 rows; the committed table puts the verifier message in a last column) plus six rows (`l1_*`, `rt_*`) added by hand.
