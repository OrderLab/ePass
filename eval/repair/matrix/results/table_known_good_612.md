| | 6.12.120, all known-good (this run) | 7.2.8, all known-good | 6.12.120, programs known-good on both | 7.2.8, programs known-good on both |
|---|---|---|---|---|
| programs in the run | 2645 | 2917 | 2103 | 2103 |
| accepted with ePass off (control) | 2569 | 2790 | 2030 | 2012 |
| compiled (of control-accepted) | 2555 | 2787 | 2027 | 2009 |
| fallback (of control-accepted) | 14 | 3 | 3 | 3 |
| fallback reasons | no stack space: 14 | no stack space: 3 | no stack space: 3 | no stack space: 3 |
| **regressions** (control accepts, ePass output rejected) | **0** | **0** | **0** | **0** |
| instructions in -> out (compiled, control-accepted) | 419,572 -> 401,659 (-4.3%) | 425,477 -> 339,879 (-20.1%) | 335,531 -> 315,124 (-6.1%) | 334,911 -> 314,562 (-6.1%) |
| verifier insns processed, ePass/control: median / p90 / max / sum-ratio (n) | 1.00 / 1.12 / 2.54 / 0.984 (2555) | 1.00 / 1.09 / 2.50 / 1.004 (2787) | 1.00 / 1.10 / 2.54 / 1.016 (2027) | 1.00 / 1.10 / 2.50 / 1.017 (2009) |
