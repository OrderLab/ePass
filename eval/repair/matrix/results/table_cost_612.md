# Cost of the repaired programs, Linux 6.12.120

Class 1 = repaired by the default pipeline (246 instances, `eval_pipeline.csv`). Distribution over instances.

| ratio | median | p10 | p90 | max | n |
|---|---|---|---|---|---|
| instructions after ePass / rejected build | 0.89 | 0.51 | 1.05 | 1.21 | 246 |
| instructions after ePass / reference build | 1.17 | 0.84 | 1.61 | 2.41 | 246 |
| verifier instructions processed, repaired / reference build | 1.20 | 0.79 | 1.79 | 5.67 | 246 |
| compile time, microseconds (host, default pipeline) | 137 | 37 | 929 | 4652 | 241 |
| compile time without the eight compiler-fix passes, microseconds | 67 | 25 | 311 | 2674 | 241 |

Total instructions: 170222 before, 183224 after ePass (+7.6%); reference builds 170587.

## Class 2: `divmod_range` (the K19 instances it repairs)

28 instances. The guard is three emitted instructions (compare, `r = 0`, jump back), one executed per `%` or `/`.

| ratio | median | p10 | p90 | max | n |
|---|---|---|---|---|---|
| instructions with the guard / reference build | 1.08 | 1.02 | 1.41 | 1.41 | 28 |
| verifier instructions processed, repaired / reference build | 1.10 | 0.95 | 1.43 | 3.61 | 28 |
| instructions added by the guards (absolute) | 3 | 3 | 3 | 3 | 28 |
