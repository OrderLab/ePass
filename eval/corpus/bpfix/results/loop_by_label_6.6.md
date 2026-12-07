| label | cases | accepted by this kernel | not loadable (non-verifier) | rejected by verifier | repaired by the default pipeline (no directive) | repaired exact (remat) | repaired with guard | repaired narrowed | loaded only by driver artefact | not repaired |
|---|---|---|---|---|---|---|---|---|---|---|
| lowering_artifact | 18 | 0 | 0 | 18 | 6 | 0 | 0 | 0 | 1 | 11 |
| verifier_false_positive | 7 | 0 | 0 | 7 | 1 | 0 | 0 | 3 | 0 | 3 |
| verifier_limit | 5 | 0 | 0 | 5 | 0 | 0 | 0 | 1 | 0 | 4 |
| source_bug | 191 | 2 | 2 | 187 | 0 | 0 | 15 | 4 | 2 | 166 |
| environment_or_configuration | 14 | 0 | 1 | 13 | 0 | 0 | 0 | 0 | 1 | 12 |
| **all** | 235 | 2 | 3 | 230 | 7 | 0 | 15 | 8 | 4 | 196 |
| *positive group (lowering + false positive + limit)* | 30 | 0 | 0 | 30 | 7 | 0 | 0 | 4 | 1 | 18 |
