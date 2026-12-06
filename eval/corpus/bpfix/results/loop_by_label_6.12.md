| label | cases | accepted by this kernel | not loadable (non-verifier) | rejected by verifier | repaired by the default pipeline (no directive) | repaired exact (remat) | repaired with guard | repaired narrowed | loaded only by driver artefact | not repaired |
|---|---|---|---|---|---|---|---|---|---|---|
| lowering_artifact | 18 | 0 | 0 | 18 | 6 | 0 | 0 | 0 | 0 | 12 |
| verifier_false_positive | 7 | 0 | 0 | 7 | 1 | 0 | 0 | 3 | 0 | 3 |
| verifier_limit | 5 | 0 | 0 | 5 | 2 | 0 | 0 | 1 | 0 | 2 |
| source_bug | 191 | 0 | 0 | 191 | 0 | 0 | 15 | 4 | 0 | 172 |
| environment_or_configuration | 14 | 0 | 0 | 14 | 0 | 0 | 0 | 0 | 0 | 14 |
| **all** | 235 | 0 | 0 | 235 | 9 | 0 | 15 | 8 | 0 | 203 |
| *positive group (lowering + false positive + limit)* | 30 | 0 | 0 | 30 | 9 | 0 | 0 | 4 | 0 | 17 |
