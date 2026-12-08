# Record keys across builds of tracexec (static analysis of the objects, no load)

Records of 16 source builds put into the 29 other builds: 4640 record placements.

| key | records placed | share |
|---|---|---|
| offset_key | 616 | 13.3 % |
| context_key | 800 | 17.2 % |
| context_same_offset | 248 | 5.3 % |
| context_ambiguous | 0 | 0.0 % |
| no_function | 0 | 0.0 % |

| source and target | records | offset key places | context key places |
|---|---|---|---|
| other commit, other flavour | 1600 | 112 | 320 |
| other commit, same flavour | 1600 | 384 | 320 |
| same commit, other flavour | 800 | 56 | 160 |
| same commit, same flavour | 640 | 64 | 0 |
