# Repair tables, Linux 6.12.120, ePass pipeline

All verdicts are the verdicts of the stock 6.12.120 kernel for the output of the loader (libbpf 1.6 + ePass hook); the control (ePass off, same binary) rejects all 1171 (`check_ctl_*.txt`).

Instances = (configuration, program) pairs; the 7.2.8 rows (when present) are a run of the same pipeline on the 7.2.8 kernel over that kernel's own matrix (916 / 417 / 237 / 129 rejections, instances, distinct programs, distinct outside -O0).

## 1. Headline: all three classes, by group

| group | kernel | instances | compiled | class 1: default pipeline (zero cost) | class 2: + divmod_range (dead guard) | class 3: + loop (guard / narrowed) | not repaired | distinct programs | distinct repaired (1 / 1+2 / 1+2+3) |
|---|---|---|---|---|---|---|---|---|---|
| all rejections | **6.12.120** | 1171 | 1052 | **246** | 28 | 40 (exact 0, guard 21, narrowed 19) | 857 | 754 | 186 / 192 / 208 |
| | 7.2.8 | 916 | 798 | 198 | n/a | n/a | 718 | 680 | 142 |
| genuine | **6.12.120** | 659 | 637 | **242** | 28 | 40 (exact 0, guard 21, narrowed 19) | 349 | 317 | 183 / 189 / 205 |
| | 7.2.8 | 417 | 397 | 196 | n/a | n/a | 221 | 237 | 141 |
| genuine outside -O0 | **6.12.120** | 479 | 459 | **123** | 28 | 34 (exact 0, guard 15, narrowed 19) | 294 | 201 | 74 / 80 / 100 |
| | 7.2.8 | 282 | 268 | 104 | n/a | n/a | 178 | 129 | 55 |
| genuine at -O0 | **6.12.120** | 180 | 178 | **119** | 0 | 6 (exact 0, guard 6, narrowed 0) | 55 | 180 | 119 / 119 / 125 |
| | 7.2.8 | 135 | 129 | 92 | n/a | n/a | 43 | 135 | 92 |

## 2. Restricted to the programs that are known-good on both kernels (2,103 programs)

| group | kernel | instances | distinct programs | repaired by the default pipeline | repaired with divmod_range | with the loop | not repaired |
|---|---|---|---|---|---|---|---|
| all rejections | **6.12.120** | 761 | 537 | **174** | 28 | 35 | 524 |
| | 7.2.8 | 769 | 564 | 174 | n/a | n/a | 595 |
| genuine | **6.12.120** | 371 | 204 | **172** | 28 | 35 | 136 |
| | 7.2.8 | 350 | 197 | 172 | n/a | n/a | 178 |
| genuine outside -O0 | **6.12.120** | 255 | 116 | **88** | 28 | 29 | 110 |
| | 7.2.8 | 241 | 114 | 96 | n/a | n/a | 145 |
| genuine at -O0 | **6.12.120** | 116 | 116 | **84** | 0 | 6 | 26 |
| | 7.2.8 | 109 | 109 | 76 | n/a | n/a | 33 |

## 3. By cluster (genuine instances), Linux 6.12.120

| cluster | instances | distinct programs | compiled | not compiled | class 1 (pipeline) | class 2 (divmod_range) | class 3 (loop) | not repaired | distinct programs repaired (1 / 1+2 / 1+2+3) | 7.2.8: instances / repaired |
|---|---|---|---|---|---|---|---|---|---|---|
| K03 | 111 | 72 | 109 | 2 | 64 | 0 | 0 | 47 | 45 / 45 / 45 | 49 / 42 |
| K04 | 60 | 40 | 60 | 0 | 16 | 0 | 15 | 29 | 16 / 16 / 26 | 48 / 18 |
| K05 | 36 | 28 | 36 | 0 | 24 | 0 | 0 | 12 | 22 / 22 / 22 | 35 / 22 |
| K06 | 42 | 36 | 42 | 0 | 28 | 0 | 6 | 8 | 28 / 28 / 34 | 37 / 27 |
| K07 | 22 | 10 | 22 | 0 | 21 | 0 | 1 | 0 | 9 / 9 / 10 | 20 / 18 |
| K08 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 3 | 0 / 0 / 0 | 27 / 21 |
| K09 | 21 | 11 | 21 | 0 | 16 | 0 | 0 | 5 | 7 / 7 / 7 | 21 / 16 |
| K10 | 12 | 8 | 11 | 1 | 1 | 0 | 0 | 11 | 1 / 1 / 1 | 28 / 1 |
| K11 | 28 | 20 | 28 | 0 | 7 | 0 | 16 | 5 | 7 / 7 / 16 | 28 / 6 |
| K12 | 13 | 13 | 10 | 3 | 9 | 0 | 0 | 4 | 9 / 9 / 9 | 11 / 7 |
| K13 | 14 | 14 | 14 | 0 | 10 | 0 | 0 | 4 | 10 / 10 / 10 | 17 / 11 |
| K16 | 33 | 23 | 32 | 1 | 7 | 0 | 0 | 26 | 5 / 5 / 5 | 38 / 3 |
| K18 | 80 | 16 | 80 | 0 | 0 | 0 | 0 | 80 | 0 / 0 / 0 | 0 / 0 |
| K19 | 28 | 6 | 28 | 0 | 0 | 28 | 0 | 0 | 0 / 6 / 6 | 0 / 0 |
| K20 | 54 | 31 | 49 | 5 | 0 | 0 | 0 | 54 | 0 / 0 / 0 | 0 / 0 |
| K21 | 26 | 20 | 25 | 1 | 24 | 0 | 0 | 2 | 18 / 18 / 18 | 0 / 0 |
| K22 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 3 | 0 / 0 / 0 | 0 / 0 |
| K23 | 1 | 1 | 1 | 0 | 1 | 0 | 0 | 0 | 1 / 1 / 1 | 0 / 0 |
| K24 | 5 | 2 | 5 | 0 | 0 | 0 | 0 | 5 | 0 / 0 / 0 | 0 / 0 |
| K99 | 67 | 39 | 58 | 9 | 14 | 0 | 2 | 51 | 13 / 13 / 13 | 49 / 4 |
| **total** | 659 | 317 | 637 | 22 | 242 | 28 | 40 | 349 | 183 / 189 / 205 | 417 / 196 |

## 4. By configuration (genuine instances), Linux 6.12.120

| configuration | rejections | genuine | compiled | class 1 | class 2 | class 3 |
|---|---|---|---|---|---|---|
| c17-O2 | 16 | 9 | 8 | 0 | 6 | 0 |
| c18-O2 | 16 | 9 | 8 | 0 | 6 | 0 |
| c19-O2 | 16 | 16 | 15 | 14 | 1 | 0 |
| c20-O2 | 1 | 1 | 0 | 0 | 0 | 0 |
| c21-O0 | 645 | 180 | 178 | 119 | 0 | 6 |
| c21-O1 | 22 | 22 | 21 | 9 | 0 | 1 |
| c21-Os | 17 | 17 | 17 | 0 | 0 | 0 |
| c21-Oz | 24 | 24 | 24 | 0 | 1 | 2 |
| c21-v1 | 2 | 2 | 2 | 0 | 0 | 0 |
| c21-v2 | 2 | 2 | 2 | 0 | 0 | 0 |
| gcc-O1 | 131 | 120 | 115 | 21 | 6 | 11 |
| gcc-O2 | 136 | 125 | 120 | 35 | 4 | 14 |
| gcc-Os | 143 | 132 | 127 | 44 | 4 | 6 |

## 5. The log-driven repair loop on the genuine instances the default pipeline does not repair (class 3)

`epass-load` with the fixed 6.12 log parser, round budget 12, 240 s per instance. exact = `remat` (zero cost); guard = inserted compare that never fires on valid executions of the program as far as the log shows (not narrowing); narrowed = `loop_counter` or a size clamp with a lower bound (valid inputs outside the limit now throw); artefact = the driver loaded the original program (it sends no BTF func_info, so the verifier treats global functions as static: not a repair).

| cluster | instances left by the pipeline | loop: exact | guard | narrowed | artefact | not repaired | of which divmod_range repairs it (class 2) | guards/narrowing where 7.2.8 accepts the same bytecode |
|---|---|---|---|---|---|---|---|---|
| K03 | 47 | 0 | 0 | 0 | 0 | 45 | 0 | 0 |
| K04 | 44 | 0 | 15 | 0 | 0 | 29 | 0 | 0 |
| K05 | 12 | 0 | 0 | 0 | 0 | 12 | 0 | 0 |
| K06 | 14 | 0 | 6 | 0 | 0 | 8 | 0 | 0 |
| K07 | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| K08 | 3 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| K09 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| K10 | 11 | 0 | 0 | 0 | 0 | 11 | 0 | 0 |
| K11 | 21 | 0 | 0 | 16 | 0 | 5 | 0 | 0 |
| K12 | 4 | 0 | 0 | 0 | 0 | 4 | 0 | 0 |
| K13 | 4 | 0 | 0 | 0 | 0 | 4 | 0 | 0 |
| K16 | 26 | 0 | 0 | 0 | 0 | 26 | 0 | 0 |
| K18 | 80 | 0 | 0 | 0 | 0 | 80 | 0 | 0 |
| K19 | 28 | 0 | 5 | 0 | 0 | 23 | 28 | 4 |
| K20 | 54 | 0 | 0 | 0 | 0 | 54 | 0 | 0 |
| K21 | 2 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| K22 | 3 | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| K24 | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| K99 | 53 | 0 | 0 | 2 | 0 | 51 | 0 | 0 |
| **total** | 417 | 0 | 26 | 19 | 0 | 370 | 28 | 4 |
