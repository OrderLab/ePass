# Repair counts on Linux 6.6.163, counts only

Corpus: the 6.6 compiler matrix (`corpus/matrix`, 998 rejections of programs known-good on 6.6; the `c21-O0` row, where the 6.6 libbpf headers make clang -O0 emit `callx` for every helper call, is replaced by `c21-O0h`, built with the const helper declarations of the 6.12 headers). Control (ePass off, same loader): all 998 fail. Loader: libbpf 1.6 with the ePass hook, the same binary as for 6.12.

The counts below are from the experiment tree before the merge. The merged tree gives class 1 = 201 (genuine 197, outside -O0 97), 224 with `divmod_range` (genuine 220), K21 14 of 15; the difference is the spill fix (`refine_spills`), see `../../results/merged_tree.md`. The 6.6 compiler matrix was not re-run for the class 3 loop.

| group | instances | compiled | class 1: default pipeline | class 2: + divmod_range | distinct programs | distinct repaired (1 / 1+2) |
|---|---|---|---|---|---|---|
| all rejections | 998 | 898 | **199** | 23 | 679 | 156 / 161 |
| genuine | 529 | 522 | **196** | 23 | 245 | 153 / 158 |
| genuine outside -O0 | 375 | 372 | **96** | 23 | 151 | 58 / 64 |
| genuine at -O0 (c21-O0h) | 154 | 150 | **100** | 0 | 154 | 100 / 100 |

| cluster (genuine) | instances | class 1 | class 2 |
|---|---|---|---|
| K03 | 70 | 41 | 0 |
| K04 | 66 | 14 | 0 |
| K05 | 27 | 18 | 0 |
| K06 | 53 | 39 | 0 |
| K07 | 19 | 18 | 0 |
| K08 | 2 | 0 | 0 |
| K09 | 19 | 16 | 0 |
| K10 | 6 | 0 | 0 |
| K11 | 28 | 7 | 0 |
| K12 | 7 | 6 | 0 |
| K13 | 11 | 7 | 0 |
| K16 | 21 | 6 | 0 |
| K18 | 80 | 0 | 0 |
| K19 | 23 | 0 | 23 |
| K20 | 26 | 0 | 0 |
| K21 | 15 | 13 | 0 |
| K23 | 2 | 1 | 0 |
| K99 | 54 | 10 | 0 |
