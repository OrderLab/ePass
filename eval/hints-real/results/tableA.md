# Table A: records from the pipeline (search -> object section -> libbpf -> kernel), against the earlier measurement

Kernel: Linux 6.12.120 with the hint channel (`linux-6.12-epass`), disposable QEMU, policy `mode=optin`, no ePass request. Counts are processed instructions; REJECT = the verifier rejects. "earlier" = the best record set per program of an earlier measurement (the rewrite search's sites translated to records, and a greedy search over records driven outside the repository; test loader, the hint prototype kernel of `../hints/kernel/hints.patch`; reference/earlier.tsv). "pipeline" = `epass-tune --records -b 400 -s 240` on the object (records of the object's other programs of the set already in its section), the object with the section loaded by `hpload` (plain `bpf_object__open_file` + `bpf_object__load` with the repository's libbpf). Improved = at least 2 % below stock.

| set | programs | stock rejected | stock median (range) | earlier: repaired / improved | earlier median (range) | pipeline: repaired / improved | pipeline median (range) | pipeline vs earlier better / tie / worse | records median (range) | search loads median (range) | search wall s median (range) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| tracexec release, rejected (7 cells x 4) | 28 | 28 | - | 28 of 28 repaired | 3,919 (3,686 - 4,740) | 28 of 28 repaired | 3,926 (3,686 - 4,740) | 0 / 28 / 0 | 2 (2 - 2) | 69 (63 - 69) | 19 (12 - 22) |
| tracexec debug, rejected, ePass compiles (3 x 4) | 12 | 12 | - | 12 of 12 repaired | 3,998 (3,959 - 4,645) | 12 of 12 repaired | 4,006 (3,967 - 4,653) | 0 / 12 / 0 | 2 (2 - 2) | 82 (77 - 87) | 17 (15 - 18) |
| tracexec debug, rejected, ePass cannot compile (4 x 4) | 16 | 16 | - | 16 of 16 repaired | 4,017 (3,978 - 4,058) | 16 of 16 repaired | 4,017 (3,978 - 4,058) | 0 / 16 / 0 | 2 (2 - 2) | 83 (82 - 84) | 25 (23 - 30) |
| tracexec release near the limit (8) | 8 | 0 | 925,949 (923,889 - 928,009) | 8 of 8 improved | 3,788 (3,759 - 3,819) | 8 of 8 improved | 3,713 (3,627 - 3,799) | 4 / 4 / 0 | 6 (2 - 10) | 70 (69 - 71) | 20 (20 - 20) |
| BCF, 32 distinct bytecodes | 32 | 0 | 50,851 (45,055 - 117,665) | 32 of 32 improved | 10,008 (6,517 - 26,636) | 32 of 32 improved | 10,008 (6,517 - 27,523) | 0 / 30 / 2 | 6 (6 - 19) | 278 (251 - 400) | 5 (3 - 7) |
| the four iterator selftests | 4 | 0 | 17,523 (17,022 - 21,037) | 4 of 4 improved | 49 (48 - 71) | 4 of 4 improved | 49 (48 - 71) | 0 / 4 / 0 | 2 (1 - 2) | 13 (6 - 13) | 0 (0 - 0) |
| complexity rejections, 25 distinct | 25 | 25 | - | 1 of 25 repaired | 81,382 (81,382 - 81,382) | 1 of 25 repaired | 81,382 (81,382 - 81,382) | 0 / 1 / 0 | 1 (1 - 1) | 12 (0 - 400) | 0 (0 - 91) |

## Rows where the pipeline is worse than the earlier measurement (beyond 2 %)

| set | program | stock | earlier | pipeline | records | loads | stopped |
|---|---|---|---|---|---|---|---|
| bcf100u | bcf000 cil_to_netdev | 117665 | 26636 | 27523 | 7 | 400 | load budget |
| bcf100u | bcf001 cil_to_netdev | 106648 | 21303 | 22534 | 19 | 400 | load budget |
