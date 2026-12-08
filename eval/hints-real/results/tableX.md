# Table A: records from the pipeline (search -> object section -> libbpf -> kernel), against the earlier measurement

Kernel: Linux 6.12.120 with the hint channel (`linux-6.12-epass`), disposable QEMU, policy `mode=optin`, no ePass request. Counts are processed instructions; REJECT = the verifier rejects. "earlier" = the best record set per program of an earlier measurement (the rewrite search's sites translated to records, and a greedy search over records driven outside the repository; test loader, the hint prototype kernel of `../hints/kernel/hints.patch`; reference/earlier.tsv). "pipeline" = `epass-tune --records -b 400 -s 240` on the object (records of the object's other programs of the set already in its section), the object with the section loaded by `hpload` (plain `bpf_object__open_file` + `bpf_object__load` with the repository's libbpf). Improved = at least 2 % below stock.

| set | programs | stock rejected | stock median (range) | earlier: repaired / improved | earlier median (range) | pipeline: repaired / improved | pipeline median (range) | pipeline vs earlier better / tie / worse | records median (range) | search loads median (range) | search wall s median (range) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| tracexec release, load at 775k-783k (24) | 24 | 0 | 778,685 (774,765 - 782,488) | 24 of 24 improved | 3,593 (3,563 - 3,625) | 24 of 24 improved | 3,439 (3,409 - 3,471) | 24 / 0 / 0 | 10 (10 - 10) | 66 (64 - 66) | 16 (13 - 19) |
| tracexec debug, load at 793k-959k, ePass cannot compile (32) | 32 | 0 | 932,456 (793,700 - 959,035) | 32 of 32 improved | 3,882 (3,471 - 3,985) | 32 of 32 improved | 3,882 (3,317 - 3,985) | 12 / 20 / 0 | 2 (2 - 10) | 81 (78 - 85) | 26 (21 - 38) |
| reference set top 100 | 100 | 0 | 1,394 (228 - 779,692) | 15 of 100 improved | 1,382 (182 - 779,692) | 14 of 100 improved | 1,382 (145 - 779,692) | 3 / 96 / 1 | 1 (1 - 8) | 9 (0 - 400) | 0 (0 - 240) |
| reference programs with subprograms (47; the four iterator selftests are in table A) | 47 | 1 | 6,396 (1,502 - 837,487) | 0 of 1 repaired; 20 of 46 improved | 6,396 (558 - 837,487) | 0 of 1 repaired; 12 of 46 improved | 6,396 (907 - 837,487) | 0 / 38 / 8 | 1 (1 - 3) | 28 (0 - 179) | 0 (0 - 14) |
| reference programs with callbacks (7) | 7 | 0 | 1,059 (292 - 4,251) | 2 of 7 improved | 1,028 (292 - 4,251) | 1 of 7 improved | 1,059 (292 - 4,251) | 0 / 6 / 1 | 2 (2 - 2) | 14 (0 - 59) | 0 (0 - 0) |

## Rows where the pipeline is worse than the earlier measurement (beyond 2 %)

| set | program | stock | earlier | pipeline | records | loads | stopped |
|---|---|---|---|---|---|---|---|
| ref100 | ref054 socket_post_create | 1059 | 1028 | 1059 | 0 | None | not verified: the original program is refused before verification (errno 22): Tracing programs must provide btf_id |
| ref100sp | refsp012 cake_select_cpu | 113763 | 89543 | 113763 | 0 | None | not verified: the original program is refused before verification (errno 524):  |
| ref100sp | refsp020 cake_dispatch | 42415 | 34076 | 42415 | 0 | None | not verified: the original program is refused before verification (errno 524):  |
| ref100sp | refsp031 cake_cpu_release | 23899 | 22689 | 23899 | 0 | None | not verified: the original program is refused before verification (errno 524):  |
| ref100sp | refsp034 pandemonium_select_cpu | 20098 | 12593 | 20098 | 0 | None | not verified: the original program is refused before verification (errno 524):  |
| ref100sp | refsp043 pandemonium_enqueue | 15814 | 12106 | 15814 | 0 | None | not verified: the original program is refused before verification (errno 524):  |
| ref100sp | refsp077 mitosis_enqueue | 3082 | 2644 | 3082 | 0 | None | not verified: the original program is refused before verification (errno 524):  |
| ref100sp | refsp080 pandemonium_tick | 2804 | 2689 | 2804 | 0 | None | not verified: the original program is refused before verification (errno 524):  |
| ref100sp | refsp084 bpf_cubic_cong_avoid | 2304 | 558 | 2304 | 0 | None | not verified: the original program is refused before verification (errno 524):  |
| ref100np | ref054 socket_post_create | 1059 | 1028 | 1059 | 0 | None | not verified: the original program is refused before verification (errno 22): Tracing programs must provide btf_id |
