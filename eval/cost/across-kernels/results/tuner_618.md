# The search driver on Linux 6.18.66

Tuner = `epass-tune` (the search driver: `forget`/`flip` search with the kernel verifier as oracle). Section A (the `tracexec` programs) was re-measured with the repository's `epass-tune` (commit `66da5e9`, no lifter option; the repository's driver searches programs with subprograms and `bpf_loop` callbacks);
sections B and the differential run below are the earlier measurement (merged tree; the build of that measurement had two additions, `--popt P --diff` and a `BESTPOPT` output line, and the `tracexec` search used a lifter option that the repository replaced by an analysis) and were not repeated with the repository's tools.
Kernel for all searches: **6.18.66** (one worker, nice). Options: forget search `-b 300 -s 240` (tracexec) / `-b 400 -s 240` (cx), flips `--no-forget --flips 200 --no-loops`, forget+flips `-b 300 --flips 200`. `orig` = the program as compiled, loaded unchanged; `baseline` = ePass lift + re-encode with the `!phi` base pipeline and no forgetting;
`tuned` = best accepted program found. 1,000,001 = limit reached. "insns added" = length of the tuned program minus length of the baseline program. The differential run and replay below were made on **6.12.120** where the original loads (earlier measurement).

## A. Programs rejected for complexity on 6.18.66 and accepted on 6.12.120: tracexec (64 programs = 16 objects x 4: sys_execve, sys_execveat, compat_sys_execve, compat_sys_execveat)

| object | orig on 6.18 | orig on 6.12 | ePass default pipeline on 6.18 (ok/4) | ePass baseline on 6.18 | tuned on 6.18 (4 programs) | sites kept | loads (sum) | search s (sum) | insns added | result |
|---|---|---|---|---|---|---|---|---|---|---|
| 71dc053_c18_debug | >1,000,000 (4/4 rejected) | 793,850..793,885 | 0/4 | not compiled | - | - | 0 | 6 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| 71dc053_c18_rel | >1,000,000 (4/4 rejected) | 779,692..779,732 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **2,984..3,019** accepted 4/4 | 3/3/3/3 | 316 | 148 | 25/25/25/25 | repaired |
| 71dc053_c19_debug | >1,000,000 (4/4 rejected) | 915,213..915,248 | 0/4 | not compiled | - | - | 0 | 5 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| 71dc053_c19_rel | >1,000,000 (4/4 rejected) | 774,890..774,930 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **2,984..3,019** accepted 4/4 | 3/3/3/3 | 316 | 155 | 25/25/25/25 | repaired |
| 71dc053_c20_debug | >1,000,000 (4/4 rejected) | 955,076..955,111 | 0/4 | not compiled | - | - | 0 | 5 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| 71dc053_c20_rel | >1,000,000 (4/4 rejected) | 924,018..924,058 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **3,425..3,460** accepted 4/4 | 3/3/3/3 | 364 | 206 | 24/24/24/24 | repaired |
| 71dc053_c21_debug | >1,000,000 (4/4 rejected) | 959,142..959,177 | 0/4 | not compiled | - | - | 0 | 6 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| 71dc053_c21_rel | >1,000,000 (4/4 rejected) | 928,098..928,138 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,164..5,199** accepted 4/4 | 2/2/2/2 | 348 | 172 | 13/13/13/13 | repaired |
| de25344_c18_debug | >1,000,000 (4/4 rejected) | 821,721..821,756 | 0/4 | not compiled | - | - | 0 | 4 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| de25344_c18_rel | >1,000,000 (4/4 rejected) | 782,570..782,605 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,110..5,145** accepted 4/4 | 3/3/3/3 | 296 | 166 | 12/12/12/12 | repaired |
| de25344_c19_debug | >1,000,000 (4/4 rejected) | 949,965..950,000 | 0/4 | not compiled | - | - | 0 | 4 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| de25344_c19_rel | >1,000,000 (4/4 rejected) | 777,886..777,921 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,108..5,143** accepted 4/4 | 3/3/3/3 | 296 | 162 | 12/12/12/12 | repaired |
| e50de2f_c18_debug | >1,000,000 (4/4 rejected) | 821,757..821,792 | 0/4 | not compiled | - | - | 0 | 3 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| e50de2f_c18_rel | >1,000,000 (4/4 rejected) | 782,573..782,613 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,113..5,148** accepted 4/4 | 3/3/3/3 | 296 | 140 | 12/12/12/12 | repaired |
| e50de2f_c19_debug | >1,000,000 (4/4 rejected) | 950,001..950,036 | 0/4 | not compiled | - | - | 0 | 4 | - | not repairable: `ePass failed open: no stack space: combined stack of a call chain could exceed 512 bytes` |
| e50de2f_c19_rel | >1,000,000 (4/4 rejected) | 777,889..777,929 | 0/4 | >= 1,000,001 (4/4 rejected, `1000001`) | **5,111..5,146** accepted 4/4 | 3/3/3/3 | 296 | 150 | 12/12/12/12 | repaired |

**32 of 64 programs repaired**, **32 not repairable** by this pipeline.

Over the 32 repaired programs: sites kept 2 or 3 (median 3), 74 to 91 loads per program (median 76.5), 31 to 55 s per program (median 39) on a shared guest. The 32 programs that are not repairable are the 8 debug builds: ePass refuses to compile them (`combined stack of a call chain could exceed 512 bytes`), as on 6.12.120 (`../../tracexec/results/table_repair.md`). The per-object numbers equal those of the merged tree's run with the lifter option.

### Differential run on 6.12.120 (original vs repaired with the popt found on 6.18.66)

The tracexec study's workload loader (`ytrun`: loads and attaches all 10 programs of the object, runs a fixed workload of 38 exec events incl. execveat and the 32-bit compat entry points, dumps the ring buffer: 120k lines; same comparison rules as there: loader comm and the racy STR_READ_FAILURE bit masked). On 6.12.120 the original loads. Run-time = `bpf_stats` run_time_ns/run_cnt of one workload run (shared guest, `kernel.bpf_stats_enabled` set to 1 for about one minute and back to 0; `sys_execve` n=31 calls per run, noisy).

| object | original loads (6.12.120) | repaired loads | events | lines | sys_execve ns/run orig -> repaired | execveat | compat_execve | compat_execveat | jited bytes sys_execve orig -> repaired |
|---|---|---|---|---:|---|---|---|---|---|
| 71dc053_c18_rel | 10 programs loaded | 10 programs loaded | IDENTICAL | 1387 | 13811 -> 12334 (0.89x; n=31/31) | 604513289 -> 603038170 (1.00x; n=4/4) | 10520 -> 10489 (1.00x; n=1/1) | 10390 -> 10575 (1.02x; n=2/2) | 6968 -> 7090 |
| 71dc053_c19_rel | 10 programs loaded | 10 programs loaded | IDENTICAL | 1387 | 12444 -> 12769 (1.03x; n=31/31) | 610544582 -> 600816264 (0.98x; n=4/4) | 10951 -> 10380 (0.95x; n=1/1) | 10660 -> 24130 (2.26x; n=2/2) | 6977 -> 7091 |
| 71dc053_c20_rel | 10 programs loaded | 10 programs loaded | IDENTICAL | 1387 | 13012 -> 12260 (0.94x; n=31/31) | 595658118 -> 613628520 (1.03x; n=4/4) | 10199 -> 10489 (1.03x; n=1/1) | 10410 -> 10374 (1.00x; n=2/2) | 6645 -> 6677 |
| 71dc053_c21_rel | 10 programs loaded | 10 programs loaded | IDENTICAL | 1387 | 12630 -> 13129 (1.04x; n=31/31) | 600958227 -> 604983323 (1.01x; n=4/4) | 10409 -> 10489 (1.01x; n=1/1) | 10304 -> 16626 (1.61x; n=2/2) | 6644 -> 6622 |
| de25344_c18_rel | 10 programs loaded | 10 programs loaded | IDENTICAL | 1401 | 12387 -> 14664 (1.18x; n=31/31) | 606137747 -> 600524826 (0.99x; n=4/4) | 10329 -> 10549 (1.02x; n=1/1) | 26730 -> 10424 (0.39x; n=2/2) | 6924 -> 6983 |
| de25344_c19_rel | 10 programs loaded | 10 programs loaded | IDENTICAL | 1401 | 15675 -> 13083 (0.83x; n=31/31) | 612115706 -> 617792510 (1.01x; n=4/4) | 10269 -> 10480 (1.02x; n=1/1) | 10951 -> 10239 (0.93x; n=2/2) | 6933 -> 6984 |
| e50de2f_c18_rel | 10 programs loaded | 10 programs loaded | IDENTICAL | 1387 | 12217 -> 15317 (1.25x; n=31/31) | 604266242 -> 601760342 (1.00x; n=4/4) | 10450 -> 10389 (0.99x; n=1/1) | 4318 -> 10374 (2.40x; n=2/2) | 6936 -> 6999 |
| e50de2f_c19_rel | 10 programs loaded | 10 programs loaded | IDENTICAL | 1387 | 13224 -> 12944 (0.98x; n=31/31) | 605497808 -> 599338465 (0.99x; n=4/4) | 10359 -> 10450 (1.01x; n=1/1) | 10485 -> 10424 (0.99x; n=2/2) | 6945 -> 7000 |

identical event dumps: 8 of 8 objects


## B. test_cls_redirect -O1 (accepted on 6.12.120 at 834,548, 1,000,001 on 6.18.66), and the reverse direction xdp_trafficgen -O1

| program | mode | orig on 6.18 | baseline | tuned | ratio (baseline/tuned) | sites | flips | loads | search s | insns added | popt | status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| c21-O1/cls_redirect | forget | 1,000,001 | 1,000,001 | 663,361 | 1.51 | 2 | 0 | 117 | 34 | 6 | `!phi,forget(set:00000000004010000000:r:m)` | accepted |
| c21-O1/xdp_redirect_update_port | forget | 82 | 94 | - | - | 0 | 0 | 7 | 0 | - | `` | original accepted; search kept the baseline |
| c21-O1/cls_redirect | flips | 1,000,001 | 1,000,001 | - | - | 0 | 0 | 200 | 145 | - | `` | no accepted program found |
| c21-O1/xdp_redirect_update_port | flips | 82 | 94 | 92 | 1.02 | 0 | 1 | 6 | 0 | 0 | `!phi,flip(set:01)` | accepted |
| c21-O1/cls_redirect | forget+flips | 1,000,001 | 1,000,001 | 638,369 | 1.57 | 2 | 1 | 300 | 106 | 6 | `!phi,forget(set:00000000004010000000:r:m),flip(set:000000000000000000000000000000000000000` | accepted |
| c21-O1/xdp_redirect_update_port | forget+flips | 82 | 94 | 92 | 1.02 | 0 | 1 | 13 | 0 | 0 | `!phi,flip(set:01)` | accepted |

xdp_trafficgen -O1 (`xdp_redirect_update_port`) is accepted by 6.18.66 at 82 instructions (the reverse crossing: 1,000,001 on 6.12.120): there is nothing to repair on 6.18; the baseline (ePass re-encode) costs 94 and the search keeps at most the baseline (best 92 with flips). Differential test-run on 6.18 where the original loads (42 inputs, return value, packet and map contents): baseline and tuned `same=42/42`, `maps_same=1` (see `results/tune_raw/s_*/c21-O1__xdptools*.txt`, DIFF line).

### Replay of the 6.18 result for test_cls_redirect on 6.12.120 (original loads there: 834,548 processed)

```
popt=forget(set:00000000004010000000:r:m)
ONE	c21-O1__st__test_cls_redirect.bpf.o	OK	insns=2102	processed=598844	peak_states=1420	total_states=46301	vtime_us=212155	tagged=6	
DIFF	ran	type=3	inputs=42	orig_deterministic=1	orig_ok_runs=41	best: same=42/42 ret_mismatch=0 pkt_mismatch=0 maps_same=1
TIME	orig_ns_total=351	base_ns_total=-	best_ns_total=361
popt=forget(set:00000000004010000000:r:m),flip(set:00000000000000000000000000000000000000000000000000001000000000000000000000)
ONE	c21-O1__st__test_cls_redirect.bpf.o	OK	insns=2102	processed=616535	peak_states=1348	total_states=48207	vtime_us=184141	tagged=6	
DIFF	ran	type=3	inputs=42	orig_deterministic=1	orig_ok_runs=41	best: same=42/42 ret_mismatch=0 pkt_mismatch=0 maps_same=1
TIME	orig_ns_total=376	base_ns_total=-	best_ns_total=367
```

Reading: the popts found on 6.18 also load on 6.12 (598,844 and 616,535 processed against 834,548 for the original); `BPF_PROG_TEST_RUN` on 42 generated inputs gives the same return value, output packet and map contents (`maps_same=1`) for 42/42, and the same holds on 400 crafted GUE packets that reach 17 of the 27 metrics counters. **Correction:** an earlier version of this section reported `maps_same=0` for these replays and for the no-forget baseline. That was an artefact of the `--popt --diff` replay mode (the compiled program updated the maps of the object it was compiled from, not the ones that were dumped), not a property of the tuned program; the investigation is not included. Test-run time (sum over the inputs, best of 3 batches of 300 runs, ns): original 351 / 376, forget 361, forget+flip 367 (two replay runs; differences are within the run-to-run noise); every single run is far below the 20 ms limit (the tool skips the timing otherwise).

