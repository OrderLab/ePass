# BPFix cases and the original evaluation programs, on Linux 6.12 (and 6.6, 7.2.8 for comparison)

Two small corpora with independent labels, used for two different questions.

* **BPFix** (235 reproduced real-world verifier rejections, with labels and, mostly, the human fix): does the repair pipeline
  help *valid* programs only, and do programs with real bugs load only behind an explicit check? It is the negative control
  for every repair claim.
* **The original evaluation programs**: the programs of ePass's first evaluation (the repository's `rejected/`,
  `rejected/custom/`, `test/progs/`, `test/evaluation/` and `core-rs/bpftests/`). Which of them are still falsely rejected on
  the evaluation kernel, and why? They are **not copied here**: `old-programs.tsv` maps each one to its path in this
  repository, and `scripts/build-old-programs.sh` builds them from there.

Nothing third-party is stored. `fetch.sh` fetches BPFix at a pinned commit and unpacks its fixtures after a sha256 check
(`third-party.tsv`); `scripts/stage-objects.sh` copies the 235 `prog.o` files to `$EVAL_OBJS/bpfix/<case>.o`.

## BPFix

Labels (BPFix's own): 30 *correct source that is rejected* (18 lowering artefacts, 7 verifier false positives, 5 verifier
limits), 191 *source bugs*, 14 *environment or configuration*.

Results on 6.12.120 (`results/table_bpfix_6.12_vs_7.2.md`, with the 7.2.8 run beside it):

| | cases | accepted by stock | default pipeline alone | pipeline + repair loop (pipeline / exact / guard / narrowed = total) |
|---|---|---|---|---|
| correct source rejected | 30 | 0 | **9** | 9 / 0 / 0 / 4 = **13** |
| source bug | 191 | 0 | **0** | 0 / 0 / 15 / 4 = **19** |
| environment | 14 | 0 | 0 | 0 |
| all | 235 | 0 | 9 | 9 / 0 / 15 / 8 = 32 |

* All 235 reach the 6.12 verifier and all are rejected (`results/stock_verdicts_6.12.md`); 204 with the message BPFix recorded.
  One case, accepted by 7.2.8, is rejected on 6.12 because the kernel function it attaches to has another prototype there.
* This is the property a repair tool needs: **the zero-cost stage helps only valid programs, and bugs load only behind an
  explicit check** (0 of 191). It holds on 6.12, 6.6 and 7.2.8 alike.
* A *guard* aborts the program where the check fails; a *narrowing* also rejects inputs that the source accepts. In 16 of the 19
  loaded bug cases the inserted check is of the same kind as the human fix (null check or bounds check, usually at the rejected
  use), but it aborts where the human fix takes the program's own fallback path (`results/guard_vs_human_6.12.md`).
* On independent false rejections the loop stays weak: beyond the default pipeline it adds only narrowing.
* The loop numbers are from the repository tree (all optional passes, parser fix for the 6.x log format, function type
  information sent by the driver): `results/loop_by_label_6.12.md`, `loop_outcomes_6.12.csv`. They are the numbers of the merged
  tree too: all 235 cases have the same outcome and the same directive (0 differences); four cases that no repair reaches differ in
  how far the loop got (the default-pipeline round of three `exceptions-fail-reject-*` programs has no output now, one `irq` selftest
  has one) and two in the give-up message. The pipeline alone loads the same 9 cases through the hook loader and through the driver.
  An earlier tree gave 30 loaded instead of 32; the two extra loads are kernel selftests with async stack depth that load once the
  driver sends function information. `results/loop_by_label_6.6.md` is the earlier tree on 6.6.163 (pipeline 7 / guard 15 /
  narrowed 8; 4 loads that are driver artefacts); it was not re-run on the repository tree.
* The programs were loaded, not run: the repaired BPFix programs were not test-run on 6.12.

How to reproduce:

```
. eval/env.sh
corpus/bpfix/fetch.sh
corpus/bpfix/scripts/stage-objects.sh
corpus/bpfix/scripts/run-bpfix.sh g612a all          # stock, pipeline alone, repair loop
corpus/bpfix/scripts/run-analysis.sh 6.12
corpus/bpfix/scripts/run-bpfix.sh g728 all ; corpus/bpfix/scripts/run-analysis.sh 7.2      # the 7.2.8 column
cd "$EVAL_RAW/bpfix/6.12" && "$EVAL_PYTHON" -I "$EVAL_ROOT/corpus/bpfix/scripts/mk_table.py" \
   && "$EVAL_PYTHON" -I "$EVAL_ROOT/corpus/bpfix/scripts/mk_guard_vs_human.py"
```

`EVAL_VLOAD` is the stock loader, `EPASS_VLOAD` the loader built against the repository's libbpf (pipeline alone), `EPASS_LOAD`
the repair driver; all three names are set in `env.sh`. Each case takes seconds (longer for the complexity cases); the runs were not
timed separately.

## The original evaluation programs

`old-programs.tsv` lists 150 C sources (10 sets) with their path in this repository. Two further inputs are used as they are: the
prebuilt kernel-sample and bpftrace objects in `test/progs/{kernel_samples,bpftrace}` (58 objects), and `inputs/types.tsv` (the
program type of four old objects whose section names modern libbpf cannot map; a loader issue, not a verifier verdict).

Every program is built at clang-21 `-mcpu=v3` and `v4` (a program counts as accepted only if both load), and with the old recipe
of the repository's `test/Makefile` (clang-17, default cpu), then loaded with the stock loader on each kernel. Classes: ACCEPTED,
FALSE-REJ (valid but rejected), UNBOUNDED, UNSAFE (rightly rejected), ENV (needs a kernel option), BUILD, LOADER.
The judgement for each rejected program is in `scripts/mk_old_tables.py` (table `J`), with the verifier message and the kernel
change that makes it load.

Results (`results/old-programs/old_summary_by_kernel.md`; 229 buildable programs; the ALL row):

| kernel | accepted | falsely rejected | unbounded | rightly rejected | other |
|---|---|---|---|---|---|
| 6.6.163 | 167 | 17 files (9 families) | 1 | 24 | 20 |
| 6.12.120 | 169 | 15 files (8 families) | 1 | 24 | 20 |
| 7.2.8 | 167 | 8 files (4 families) | 1 | 24 | 29 |

The families that 7.2.8 accepts and 6.x rejects have a known mechanism each: `mask` (`t = ktime % 10` has no range before v7.0),
`b2b` and `test_asm` (void global functions), `map_val_rejected` (32-bit adds are not linked), and on 6.6 only `map_val_accepted`
(no bound on the not-equal branch). `results/old-programs/old_compare.md` lists the programs whose class differs between kernels.
One program (`counter_loop1`) fails on 6.12 at log level 1 only because the 64 MB log buffer overflows (ENOSPC); the tables use
the level-0 re-run (`guest/enospc-recheck.sh`).

Repair of the valid programs that the old kernel rejects (`results/old-programs/repair_6.12.md`, `repair_6.6.md`, repository
tree, 36 object files; the merged tree gave the same tables): on 6.12, 8 load behind a guard, 4 by narrowing, 4 with an exact rewrite (no added check), 4 are
accepted by stock and only appear as round-0 loads, 16 stay rejected; on 6.6, 16 / 4 / 0 / 16. The guard loads include `mask`
(a 4-instruction guard) and `maskings1_full`; `map_val_rejected` loads at zero cost by a rematerialisation; `b2b` and
`test_asm` are not loaded by the loop (flipping the linkage of the global functions loads both, see `../../repair/`); `complex` and
`complex3` stay rejected, also by the verification-cost search.

How to reproduce:

```
. eval/env.sh
MATRIX_RUN=7.2 corpus/matrix/make-includes.sh                 # vmlinux.h of the 7.2.8 kernel for the build
corpus/bpfix/scripts/build-old-programs.sh all
corpus/bpfix/scripts/run-old.sh g612a load ; corpus/bpfix/scripts/run-old.sh g612a repair
# the same for g66 and g728, then for each series: parse_load_output.py on load_obj_raw.txt and load_prebuilt_raw.txt,
# concatenated into $EVAL_RAW/bpfix/old/<series>/load_merged.tsv, then
"$EVAL_PYTHON" -I corpus/bpfix/scripts/mk_old_tables.py ; "$EVAL_PYTHON" -I corpus/bpfix/scripts/mk_old_repair.py 6.12
```

## Not staged, and why

* **`harness` set (17 programs):** reconstructions of programs from snippets quoted in `rejected/*.c` (Falco, Cilium, Stack Overflow
  answers). They are adapted from third-party text, so they are not copied; their rows remain in the result tables, and the `origin`
  column of those rows is filled from the reconstructions' headers.
* Objects built with clang-19 and the four-program compiler matrix (clang 17 to 21, `-mcpu` v1 to v4) used as supplementary checks;
  the main tables do not depend on them.
* Per-case BPFix descriptions (`cases.csv`: rejected source lines and recorded errors) are regenerated by `scripts/mk_cases.py`
  from the fetched dataset. The staged `loop_outcomes_6.12.csv` carries case ids, BPFix's labels and our outcomes, but not
  BPFix's recorded error text.

## Files

| path | content |
|---|---|
| `fetch.sh`, `third-party.tsv`, `scripts/stage-objects.sh` | BPFix at a pinned commit; sha256 of the fixtures archive |
| `scripts/run-bpfix.sh`, `guest/run.sh`, `scripts/run-analysis.sh` | guest runs and analysis for BPFix |
| `scripts/mk_cases.py`, `elf_secs.py`, `errclass.py`, `an_verdicts.py`, `an_repair.py`, `mk_outcomes.py` | per-case tables |
| `scripts/mk_table.py`, `mk_guard_vs_human.py` | the headline table and the guard-versus-human table |
| `scripts/build-old-programs.sh`, `run-old.sh`, `guest/load-old.sh`, `guest/repair-old.sh`, `guest/enospc-recheck.sh` | original programs |
| `scripts/parse_load_output.py`, `mk_old_tables.py`, `mk_old_repair.py` | their tables |
| `old-programs.tsv` | source path of every program, in this repository |
| `inputs/` | `rejected.lst` (case, program), `sections.tsv`, `types.tsv`, `valid_rejected.lst`, `guard_vs_human_judgements.csv` |
| `results/` | tables named above; `results/old-programs/` for the original programs |

## Caveats

* The analysis scripts (`mk_cases.py`, `elf_secs.py`, `an_verdicts.py`, `an_repair.py`, `mk_outcomes.py`, `mk_table.py`,
  `mk_guard_vs_human.py`, `parse_load_output.py`, `mk_old_repair.py`, `mk_old_tables.py`) were run on the original measurement data
  and reproduce the staged tables and per-case files (`mk_table.py` with the repository tree's loop column; `mk_old_tables.py` except the
  `origin` cell of the `harness` rows). The guest scripts, `fetch.sh`, `stage-objects.sh`, `build-old-programs.sh`, `run-*.sh` were
  not run for this tree.
* The 7.2.8 columns come from the first measurements, made with the repository's earlier driver; only the 6.12 loop column was
  re-measured on the repository tree (with a loop-only runner of the same driver; `an_repair.py` and `mk_outcomes.py` read its
  per-case outputs unchanged).
* 6.10, the kernel on which the original evaluation reported its rejections, was not measured.
* The judgements (`same kind as the human fix`, the FALSE-REJ/UNSAFE classes) are ours, not BPFix's.
