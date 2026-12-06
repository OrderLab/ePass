# BCF dataset: verdicts on Linux 6.12 and what ePass does with them

The BCF dataset is the public set of eBPF objects released with the BCF proof-carrying-verifier work: 1588 object files,
10,358 programs, 97% of them builds of Calico (clang 15 to 17), the rest Cilium, bcc, bpf-examples, inspektor-gadget and
a few collected programs. We use it as a second, independent corpus: its verdicts barely depend on the compiler, so it
measures source-level precision problems of one project, and it contains many programs that sit close to the verifier's
instruction limit (used by `cost/`).

Nothing from the dataset is stored in this repository. `fetch.sh` clones it at the pinned commit
(`third-party.tsv`); `scripts/stage-objects.sh` copies the objects to `$EVAL_OBJS/bcf/` as `<project>__<file>`.

## What is measured

1. **Stock verdicts** (`scripts/run-bcf.sh <guest> stock-all`, then `stock-fail`, `scripts/bcf_stats.py`, `scripts/bcf_table.py`):
   the unmodified veristat (libbpf 1.8, `$EVAL_VERISTAT`) loads every program in a 6.12.120 guest. Result on 6.12.120:
   6,862 accepted, 2,754 rejected by the verifier, 742 not loadable (Cilium tail-call programs of unspecified program type,
   rejected before verification on every kernel); on 7.2.8 the same loader gives 6,791 / 2,761 / 806. There is **no
   complexity rejection on 6.12** (7.2.8: 30, all one Calico function). Tables: `results/table_bcf_stock_6.12.md`,
   `results/bcf_stats_6.12.txt`.
2. **ePass on the accepted set** (`run-bcf.sh <guest> base`, `epass`, `scripts/epass_cmp.py`): the repository's veristat
   (`$EPASS_VERISTAT`, libbpf hook) once with ePass off (control) and once with the default pipeline. On the 6,862
   accepted programs: 6,862 compiled, 0 fallbacks, 0 regressions; instructions +3.3%; verifier instructions processed
   output/control median 1.03, p90 1.20, max 2.12. `results/summary_bcf_epass_6.12.txt` (label `bcf6` is the run name).
3. **ePass on the rejected set** (`scripts/bcf_rejected_table.py bcf6 bcf6_noundef`): 284 of the 3,496 rejected or
   unloadable programs load after the default pipeline; an ablation run (`run-bcf.sh <guest> ablate`, undefined registers
   not defined as zero) shows that 272 of them load only because an undefined register is defined as zero and 12 because
   `stack_promote` removes an invalid-size spill. The bulk of the rejections (`invalid mem access 'scalar'`, 2,061) is
   untouched. `results/table_bcf_rejected_6.12.md`.

## Order of work

```
. eval/env.sh
corpus/bcf/fetch.sh
corpus/bcf/scripts/stage-objects.sh
"$EVAL_PYTHON" -I corpus/bcf/scripts/mk_bcf_index.py            # results/bcf_objects.csv (staged copy identical)
corpus/bcf/scripts/run-bcf.sh g612a stock-all
corpus/bcf/scripts/run-bcf.sh g612a stock-fail
BCF_LABEL=6.12 "$EVAL_PYTHON" -I corpus/bcf/scripts/bcf_stats.py      # needs bcf_programs_7.2.csv from the newer kernel (see below)
"$EVAL_PYTHON" -I corpus/bcf/scripts/bcf_table.py
corpus/bcf/scripts/run-bcf.sh g612a base ; corpus/bcf/scripts/run-bcf.sh g612a epass
"$EVAL_PYTHON" -I corpus/bcf/scripts/epass_cmp.py bcf bcf6 bcf6 "$EVAL_RAW/bcf"
corpus/bcf/scripts/run-bcf.sh g612a ablate
"$EVAL_PYTHON" -I corpus/bcf/scripts/bcf_rejected_table.py bcf6 bcf6_noundef
```

The 7.2.8 column comes from running `stock-all` / `stock-fail` in a vanilla 7.2.8 guest (`EVAL_PORT_g728`), analysing it
with `BCF_LABEL=7.2 EVAL_RAW=<that run's raw directory>` so that `bcf_programs_7.2.csv` exists, and re-running
`bcf_stats.py`/`bcf_table.py` for 6.12. Run time on a 4-vCPU guest (original runs): the stock pass and the failure pass about 3 minutes together, the control
and the ePass pass about 9 minutes together.

## Files

| path | content |
|---|---|
| `fetch.sh`, `third-party.tsv` | dataset origin, commit, licence |
| `scripts/stage-objects.sh`, `scripts/mk_bcf_index.py` | object names and the object index |
| `scripts/run-bcf.sh` | guest runs (needs `corpus/matrix/scripts/guest/vrun.py`, or `EVAL_VRUN`) |
| `scripts/bcf_stats.py`, `bcf_table.py`, `epass_cmp.py`, `bcf_rejected_table.py` | analysis; `scripts/lib/` holds the parsers they share |
| `results/bcf_objects.csv` | the object index (1588 rows) |
| `results/table_bcf_stock_6.12.md`, `bcf_stats_6.12.txt` | stock verdicts, 6.12 next to 7.2.8 |
| `results/summary_bcf_epass_6.12.txt`, `table_bcf_rejected_6.12.md` | ePass on the accepted and on the rejected set |

## Caveats

* `mk_bcf_index.py`, `bcf_stats.py`, `bcf_table.py`, `epass_cmp.py` and `bcf_rejected_table.py` were run on the original
  measurement data and reproduce the staged files (`bcf_objects.csv`, the three tables, `summary_bcf_epass_6.12.txt`) byte for
  byte, and the per-program CSVs that are not staged. The guest scripts (`run-bcf.sh`), `fetch.sh` and `stage-objects.sh` were not
  run for this tree.
* The 742 not-loadable programs are Cilium tail-call objects (program type unspecified) and are not an effect of the
  kernel; 64 further Cilium `cgroup_sock` programs load on 6.12 but not on the 7.2.8 run, because that run's guest was
  built without cgroup BPF (inferred, not checked).
* The ePass-on-BCF numbers are from the merged experiment tree (a run on the tree that combines all optional passes gave
  the same verdicts for all 10,358 programs and the same accepted-set result, 6,862 / 0 / 0); a re-measurement on the
  repository's current tree is a separate step. The option names after `--gopt` and `--popt` follow the experiment's hook and have to be checked against
  `$EPASS_LIBBPF_SRC`.
