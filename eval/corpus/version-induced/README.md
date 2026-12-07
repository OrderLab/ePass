# Version-induced rejections: programs a newer verifier accepts and an older one rejects

The question: when the **same bytecode** is accepted by a newer kernel (vanilla 7.2.8) and rejected by the evaluation kernel
(6.12.120) or by 6.6.163, and the reason is not a missing feature, the newer verifier's own later verdict says the old
rejection was a false one, and a named upstream change usually says why. This directory builds that corpus, classifies each
candidate, and ties each mechanism to the upstream commit that explains it. The corpus has ground truth that needs no
reference build; its size is small (see below).

## Method

1. **Candidates.** Every program the newer kernel accepts is loaded on the old kernel with the same unmodified veristat.
   Two sources, as in `scripts/mk_lists.py`: the reference-set configuration (all programs, including kernel selftests;
   `inputs/ref_failures_<ver>.tsv` are the lists of programs the old kernel rejects, with the first failure message), and the
   real tools (bcc, libbpf-bootstrap, xdp-tools, xdp-tutorial, scx, our own tests) under all 16 compiler configurations
   (`scripts/real_compare.py`).
   Result: 596 candidate instances for 6.12 and 808 for 6.6 (`results/cands_<ver>.tsv`).
2. **Level-2 logs** of every candidate on the old kernel and on the newer kernel (`scripts/collect-levels.sh`, loader
   `$EVAL_VLOAD`, last 60 lines of the log kept).
3. **Classification** (`scripts/classify.py`, rules on the old kernel's failing message, audited by cluster):
   * **F**, a feature the old kernel lacks (kfunc, helper, program type, attach target, opcode, CO-RE field, map type, a
     policy). Not a verifier-precision difference; never counted as one.
   * **V**, a verifier difference on the same feature set. V is split into **real programs**, **synthetic witnesses**
     (verifier selftests written in assembly, `st__verifier_*`, where an invalid instruction sits on a path the newer verifier
     proves dead) and **other C selftests**. The three are never added together.
4. **Clusters and commits** (`scripts/build_corpus.py`): each V row gets a mechanism (`C-MODRANGE` = range of division and
   remainder results, `C-NULLREG` = null check against a known-zero register, ...) and the mainline commit that makes the newer
   verifier accept it (`results/clusters_commits.tsv` holds the evidence: commit message, selftest, whether a real program
   motivated it, how presence in the old kernel's source was checked, a confidence). Commit ids, titles, dates and first releases
   are read from the mainline history (`fetch.sh`, `scripts/firstrel.sh`, `scripts/verify_research.py`).

## Results

Instances / distinct programs (a distinct program is a distinct (object hash, program name); an instance is one object of one
compiler configuration):

| kernel | candidates | F: feature missing | V: real programs | V: synthetic witnesses | V: other C selftests |
|---|---|---|---|---|---|
| 6.12.120 | 596 | 451 | **63 / 55** | 76 | 6 |
| 6.6.163 | 808 | 624 | **80 / 71** | 97 | 7 |

* The 55 real programs on 6.12 are **11 source programs** under different compilers: 8 of our own test programs, bcc
  `cpufreq` and `fsdist`, and libbpf-bootstrap `bootstrap`. At the default compiler setting only our own `mask` test is affected.
  The corpus is small; its value is that the ground truth is the newer verifier's verdict, and it supports certified guards
  (see `../../repair/`).
* Clusters on 6.12 (real programs): range of division and remainder (`44fdd581d273`, first release v7.0) 50; null check with a
  register operand (`2f4cb53eed44`, v7.1) 4; stack fill from a partly zeroed slot (`37cce22dbd51`, v6.14, inferred) 1.
  On 6.6 additionally spill/fill tracking (three v6.9 commits). Full tables: `results/table_classes.md`, `results/table_clusters.md`.
* 6.12.120 carries stable backports of eight later mainline verifier commits (listed in `table_clusters.md`), so for the
  6.6-only clusters "the fix is in v6.7..v6.12" is not always true.

## Caveats

* **No kernel was built or bisected.** "This commit makes the program pass" is an inference from the commit message, the selftest
  added with it, and the code present in the 7.2.8 tree and absent from the old tree. Clusters without evidence say
  `not identified`; the weak links are named at the end of `table_clusters.md`.
* The `sha256` columns are hashes of the objects as built for the measurements. A rebuild with another toolchain or path gives
  other hashes, so "distinct programs" has to be recomputed from the rebuilt objects (`real_compare.py` does it from
  `stage-real-objects.sh`'s hashes); instance counts do not depend on it.
* `inputs/ref_failures_<ver>.tsv` are the output of the reference-set comparison (the programs the newer kernel accepts and the
  old kernel rejects, first failure message). They are staged as fixed inputs; the one-off filter that wrote them is not among
  the scripts.
* The scripts were run on the original measurement data to check the staged tables: `build_corpus.py` reproduces every row of the corpus table
  (596 and 808 rows, 0 differences), `classes_table.py` reproduces `table_classes.md` exactly, `cluster_table.py` reproduces
  `table_clusters.md`. The guest steps (`guest-real.sh`, `collect-levels.sh`) and `fetch.sh` were not run for this tree.
* This directory stops at the corpus. Repairs of these programs and the certificates (a guard is certified dead when the newer
  verifier still accepts the program with an invalid instruction in the guard's trap block) are in `../../repair/`; the
  per-program repair columns that the experiment's own table carried are not repeated here because that table was produced by an
  earlier tree.

## Reproduce

```
. eval/env.sh
# 1. object trees: the compiler matrix built against the 7.2.8 selftests (MATRIX_RUN=7.2), see ../matrix/README.md
# 2. the real-tool objects and the verdicts on the three kernels
corpus/version-induced/scripts/stage-real-objects.sh
for g in g612a g66 g728; do corpus/version-induced/scripts/guest-real.sh $g start; done     # wait for real.log: ALLDONE
for g in g612a g66 g728; do corpus/version-induced/scripts/guest-real.sh $g fetch; done
"$EVAL_PYTHON" -I corpus/version-induced/scripts/real_compare.py                              # results/real_candidates.csv
# 3. candidate lists and the level-2 logs
"$EVAL_PYTHON" -I corpus/version-induced/scripts/mk_lists.py
corpus/version-induced/scripts/collect-levels.sh g612a 6.12 old;  corpus/version-induced/scripts/collect-levels.sh g728 6.12 oracle
corpus/version-induced/scripts/collect-levels.sh g66   6.6  old;  corpus/version-induced/scripts/collect-levels.sh g728 6.6  oracle
# 4. classify, cluster, tables
for v in 6.12 6.6; do "$EVAL_PYTHON" -I corpus/version-induced/scripts/classify.py $v; done
"$EVAL_PYTHON" -I corpus/version-induced/scripts/build_corpus.py
"$EVAL_PYTHON" -I corpus/version-induced/scripts/classes_table.py
corpus/version-induced/fetch.sh && "$EVAL_PYTHON" -I corpus/version-induced/scripts/cluster_table.py
```

Steps 2 and 3 took about ten
minutes in the original runs. `g728` is a guest running vanilla Linux 7.2.8 (`kernels/`, `EVAL_PORT_g728`); the newer kernel
is used only as a verifier, no ePass option is set.

## Files

| path | content |
|---|---|
| `scripts/stage-real-objects.sh`, `guest-real.sh`, `guest/real-loop.sh` | real-tool objects and their verdicts per kernel |
| `scripts/real_compare.py`, `mk_lists.py` | candidate selection |
| `scripts/collect-levels.sh`, `guest/collect.py` | level-2 logs in a guest |
| `scripts/classify.py`, `msgs.py` | F/V classification and failure-message extraction |
| `scripts/build_corpus.py`, `classes_table.py`, `cluster_table.py` | corpus table and the two tables |
| `scripts/firstrel.sh`, `verify_research.py`, `fetch.sh` | upstream commit metadata (third-party history, not stored) |
| `inputs/ref_failures_6.12.tsv`, `ref_failures_6.6.tsv` | reference-set programs rejected by the old kernel |
| `results/version_induced_6.12.csv`, `version_induced_6.6.csv` | the corpus: one row per candidate with class, cluster, commit |
| `results/classified_<ver>.csv`, `cands_<ver>.tsv`, `list_<ver>.txt`, `real_candidates.csv` | intermediate tables |
| `results/table_classes.md`, `table_clusters.md`, `clusters_commits.tsv` | the result tables and the commit evidence |
