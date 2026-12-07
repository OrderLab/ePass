# Compiler matrix: false rejections induced by the compiler

**What it measures.** Take the programs that the kernel verifier accepts when they are built with the reference toolchain
(clang-21 -O2 -mcpu=v4). Rebuild the *same source* with 15 other compiler configurations (other optimisation levels, instruction-set
levels, clang versions, GCC's BPF back end) and load the new objects. A program of the known-good set that is rejected after the
rebuild is a rejection of a program that is meant to be identical in meaning, with the reference build as proof that it is valid.
Every verdict comes from the stock verifier of the kernel under test, read through the unmodified `veristat` (libbpf 1.8).

The matrix was run on Linux 6.12.120 (the evaluation kernel; all of `results/`) and, as counts only, on 6.6.163 (`results-6.6/`).
A comparison with an earlier run on 7.2.8 is in `results/vs_7.2.8.md` and the tables next to it.

## Headline numbers (6.12.120, `results/`)

| | value | file |
|---|---|---|
| sources | 956 (selftests 729, bcc 58, sched_ext 48, repository test programs 39 + 34, xdp-tutorial 22, libbpf-bootstrap 15, xdp-tools 11); the reference build compiles 937 | `results/manifest.csv`, `results/corpus_stats.txt` |
| known-good programs (accepted by 6.12.120 with the reference build) | 2,645 in 690 objects | `results/known_good.txt` |
| verifier rejections of known-good programs, 15 configurations | 1,171 rejections, in 754 distinct programs | `results/table_matrix.md`, `results/genuine_stats.txt` |
| **genuine** false rejections | 659 instances = **317 distinct programs** (181 objects) | `results/genuine_stats.txt`, `results/rejected.csv` |
| genuine, outside -O0 | 479 instances = **201 distinct programs** | `results/genuine_stats.txt` |
| per-configuration table | rejected and genuine per configuration | `results/table_matrix.md` |
| root causes | clusters K01 to K24, K99 with instances and programs | `results/cluster_summary.md`, `results/clusters.md`, `results/rootcause_table.txt` |
| 6.12 against 7.2.8, programs known-good in both runs (2,103) | 703 rejections in both, 51 only on 6.12, 22 only on 7.2.8 | `results/vs_7.2.8_by_config.md`, `results/vs_7.2.8.md` |
| 6.6.163 | 2,051 known-good programs; 245 genuine distinct programs (151 outside -O0), -O0 row from the `callx` header artefact excluded | `results-6.6/` |

Two caveats that belong to the headline. -O0 is not a configuration anyone ships and dominates the raw counts; the number to quote is the
one outside -O0. The 7.2.8 figures (680 rejected programs, 237 genuine, 129 outside -O0) come from the earlier run and are not
re-measured here.

## The 16 configurations

All share the corpus flags of their suite (`scripts/mk_manifest.py`); only the compiler, `-O` level and `-mcpu` change
(`scripts/configs.py`). clang-17 has no `-mcpu=v4`, so it uses v3. Toolchain versions are in `third-party.tsv`.

| name | compiler | opt | mcpu | sources compiled (of 956) |
|---|---|---|---|---|
| `ref` | clang-21 | -O2 | v4 | 937 |
| `c21-O0` | clang-21 | -O0 | v4 | 833 |
| `c21-O1` | clang-21 | -O1 | v4 | 937 |
| `c21-O3` | clang-21 | -O3 | v4 | 937 |
| `c21-Os` | clang-21 | -Os | v4 | 937 |
| `c21-Oz` | clang-21 | -Oz | v4 | 936 |
| `c21-v1` | clang-21 | -O2 | v1 | 906 |
| `c21-v2` | clang-21 | -O2 | v2 | 906 |
| `c21-v3` | clang-21 | -O2 | v3 | 937 |
| `c17-O2` | clang-17 | -O2 | v3 | 937 |
| `c18-O2` | clang-18 | -O2 | v4 | 941 |
| `c19-O2` | clang-19 | -O2 | v4 | 937 |
| `c20-O2` | clang-20 | -O2 | v4 | 937 |
| `gcc-O2` | bpf-gcc (GCC 16) | -O2 | v4 | 881 |
| `gcc-O1` | bpf-gcc (GCC 16) | -O1 | v4 | 881 |
| `gcc-Os` | bpf-gcc (GCC 16) | -Os | v4 | 881 |

The 6.6 run adds `c21-O0h`: -O0 with the `const` helper declarations of the 6.12 tree's `bpf_helper_defs.h`. The 6.6 tree's own libbpf
headers declare helper pointers without `const`, so clang -O0 emits `callx` for every helper call (cluster K25: 814 of the 970 rejections
of `c21-O0` on 6.6, `unknown opcode 8d`). K25 is a header artefact, is excluded from the 6.6 counts, and `c21-O0h` is the comparable -O0 row.

## Verdict classes, `changed`, and what "genuine" means

Per (configuration, object, program), `status` is one of `ok`; `reject` (the kernel produced a verifier log and an error); `loaderr` (libbpf
failed before or while loading, e.g. map creation: no verifier verdict); `objerr` (libbpf cannot open the object); `compile_fail` (no object);
`missing` (object built but the program is absent). Only `reject` is a verifier verdict. A program is `changed` when its entry function or
a shared `.text` subprogram differs bytewise from the reference build (hashes in `funcs.csv`); a rejected program is never unchanged.

**Genuine** = a `reject` whose cluster is not one of K01 (at -O0 clang leaves CO-RE field offsets as loads from a constant address:
invalid code, 354 programs), K02 (type information the kernel refuses, 111), K15 (arena atomics with compilers that cannot emit the
required address-space casts, 7) and K17 (loader errors). These are cases where the rebuilt object is not the same program or the
compiler lacks a feature, so the verifier is right. In the 6.6 run K25 is excluded as well.

## Directory contents

```
README.md           this file
matrix.sh           the steps of one run, in order (tools, sources, includes, manifest, build, hash, ref, verify, tables)
fetch.sh            clone the pinned third-party sources into $EVAL_THIRD_PARTY and check every source against the manifest
third-party.tsv     what is third-party, with URL, commit or version, sha256 where known, licence
build-tools.sh      build libbpf 1.8, the stock veristat (and optionally bpftool) from the vanilla 7.2.8 tree
make-includes.sh    assemble vmlinux.h and the libbpf headers of the run's kernel
scripts/            the pipeline (see below)
results/            6.12.120 tables and lists (the reference output)
results-6.6/        6.6.163 counts (manifest, known-good list, rejected list, tables)
```

`scripts/` (Python is always run as `python3 -I -B` (isolated, no bytecode cache); scripts import their siblings through an explicit `sys.path` entry, which works under `-I`):

| script | purpose |
|---|---|
| `configs.py` | the 16 configurations, compile command lines, and every path (read from `env.sh`; `MATRIX_RUN` selects 6.12 or 6.6) |
| `mk_manifest.py` | writes the sources manifest: id, corpus, source (with placeholders), sha256, flags, licence |
| `verify_sources.py` | checks the sources found on this machine against the sha256 in the committed manifest |
| `build.py` | compiles every manifest entry under the given configurations (`--configs`, `--only`, `--jobs`) |
| `hash_objs.py`, `elfprogs.py` | per-function bytecode hashes of all objects (`funcs.csv`); a minimal ELF reader |
| `guest/vrun.py` | guest-side driver: runs veristat over a directory of objects in chunks, retries crashing objects one by one, re-runs failing programs verbosely to keep the last lines of their verifier logs |
| `run_guest.sh`, `run_matrix_stock.sh` | ship objects to a guest, run `vrun.py` detached, fetch the raw output |
| `known_good.py` | known-good list from the unfiltered reference run |
| `parse_runs.py` | parses veristat output and verifier logs into per-program records |
| `analyze.py` | `matrix.csv` (one row per known-good program and configuration) and `matrix_summary.csv` |
| `rootcause.py` | assigns every rejection to a cluster (K01 to K25, K99) by rules on the message and on the logged instruction trail |
| `write_lists.py` | `rejected.csv` (rejections with `cluster` and `genuine`) and the per-configuration filter lists |
| `make_tables.py`, `corpus_stats.py`, `wide.py`, `genuine_stats.py` | per-configuration table, corpus counts, one-row-per-program view, headline counts |
| `cluster_stats.py`, `headline_table.py`, `compare_728.py`, `ref728.py`, `compare_known_good.py` | comparison with an earlier run on 7.2.8 (need `MATRIX_REF728_RESULTS`) |
| `headline66.py` | the 6.6 table next to the 6.12 table |
| `show.py`, `ex.py`, `fam.py` | inspection helpers: verifier-log tail and disassembly of one rejected program, or of a family of rejections |
| `rebuild_tables.sh` | all derived tables of a run from its raw data |

## How to run

Everything large goes below `$EVAL_WORK` (see `env.sh`); the committed `results/` files are the reference output and are not overwritten.
A guest with the kernel under test must be up (`kernels/vm.sh up g612a`; `g66` for the 6.6 run). Each step prints what it did.

```
. eval/env.sh
cd eval/corpus/matrix
./matrix.sh tools                  # libbpf 1.8 + stock veristat from the 7.2.8 tree (needs the kernels/ sources fetched)
./matrix.sh sources                # clone bcc, libbpf-bootstrap, scx, xdp-tools, xdp-tutorial at the pinned commits; verify the manifest
./matrix.sh includes               # vmlinux.h and libbpf headers of the kernel under test
./matrix.sh manifest               # copy the committed manifest (or: ./matrix.sh regen-manifest)
./matrix.sh build                  # compile all configurations (JOBS=6 by default)
./matrix.sh hash                   # per-function hashes
./matrix.sh ref                    # unfiltered reference run in the guest, then the known-good list
./matrix.sh verify                 # every other configuration, known-good programs only
./matrix.sh tables                 # analysis; tables land in $EVAL_RAW/matrix/6.12/results/
MATRIX_RUN=6.6 ./matrix.sh ...     # the same for 6.6.163 (guest g66)
```

The comparison with 7.2.8 needs the results directory of a run made with the same pipeline on a 7.2.8 kernel; point
`MATRIX_REF728_RESULTS` at it (`matrix.csv`, `rootcause.csv`, `funcs.csv`, `manifest.csv`, `compile_ref.csv`, `matrix_summary.csv`,
`known_good.txt`, `raw/ref.stock.all.csv`). That run's inputs are not part of this tree; `results/vs_7.2.8*` hold its output.

Time, measured on a 16-core host with a 6-vCPU guest: compiling one configuration takes 21 to 75 s (6 jobs; gcc and `-mcpu=v1/v2` the
slowest), the 15 configurations about 8 minutes in all; the unfiltered reference run in the guest under 2 minutes; verifying one configuration 15 to
40 s, the 15 about 7 minutes; the analysis scripts finish in seconds (all measured in the original runs). Building the tools and fetching the sources was not timed.

## What was checked when this directory was staged

The pipeline was re-run offline against the data of the original runs (no guest, nothing loaded). `mk_manifest.py` regenerates both
manifests (956 and 829 sources) identically to the originals, and `verify_sources.py` finds every source at its recorded sha256. `known_good.py`,
`rebuild_tables.sh` (hence `analyze.py`, `rootcause.py`, `wide.py`, `write_lists.py`, `make_tables.py`, `corpus_stats.py` and, for 6.12, the
comparison scripts) and `make-includes.sh` were run for both kernels: the known-good lists, `matrix.csv`, `rootcause.csv`, `rejected.csv`
and the tables are byte-identical to the originals, apart from the renamed cluster label of K25, neutral column and row labels in the
7.2.8 comparison tables, and one extra row (`c21-O0h`) in the 6.6 compile counts. `build.py` was run on a handful of sources under
three configurations and gave the same per-function bytecode as the original objects (11 objects). `run_guest.sh`, `run_matrix_stock.sh`,
`matrix.sh`, `build-tools.sh`, `fetch.sh` and `guest/vrun.py` were only syntax-checked, not run.

## Caveats

* Verdicts are load-only (no attach, no test run), from one run per configuration; re-runs of four configurations on 6.12 and two on 6.6 gave identical verdicts.
* Cluster assignment is rule-based; only the worked examples in `results/clusters.md` were inspected by hand. The cause given for K20 is a hypothesis.
* Katran, Tetragon and Cilium sources are not part of the corpus. 19 sources do not compile with the reference toolchain (17 scx, 2 needing 32-bit stubs).
* On 6.12, 410 of the 1,171 rejections are in programs that the earlier 7.2.8 run could not load at all: the growth of the rejection count against that run is mostly a better-configured guest, not the kernel.
* The 6.6 numbers are counts; there is no root-cause write-up for 6.6.
