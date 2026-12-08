# eval: evaluation of ePass

Scripts, our own test sources, manifests and small result tables of the ePass evaluation. Everything is measured on **vanilla Linux
6.12.120** unless a table says otherwise; 6.6.163, 6.18.66 and 7.2.8 (and Debian/Ubuntu distribution kernels from 5.4 to 6.8 in `portability/`)
appear as extra columns where a table compares kernels. ePass is a compiler framework: it lifts eBPF bytecode to an SSA IR, runs passes
(repairs for verifier false rejections, reduction of verification cost, lowering for older kernels) and emits bytecode that the kernel
verifier re-verifies. The evaluation asks what that buys on real programs and real kernels.

**What is not here.** Third-party code and data: kernel sources and selftests, bcc, libbpf-bootstrap, xdp-tools, sched_ext, the BCF and BPFix
datasets, tracexec, PREVAIL, bpftool/libbpf/veristat, distribution images, and every compiled object, kernel build and raw verifier log.
Each is listed in a `third-party.tsv` with URL, commit or tag, sha256 where known and licence ([`THIRD-PARTY.md`](THIRD-PARTY.md) indexes them),
and a `fetch.sh` fetches it. The repository's own sources (`core-rs/`, `test/`) are used in place.

## Layout

| directory | what it reproduces | needs |
|---|---|---|
| [`kernels/`](kernels/README.md) | how the stock kernels are fetched, verified, configured and built; guest scripts (`vm.sh`, `gssh`, `gscp`); smoke test | KVM host, clang 21 |
| [`corpus/matrix/`](corpus/matrix/README.md) | the compiler matrix: 956 sources x 16 compiler configurations, known-good lists, rejection tables and clusters | `kernels/`, a guest per kernel |
| [`corpus/version-induced/`](corpus/version-induced/README.md) | programs a newer verifier accepts and 6.12/6.6 reject on identical bytecode, with the upstream change that explains each | matrix, a 7.2.8 guest |
| [`corpus/bpfix/`](corpus/bpfix/README.md) | BPFix cases (negative control: real bugs) and the original evaluation programs | guests |
| [`corpus/bcf/`](corpus/bcf/README.md) | the BCF dataset: fetch and load scripts, verdicts on 6.12 | guest |
| [`repair/`](repair/README.md) | repair classes 1 to 3 on the matrix, the log-driven loop, certified guards and their controls, linkage flipping, landed-core table | the corpora, `$EPASS_LOAD`, `$EPASS_TOOL`, guests |
| [`cost/`](cost/README.md) | verification-cost search, cost of identical objects across kernels and its cause, the `tracexec` case study | `$EPASS_TUNE`, guests on 6.6, 6.12, 6.18, 7.2 |
| [`portability/`](portability/README.md) | one modern object on kernels 5.4 to 6.12, two lowerings, kernel-level check of both | six distribution guests |
| [`datastructures/`](datastructures/README.md) | one list/tree/hash source on several heap backends (arena, map heap, checked heap, kernel module, native structures) | 6.12 guest, kernel build tree for the module |
| [`hints/`](hints/README.md) | the 6.12 kernel patch for advice-only verifier hints, its soundness tests, and what the stock verifier does without it | kernel build, VMs |
| [`hints-real/`](hints-real/README.md) | verifier hints for real programs: found by `epass-tune --records`, carried in the object's `.epass.hints` section, sent by ePass-libbpf, checked by `linux-6.12-epass` | the `cost/` objects, `$EPASS_TUNE`, the `linux-6.12-epass` kernel, VMs, a 6.12 guest |
| [`prevail/`](prevail/README.md) | PREVAIL (a second verifier) against Linux on the same programs | C++ toolchain, PREVAIL fetched |
| [`TABLES.md`](TABLES.md) | every table and headline number: script, result file, caveat | |
| [`env.sh`](env.sh) | the one place where paths, guest ports and tool locations are set | |

Result tables live next to the scripts that make them, in `results/` of each directory.

## Setup

```sh
# local overrides go in eval/env.local.sh (ignored by git)
. eval/env.sh                              # every script sources it; nothing is hard-coded
kernels/fetch-kernels.sh                   # 6.12.120 and 6.6.163, signatures and sha256 checked
kernels/scripts/kcfg.sh 6.12 && kernels/scripts/kbuild.sh 6.12       # then 6.6 (and 6.18 for cost/)
corpus/matrix/matrix.sh tools              # libbpf 1.8, the stock veristat, bpftool (from the vanilla 7.2.8 tree)
(cd "$EPASS_REPO/core-rs" && cargo build --release)                   # the ePass tools named in env.sh
kernels/vm.sh keygen && kernels/vm.sh image && kernels/vm.sh up g612a # a 6.12.120 guest
kernels/guest-smoke.sh g612a               # smoke test: load and run one program per type
```

Then follow the README of the directory you want to reproduce. Dependencies run top to bottom of the layout table: the matrix produces
the known-good list and the rejection tables that `repair/`, `cost/` and `prevail/` read.

**Host.** x86-64 Linux with KVM and QEMU, 16 cores and 60 GB of memory were what the runs used (two kernel builds and two guests ran at
once; `JOBS`, `CPUS` and `MEMORY` can be lowered). Disk is dominated by kernel trees (1.5 to 1.7 GB of sources and 3.2 to 3.5 GB of build per
version), the compiled corpora, guest overlays and the distribution images; plan for several tens of GB (an estimate: the directories these
files were staged from were several times larger because they also held earlier runs). Guests run only under QEMU user-mode networking on 127.0.0.1.
No BPF program is ever loaded on the host: loads happen in guests, and compile-only steps load nothing.

## Versions

| component | version |
|---|---|
| evaluation kernel | Linux 6.12.120 (stock; clang 21.1.8 `LLVM=1`, pahole 1.31, `kernels/config/6.12.config`) |
| other kernels | 6.6.163, 6.18.66, 7.2.8 (newer verifier, source of libbpf/veristat/bpftool); 6.6.66/6.6.63/6.6.70, 6.14.11, 6.15.11, 6.17.13 for `cost/` only |
| distribution kernels | Ubuntu 20.04/22.04/24.04 (5.4, 5.15, 6.8) and Debian 11/12/13 (5.10, 6.1, 6.12.118) cloud images, `portability/third-party.tsv` |
| guest base image | Ubuntu 24.04 minimal cloud image, sha256 pinned in `kernels/vm.sh` |
| verdict loader | unmodified `veristat` with libbpf 1.8, statically linked, from the 7.2.8 tree; bpftool 7.6.0 |
| compilers | clang 17, 18, 19, 20, 21 (21.1.8 is the reference), GCC's BPF back end (GCC 16) |
| libbpf for the ePass loaders | the repository's `third-party/ePass-libbpf` (libbpf 1.6 with the ePass hook) |

## How long things take

Measured when the runs were made (16-core host, guests of 3 to 6 vCPUs): a kernel build 70 to 170 s; compiling one matrix configuration
21 to 75 s (all 15 about 8 minutes) and verifying all configurations in a guest about 7 minutes; the BCF verdicts and repair passes about 12 minutes;
a search batch 20 to 25 minutes; six portability kernels about 45 minutes; the data-structure rounds about 25 s of guest time each, ten rounds
spaced several minutes apart. The hints and repair directories give their own figures, some of them rough ("timings were not recorded
precisely"). Where a README says "not timed", it was not.

## Checks that come with the tree

`check-syntax.sh [dir...]` runs `bash -n` on every shell script and `python3 -I` byte-compilation (into a temporary directory) on every
Python file; it loads nothing. All scripts were checked this way. Python scripts are run as `python3 -I`: they read paths from the
environment (set by `env.sh`) and do not import each other except where a README says how.

How far each directory was exercised when it was staged is in its README ("what was checked"): the table scripts were re-run on the
original raw data and reproduce the committed tables; the guest-side scripts were mostly only syntax-checked.
Two end-to-end steps were run on a 6.12.120 guest after the scripts were parametrised: `kernels/guest-smoke.sh` and a stock load of twenty
reference programs through `corpus/matrix/scripts/run_guest.sh` (20 of 20 verifier successes).

## Caveats that apply everywhere

* Verdicts and instruction counts are deterministic; nanosecond timings come from shared virtual machines and drift by tens of percent between runs.
* Corpus verdicts are load-only (no attach, no test run) unless a table says that a differential test was run, and a differential test covers only what its inputs reach.
* The ePass tools are built from this repository (`core-rs/`: `epass-load`, `epass-tune`, `epasstool`, `libepass.a`; the loaders by
  `repair/tools/build-loaders.sh`); scripts call them only through `EPASS_LOAD`, `EPASS_TUNE`, `EPASS_TOOL`, `EPASS_VERISTAT`, `EPASS_VLOAD`.
* **Which code produced which number.** Some tables were measured on a tree of patches that predates the form in which the code
  entered this repository ("merged tree" in `TABLES.md`). The repository's code was measured for the tables in
  `repair/results/repository_tree.md` and `repair/results/landed_core_before_after.md`: known-good sets, BCF, the compiler-matrix
  rejections with the default pipeline and with `divmod_range`, the differential test, the `tracexec` compile counts, and (value by
  value next to the merged tree's) the repair by class, the log-driven loop, BPFix, the original programs, the version-induced corpus
  with proof transfer, the certificates and controls, the per-pass ablation, the differential test of loop outputs and `divmod_range`
  on the known-good sets. On the 1,171 compiler-matrix rejections it differs from the merged tree on three instances (245 against
  246 loads), and in how the loop classifies nine repairs (narrowing instead of guard), listed there. The portability tables and
  linkage flipping were repeated too (`portability/results/repository_tree.md`), and so were the search driver's tables and the
  `tracexec` case study, the latter without a lifter option (`cost/README.md`). Not repeated on the repository's code: the
  `may_goto` table, the 6.6 compiler-matrix counts, and the rows that a README marks as not repeated. Two options of the measured
  builds do not exist here: the lifter option `trustframe` (replaced by an analysis) and the ablation gopt `noundefzero`.
