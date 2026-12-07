# cost/: verification cost as an optimisation target

The verifier reports how much work a load took (`processed N insns`, limit 1,000,000), and a load takes milliseconds. This directory
holds the experiments that treat that number as a cost to be searched over, and the experiments that show why it needs searching:
the same bytecode costs different amounts on different kernels.

| directory | what it measures |
|---|---|
| `search/` | the search driver (`$EPASS_TUNE`: `forget` and `flip` candidates, kernel verifier as oracle) on Linux 6.12.120: the 100 most expensive BCF programs, the 100 most expensive reference programs, the complexity rejections of the compiler matrix, the `complex` programs of the original evaluation |
| `across-kernels/` | the cost of identical objects on 6.6.163, 6.12.120, 6.18.66 and 7.2.8, the programs that cross the limit between kernels, and the experiments that pin the change between 6.12 and 6.18 to a kernel release and a commit; the search driver on 6.18 |
| `tracexec/` | the `tracexec` case study: three public "too large" incidents reproduced on 6.6 and 6.12, repaired by the search with no source change, behaviour compared with the original |
| `lib/` | helpers shared by the three: the guest-side loader driver, ELF reader, log parsers, building and booting extra kernels |
| `third-party.tsv`, `fetch.sh` | what is downloaded (kernel tarballs, the `tracexec` repository, libbpf headers) with checksums and licences |

Each subdirectory has its own README with the commands. Result tables sit next to the scripts that make them (`results/`).

## What you need

* The main guests and kernels from `kernels/` (6.6.163, 6.12.120, 6.18.66 and a 7.2.8 guest). Loads happen inside guests only, never on the host.
  Extra kernels that `kernels/` does not provide (6.6.63, 6.6.66, 6.6.70, 6.14.11, 6.15.11, 6.17.13, two patched 6.14.11) are fetched by `fetch.sh`,
  built with `lib/build-extra-kernel.sh` and booted with `lib/vm-extra.sh` on the overlay of an existing guest. Add the ports to `env.sh`
  or `env.local.sh` for the guests you use (the standard names are `g66`, `g612a..d`, `g618`, `g728`; `tracexec/` also names `g66b`, `g6666`).
* Object sets from `corpus/`: the compiler matrix object trees (`$EVAL_OBJS/<configuration>/`, with `ref` the reference build), the BCF objects
  (`$EVAL_BCF_OBJS`, default `$EVAL_OBJS/bcf`), and the rejection and known-good tables of the compiler matrix.
* Tools, all through `env.sh`: `$EVAL_VERISTAT` (stock static veristat, the verdict source), `$EPASS_TUNE` (search driver), `$EPASS_TOOL`,
  `$EPASS_LIB`, `$EVAL_BPFTOOL`, and for `tracexec/` the repository's libbpf with the ePass hook (`$EPASS_LIBBPF_A`, `$EPASS_LIBBPF_INC`).
* Variables used only here (defaults in the scripts): `EVAL_COST_WORK` (raw output, default `$EVAL_RAW/cost`), `EVAL_COST_SETS` (object sets for
  `across-kernels/`, default `$EVAL_OBJS/cost-sets`), `EVAL_COST_OBJS` (objects of the search sets, default `$EVAL_OBJS/cost`), `EVAL_COST_INPUTS`
  (tables from `corpus/` that `search/scripts/make-sets.py` reads), `EVAL_EPASS_GOPT` (an extra gopt for the tracexec runs; empty: the repository has no lifter option, see below).
* Rough cost: the search batches are about 20 to 25 minutes each on a shared guest (three batches plus entry-function runs); loading one object set on one
  kernel takes about 15 minutes for all five sets; the tracexec searches are about 80 loads and 20 to 90 seconds per program (180 searches over three kernels).
  The extra kernel trees and builds are the bulk of the disk use.

## Caveats that apply to numbers in this directory

* **Which tool measured what.** The numbers in `search/`, `tracexec/` and the `tracexec` part of `across-kernels/` (`results/tuner_618.md`, section A) were re-measured with the repository's own `epass-tune` and hook loader (commit `66da5e9`, the options `-p -b -s --dump --ref-obj --diff --no-forget --flips --no-loops`
  of the scripts). Earlier numbers came from an experiment tree (the "merged tree", `../TABLES.md`); where the two differ the READMEs say so. Not re-measured with the repository's tools: `across-kernels/` except that section, the 6.6.63 and 6.6.70 columns of `tracexec/results/table_repro.md`
  (the stock loads of the other three kernels were repeated and are identical), `tracexec/results/other_programs_backport_check.md`, and the replay and map-content checks of `test_cls_redirect`.
* **`tracexec` and the lifter option.** The first measurement of the case study used a lifter option (`trustframe`) that trusts each function's own frame extent; the repository replaces it by an analysis of how far each function reaches below its pointer arguments (release builds compile 150 of 150 with it).
  The case study was repeated on the repository's code with no lifter option: the same 35 of 35 rejected cells are repaired, 179 of the 180 searches end at the same program, and the one that differs is described in `tracexec/README.md`. `tracexec/results/trustframe_check.md` records the earlier check of the option against the verifier's stack depth (280 of 288 functions equal, none under-estimated) and cannot be repeated.
  The scripts pass nothing by default; `GOPT_ARGS` / `EVAL_EPASS_GOPT` add a gopt.
* **BCF rows are one function built many ways.** The 100 most expensive accepted BCF programs are 32 distinct bytecodes: 98 rows are `calico_tc_skb_new_flow_entrypoint` (Calico) built
  with different clang versions and flags, 2 are `cil_to_netdev` (Cilium). Results are per distinct bytecode.
* **Timing.** Instruction counts and verdicts are deterministic with one observed exception: a baseline load of a 797,000-instruction `tracexec` program on 6.6.163 reported 796,387 once and 797,258 in four other runs of the same input.
  Nanosecond timings were taken on shared hosts and guests (20 to 30 % spread). The BCF `forget` search was run twice with identical instruction counts: with other searches running on the guest the run-time ratio of tuned to baseline had median 1.003 (0.962 to 1.109), with the guest otherwise idle 1.000 (0.987 to 1.021);
  the tables use the idle run. The flip and combined batches were measured while other searches ran on the guest.
* **Differential tests cover what their inputs reach.** "No mismatch" means no mismatch on the generated inputs (42 fixed packets per program); tracing programs cannot be test-run.
* **7.2.8.** The 7.2.8 column was measured on the project's kernel tree with the ePass hook off. A diff of its verifier sources against upstream 7.2.8 showed four small additions
  (an include, an unused helper, a blank line, a call that runs after verification). It was not re-measured on a vanilla 7.2.8 build.
* **What is not included.** Raw per-program loader output, verifier logs (level 2 logs are hundreds of MB), event dumps of the behaviour runs (hundreds of MB), the per-program search
  traces, kernel patches to repository code, and the event-dump loader of the tracexec study (`ytrun.c`, its structure layouts mirror `tracexec`'s `interface.h`; see `tracexec/README.md`).
  The per-directory READMEs list what each regeneration script reads.
