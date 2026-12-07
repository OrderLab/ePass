# prevail: a second verifier on the same programs

PREVAIL (the abstract-interpretation verifier used by eBPF for Windows) joins states at merge points where Linux enumerates paths. This directory
runs PREVAIL on the programs that Linux accepts and on small synthetic programs, to see where the two acceptance sets differ. **PREVAIL is third-party
and is not in this tree**: `fetch-build.sh` fetches it at a pinned commit and builds it. Programs are analysed by PREVAIL's model of the kernel; nothing
is loaded into a kernel.

Linux side: the 2,949-program set was accepted by **Linux 7.2.8** (reference build, clang 21 `-O2 -mcpu=v4`); the Linux column of the synthetic table was
measured on 7.2.8, and the 6.12.120 verdicts for the same programs were added from `hints/`. The first three rows of that table (24 diamonds, global callee
that needs the caller's range, plain counted loop) have the same verdict on 6.12; the call-chain rows differ because 6.12 allows only 8 call frames.

## Contents

| path | content |
|---|---|
| `fetch-build.sh` | clone PREVAIL at the pinned commit with the two submodules the CLI needs, fetch Boost headers (sha256 checked), build the CLI (not run in preparing this tree) |
| `build-pvcheck.sh`, `harness/pvcheck.cpp` | our driver over `libprevail`: reports the program type PREVAIL assigns, normalises libbpf section aliases that PREVAIL's table does not know (`--normalise`), enables the packet/`callx` groups the Linux platform table supports (`--all-groups`), reports every failing assertion with its pre-state, and runs a path-sensitivity probe (`--probe`, below). The `--deferred-check` mode needs a header derived from PREVAIL source and is not in this tree |
| `scripts/` | `enum_progs.py` (list the programs of each object), `run_prevail.py` (stock CLI on every program), `run_pvcheck.py` (driver on every program), `classify.py` (mechanical classification of the rejections), `summarize.py` (tables), `reverse_table.py` (synthetic programs), `add_linux612_column.py`, `helper_hist.py`, `show.py`, `patch_insn.py`, `rq_patch_all.py` (in-place instruction edits of an ELF object) |
| `rewrites/` | `run_all.sh` and `l1_head.bpf.c`: the hand rewrites (verdicts in `results/rewrites.md`) |
| `inputs/` | `known_good_7.2.8.txt` (the 2,949 `object/program` names accepted by 7.2.8), `program_types.csv` (corpus and libbpf program type of each) |
| `results/tables.txt` | funnel, reasons a program could not be analysed, rejections by class and mechanism, per corpus, probe self-check |
| `results/classification.csv` | one row per program: stock-CLI and normalised verdicts, class, mechanism, first error (the failing instruction text is dropped) |
| `results/reverse_table.txt` | Linux 7.2.8 / PREVAIL stock / PREVAIL with raised limits / Linux 6.12 verdicts for the synthetic programs |
| `results/rewrites.md` | the hand rewrites and their PREVAIL verdicts |
| `third-party.tsv` | PREVAIL, its submodules, Boost, GSL: URL, commit, licence |

## Running

```
. eval/env.sh
eval/prevail/fetch-build.sh                      # PREVAIL CLI -> $EVAL_PREVAIL
eval/prevail/build-pvcheck.sh                    # driver -> $EVAL_PVCHECK
export PREVAIL_OBJS=${PREVAIL_OBJS:-$EVAL_OBJS/ref} PREVAIL_RESULTS=${PREVAIL_RESULTS:-$EVAL_WORK/prevail/results}; mkdir -p "$PREVAIL_RESULTS/raw"
# objects: the reference build of the corpus that Linux 7.2.8 accepts, in $PREVAIL_OBJS
python3 -I eval/prevail/scripts/enum_progs.py "$PREVAIL_OBJS" eval/prevail/inputs/known_good_7.2.8.txt "$PREVAIL_RESULTS/enum_ref.csv"
python3 -I eval/prevail/scripts/run_prevail.py "$PREVAIL_OBJS" "$PREVAIL_RESULTS/enum_ref.csv" "$PREVAIL_RESULTS/raw/ref.jsonl" 60
python3 -I eval/prevail/scripts/run_pvcheck.py  "$PREVAIL_OBJS" "$PREVAIL_RESULTS/enum_ref.csv" "$PREVAIL_RESULTS/raw/ref.pv_fair.jsonl" 60 --normalise --all-groups
# ... then the failing subset with --probe, and the other raw runs summarize.py reads (ref.pv_raw, ref.pv_fair_probe), then:
python3 -I eval/prevail/scripts/helper_hist.py; python3 -I eval/prevail/scripts/classify.py; python3 -I eval/prevail/scripts/summarize.py
# synthetic programs (objects from `make -C eval/hints`)
python3 -I eval/prevail/scripts/reverse_table.py && python3 -I eval/prevail/scripts/add_linux612_column.py "$PREVAIL_RESULTS/reverse_table.txt"
eval/prevail/rewrites/run_all.sh
```

`PREVAIL_WORK` (default `$EVAL_WORK/prevail`) holds the build, the dependencies and the raw runs (about 400 MB with the build tree; the raw runs
are 16 MB); `PREVAIL_RESULTS` (default `$PREVAIL_WORK/results`) is where the scripts write and read. The full run is one PREVAIL process per
program with a 60 s timeout; the slowest program took 9.2 s and none timed out; four threads were used. The exact order of the intermediate
runs (restricting the failing subset for the probe) is in the headers of `run_pvcheck.py` and `classify.py`.

## What was measured

* **Funnel** (`results/tables.txt`, table 1), on the 2,949 programs Linux 7.2.8 accepts (2,488 kernel selftests, 461 application programs):
  with PREVAIL's own section table the stock CLI could not analyse 365, passed 1,634 and failed 950. With libbpf section aliases normalised and the packet
  and `callx` groups enabled ("fair configuration"): 367 not analysable, **1,667 pass (64.6% of analysed 2,582), 915 fail**; applications alone 362 of 458 pass (79.0%).
* **Why programs could not be analysed** (table 2): unresolved extern (kfunc/ksym) 53, callback-taking helpers 71, `may_goto` 32, unsupported helpers 115,
  arena `addr_space_cast` 21, load-acquire/store-release 13, tail call with a large caller stack 16, and a few others.
* **Classification of the 915 rejections** (table 3, mechanical rules in `classify.py`: first PREVAIL error, failing instruction, register type in
  PREVAIL's pre-state, program type, probe result): platform 665, "platform?" 98, policy 72, domain 41, precision (merge-induced) 39.
  Precision plus domain is **80 of 2,582 analysed programs (3.1%)**, 22 of 458 applications (4.8%); "domain" mixes real domain gaps with Linux-specific
  cases, so 80 is an upper bound on precision loss. Mechanisms (table 4): loops whose exit test LLVM writes as equality or whose loop it rotates
  (widening has no thresholds), pointers that stride next to their counter, merged pointer provenance, correlation of two variables lost at a join.
* **Path-sensitivity probe** (`pvcheck --probe`, table 7): PREVAIL's own transfer functions re-run with another merge policy (merge at every join, no merging, merge at one join);
  the all-joined run reproduces PREVAIL's failing-label set on 776 of 776 acyclic rejected programs. Path enumeration accepts 29 of the 915 (18 acyclic, 11 cyclic),
  rejects 873, and runs out of budget on 13.
* **Synthetic programs** (`results/reverse_table.txt`): Linux and PREVAIL accept different programs.

| Program (hints/progs) | Linux 7.2.8 | PREVAIL | Linux 6.12.120 |
|---|---|---|---|
| 24 diamonds whose merged value indexes an array (`p1x_17`..`p1x_24`) | rejected at 1,000,001 instructions | accepted in about 5 ms | same |
| global callee that needs the caller's range (`p2_idx_global`) | rejected ("R2 unbounded memory access") | accepted | same |
| plain counted loop writing `arr[i]` (`l1_N`) | accepted up to N = 150,000 | rejected for every N (equality exit test, rotated loop) | same as 7.2.8 |
| chain of global calls (`p2n_g_1`) | 204 instructions | default limits (8 frames, 256 inlined calls) reject it; with `--max-call-stack-frames 16 --max-inlined-calls 1000000` accepted in 5.5 s, peak memory about 2.9 GB | rejected by the 8-frame limit |

  After a one-byte or two-instruction rewrite (`results/rewrites.md`) PREVAIL accepts all `l1_N` including N = 1,000,000.

## Caveats

* PREVAIL's Linux platform is a model, not Linux: no `PTR_TO_BTF_ID`, a kfunc table of about a dozen names, no dynptr, kptr, callbacks, `may_goto`, arena or load-acquire.
  84% of the corpus (2,488 of 2,949) is kernel selftests written to exercise exactly those features; the application programs are the fairer sample.
* Linux's acceptance was in privileged mode (pointer leaks and uninitialised stack reads allowed); PREVAIL's safety policy is stricter (the "policy" class, 72).
* The stock CLI mis-types 810 programs (its section table lacks libbpf names); the "fair" numbers normalise them, which is more favourable to PREVAIL than the shipped CLI.
* PREVAIL is a moving target (commit pinned in `third-party.tsv`, project version 0.2.6). Options not tried: `--strict`, other stack sizes. One run per program.
* The classification is rule-based; about 25 programs were read in detail; 13 cyclic programs hit the probe budget and are undecided. The probe is a re-implementation
  of the merge policy around PREVAIL's own transformers (validated by the self-check above), not a different verifier; pruning is subsumption only.
* The rewrites were not re-verified by Linux. The reduced C cases for rewrites A (reduced), B and D were derived from corpus programs and are not in this tree; their verdicts are in `results/rewrites.md`.
* The 2.9 GB peak memory of the deep-chain row is a single observation that is not recorded in a result file.
* The raw per-program runs (16 MB of JSON lines), the enumeration CSVs and the bytecode excerpts of the hand-analysed cases are not committed; `classification.csv` and `tables.txt` are
  the committed outputs. `summarize.py` and `classify.py` need the raw runs to be regenerated first.
* The object set must be the one built from the Linux 7.2.8 selftests and tools (the 2,949 programs); a build from other kernel sources gives a different set.
