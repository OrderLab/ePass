# repair: what ePass repairs, and how the repairs are checked

This directory holds the repair evaluation: the scripts, our own test sources, and the small result tables.

A program that the verifier of a given kernel rejects but that is valid (a *false rejection*) is repaired by changing its
bytecode. The evaluation keeps three classes of repair apart:

| class | what is changed | cost at run time |
|---|---|---|
| 1, zero cost | the default pipeline re-encodes the program (`stack_promote`, `edge_eq`, `ptr_bool`, `zext_args`, `frame_align`, `ctx_cse`, `ext_cse`, `undef_init`); nothing is added that executes | none |
| 2, a guard that is dead by construction | after `r = x % C` or `x / C` with a constant `C` the pass `divmod_range` bounds the result (three emitted instructions, one executed); off by default | one compare |
| 3, a guard from the verifier log | the log-driven loop (`epass-load`) reads the rejection, inserts a check where the verifier asked for one and reloads, up to 12 rounds. The check is either a *guard* (fires on no valid execution as far as the log shows) or a *narrowing* (rejects inputs the source accepted) | one compare per guarded site |

Verdicts are always those of the stock kernel (6.12.120 unless a table says 6.6.163). The control for every run is the same
loader with ePass off.

## Layout

| directory | measures | start with |
|---|---|---|
| `matrix/` | classes 1 and 2 on the compiler matrix (`corpus/matrix`): the known-good set (regressions, size, verifier work), the 1,171 verifier rejections (repairs by class, cluster and configuration), per-pass ablation, cost, what remains, the differential tests, the 6.6 counts | `matrix/README.md` |
| `loop/` | class 3: the log-driven loop, the fix that made repair directives apply in the function that owns the instruction, and the corrected counts; known limits of the loop on multi-function programs | `loop/results/directive_scope_before_after.md` |
| `certify/` | certified guards: the poisoned-variant protocol against a newer verifier, its controls, the version-induced corpus on 6.12.120 and 6.6.163, and the `may_goto` check | `certify/README.md` |
| `linkage/` | static to global and global to static subprogram linkage as a repair and as a cost knob | `linkage/README.md` |
| `tools/` | loaders and differential-test sources we wrote, `veristat-epass.patch` (the changes that make upstream `veristat` load through the repository's libbpf hook; applied to the fetched 7.2.8 source at build time), and the script that builds them | `tools/build-loaders.sh` |
| `results/` | `repository_tree.md`: the repository's code (known-good sets, BCF, the 1,171 rejections, differential test, `tracexec` compile counts); `merged_tree.md`: the merged tree against the separately measured trees; `landed_core_before_after.md`: the core before and after its defect fixes and call/callback support; `spill_fix_before_after.md`: the spill fix | |

## Numbers to quote (and their caveats)

* Class 1 on the compiler matrix, 6.12.120: **246** of 1,171 rejections (genuine: 242 of 659; outside -O0: 123 of 479), 0 regressions
  on the known-good set (2,555 of 2,569 control-accepted programs compile, 14 fall back). `matrix/results/table_repair_612.md`,
  `matrix/results/table_known_good_612.md`.
* Class 3 (corrected): the loop adds **40** instances (21 guards, 19 narrowings); distinct programs repaired by classes 1+2+3: **208**
  of 754 (genuine: 205 of 317). The earlier count was 23 (4 guards) because directives named instructions of subprograms and were
  applied in the wrong function or nowhere; 5 earlier guard repairs carried 9 guards in the wrong function and remain repairs
  without them. `loop/results/directive_scope_before_after.md`.
* Only one of the 21 class-3 guards of the compiler matrix can be certified, because 7.2.8 rejects the other 20 builds too (the
  two `test_tcp_custom_syncookie` builds are certified); 16 of the 16 that can be test-run equal the reference build on every
  input, and four programs have a guarded access that no input reaches.
* Certificates: **60 of 60** guard repairs on 6.12.120 and **64 of 64** on 6.6.163 are certified by 7.2.8, and every control is
  refused. The count was 58 of 60 before the directive-scope fix; the two refusals were a bug in the repair driver that the
  differential test had not caught. `certify/results/certificates_merged.md`.
* The 7.2.8 columns in the tables (`matrix/results/table_known_good_612.md`, `table_repair_612.md`) come from a run of an earlier tree
  on the 7.2.8 kernel; their inputs are not staged and they were not re-run.
* The class 1 and 2 numbers are from the merged tree; the ablation (`table_ablation_612.md`) and the 6.6 counts
  (`table_repair_66_counts.md`) are from the tree before the merge (the merge changes class 1 on 6.6 from 199 to 201, see
  `results/merged_tree.md`).
* Differential tests compare what their inputs reach. For tracing programs, which cannot be test-run, they say nothing; the
  harness reports those as skipped.

## Running

Everything is driven from `eval/env.sh` (paths, guest names, ports, tool locations; see `eval/README.md` for the guests). The scripts
that load programs run them only inside guests, through `kernels/gssh` and `kernels/gscp`; nothing is loaded on the host. Raw output
and generated tables go to `$EVAL_RAW/repair/<topic>`, never into this tree, so the committed tables can be compared with a fresh run.
Python scripts are run as `python3 -I script.py` and read their paths from the environment (`EVAL_ROOT`, `EVAL_RAW`, `EVAL_OBJS`,
`EVAL_MATRIX_DIR`, ...). The ePass tools are referenced only through `EPASS_LOAD`, `EPASS_TOOL`, `EPASS_LIB`, `EPASS_VERISTAT`,
`EPASS_VLOAD`; their build is described in the repository, not here.

Guests used: a 6.12.120 guest for the matrix runs, a 6.6.163 guest for the 6.6 counts, a second 6.12.120 guest and a 6.6.163 guest
for the certificate protocol, and a guest running vanilla 7.2.8 as the analyser. Guest variables not in `env.sh` have defaults in
`matrix/scripts/common.sh` and `certify/scripts/common.sh` (`EVAL_GUEST_612`, `EVAL_GUEST_66`, `EVAL_GUEST_CERT612`,
`EVAL_GUEST_CERT66`, `EVAL_GUEST_ORACLE`, `EVAL_GUEST_LINKAGE`).

## What was and was not checked in this tree

The shell scripts pass `bash -n` and the Python files compile (`eval/check-syntax.sh repair`). `matrix/scripts/kg_table.py`,
`repair_tables.py` and `cost_table.py` were re-run on the host from the staged CSVs and reproduce the staged tables (the
`repair_tables.py` output differs from the corrected table only in wording). The guest-side scripts were not run in this tree, and the
tools that need the repository's ePass libraries (`tools/build-loaders.sh`, `loop/runprog`) were not built.

## Not in this directory

The repository changes behind these numbers (the repair passes, the repair and search drivers, the lowerings, the lifter and
code-generator fixes) are in `core-rs/`; the compiler matrix, the version-induced corpus, BPFix and BCF are in `corpus/`.
