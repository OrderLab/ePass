# portability: one modern object on older kernels

Question: given one object compiled for a recent kernel (clang 21, `-mcpu=v4`) and no source, how many of its programs does an older
kernel's verifier accept as is, after a rebuild from source at a lower `-mcpu`, and after ePass lowers the object at load time?
Everything here loads programs; nothing is attached or run, except the kernel-level check of the two lowerings (below).

## Definitions used in the tables

* **Reference set**: 669 programs that the reference kernel (Debian 13, Linux 6.12.118) accepts when loaded from the `-mcpu=v4` object
  (`reference-programs.tsv`: 366 real tools from bcc libbpf-tools and libbpf-bootstrap, 281 kernel selftests, 22 of the micro-programs).
  The reference is the Debian 13 distribution kernel, not the vanilla 6.12.120 of the other directories: the older-kernel guests are
  distribution images and Debian 13 is the matching reference.
* **Loadable** (the denominator of the percentages): reference programs minus those that the kernel rejects with the v4 object for a
  reason that no bytecode rewrite can fix (missing kfunc, helper, attach target or program type; class (i) in `scripts/classify.py`).
  The denominator is per kernel.
* **v4 object**: the object as compiled, accepted or not by the kernel in the row.
* **Best rebuild at a lower -mcpu**: per program, the best verdict among objects built from the same source with `-mcpu=v1..v4`. It is an
  oracle: it needs the source and a rebuild of every program. `clang -mcpu=v1` is the single-level rebuild.
* **ePass on the v4 object**: the v4 object is lowered to the kernel's instruction-set level by ePass at load time (target v3 on
  5.4 to 6.1, v4 from 6.6), no source needed. Columns: "earlier core" (first ePass core, no bpf-to-bpf calls; recorded once, not
  reproducible with the current tool), "subprograms" (calls, callbacks, `may_goto`, the eight repair passes) and "+ lowerings" (that plus
  `xadd_dead`, a fetch-add with unused result becomes a plain atomic add, and `sdiv_lower`, signed division for instruction sets below v4).

## Kernels

| image | guest kernel (`uname -r`) | distribution | ISA level of its verifier | ssh port variable |
|---|---|---|---|---|
| `u2004` | 5.4.0-216-generic | Ubuntu 20.04 | v3 | `EVAL_PORT_u2004` |
| `d11` | 5.10.0-46-amd64 | Debian 11 | v3 | `EVAL_PORT_d11` |
| `u2204` | 5.15.0-203-generic | Ubuntu 22.04 | v3 | `EVAL_PORT_u2204` |
| `d12` | 6.1.0-57-amd64 | Debian 12 | v3 | `EVAL_PORT_d12` |
| `u2404` | 6.8.0-147-generic | Ubuntu 24.04 | v4 | `EVAL_PORT_u2404` |
| `d13` | 6.12.118+deb13-amd64 | Debian 13 (reference) | v4 | `EVAL_PORT_d13` |
| `g66` | 6.6.163 | vanilla, built by `../kernels/` | v4 | `EVAL_PORT_g66` |

All but `g66` are **Debian/Ubuntu distribution kernels** (they carry backports; a "5.4" column is Ubuntu's 5.4, not upstream 5.4).
Each is booted from the vendor cloud image with its own kernel (`fetch.sh`, `scripts/vm.sh`); images are replaced by the vendors from time to time,
so the kernel inside a freshly fetched image may differ from the table (`third-party.tsv` records the checksums and kernels used).

## Layout

| path | content |
|---|---|
| `fetch.sh`, `third-party.tsv` | cloud images, bcc and libbpf-bootstrap at the commits used: URLs, checksums, licences |
| `reference-programs.tsv` | the 669 reference programs |
| `corpus/selftests.list` | the selftest programs that are compiled (file names only; sources come from the 7.2.8 tree) |
| `corpus/micro/` | 23 micro-programs for modern features (arena, `may_goto`, `bpf_loop`, `ldsx`, `movsx`, `sdiv`, atomics, global functions, ...), written for this evaluation |
| `corpus/trun/` | the kernel-level check: `port_run.bpf.c` (ten signed div/mod forms, three dead-result fetch-adds), input cases, `trun.c` |
| `tools/gload.c` | per-program loader: reopens the object, loads one program, prints one CSV row (verdict, instruction counts, bytecode features before and after loading, first verifier error) |
| `scripts/build-corpus.sh`, `build-gload.sh` | compile the corpus for `-mcpu=v4,v3,v2,v1`; build `gload-stock`, `gload-epass`, `trun-epass` |
| `scripts/vm.sh`, `run-kernel.sh`, `run-all.sh`, `guest-run-*.sh` | boot a guest, run one flow of the matrix, fetch the raw output |
| `scripts/run-vanilla.sh`, `run-trun.sh` | the vanilla 6.6.163 column; the kernel-level check |
| `scripts/classify.py`, `headline.py`, `tables-subprograms.py`, `tables-lowerings.py`, `trun-compare.py` | verdict classification and the tables |
| `results/` | `headline.md`, `subprograms.md`, `lowerings.md`, `regressions.csv`, `trun.md`, `spill-regression.md` |

## How to run

```sh
. eval/env.sh
cd eval/portability
./fetch.sh                                        # images + sources (kernels/fetch.sh must have unpacked the 7.2.8 tree)
scripts/build-corpus.sh && scripts/build-corpus.sh trun
scripts/build-gload.sh                            # needs libbpf-stock (corpus/matrix/build-tools.sh) and the ePass library built from core-rs/
export PORT_RES=${PORT_RES:-$EVAL_RAW/portability}
scripts/run-all.sh base      u2004:3 d11:3 u2204:3 d12:3 u2404:4 d13:4     # stock rows v4..v1, ePass rows, ablations
scripts/run-all.sh lowerings u2004:3 d11:3 u2204:3 d12:3 u2404:4 d13:4     # rows isolating the two lowerings
scripts/run-vanilla.sh g66                                                   # vanilla 6.6.163
scripts/run-trun.sh u2004 d11 u2204 d12 u2404 d13                            # kernel-level check of the lowerings
for d in "$PORT_RES" "$PORT_RES/lowerings"; do python3 -I scripts/classify.py "$d"; done   # every kernel directory that has raw output
python3 -I scripts/headline.py "$PORT_RES"
python3 -I scripts/tables-subprograms.py "$PORT_RES"
python3 -I scripts/tables-lowerings.py "$PORT_RES"
python3 -I scripts/trun-compare.py "$PORT_RES"
```

The base flow runs the ePass rows with the passes `!sdiv_lower,!xadd_dead` appended (`PORT_BASE_POPT`, default as shown), which is the
behaviour before the two lowerings existed; the lowerings flow runs the same rows with them on. Time: one guest at a time; recorded
wall times over the six kernels were about 30 minutes for the base flow and 16 for the lowerings flow (2 to 13 and 1 to 6 minutes per kernel),
plus boots, on a 16-core host. Raw output is about 80 MB per kernel (verifier logs) and is not committed; `matrix.csv` per kernel is 1 to 1.5 MB.

The ePass rows drive the repository's libbpf hook through three environment variables: `LIBBPF_ENABLE_EPASS=1`, `LIBBPF_EPASS_GOPT`
(`isa=vN`, `nosubprog`) and `LIBBPF_EPASS_POPT` (`!pass` list; passes used: `stack_promote`, `zext_args`, `frame_align`, `ptr_bool`,
`edge_eq`, `ext_cse`, `ctx_cse`, `undef_init`, `zext_elim`, `xadd_dead`, `sdiv_lower`). These are the names in the tree the results
were measured with; check them against the hook of the tool you build.

## Results (real tools, 366 reference programs, accepted programs of the loadable denominator; see `results/headline.md` for all populations)

| kernel | loadable | v4 object | best rebuild at lower -mcpu | ePass on the v4 object |
|---|---:|---:|---:|---:|
| Ubuntu 20.04, 5.4 | 265 | 187 (71%) | 246 (93%) | **257 (97%)** |
| Debian 11, 5.10 | 354 | 259 (73%) | 335 (95%) | **347 (98%)** |
| Ubuntu 22.04, 5.15 | 357 | 311 (87%) | 353 (99%) | **353 (99%)** |
| Debian 12, 6.1 | 356 | 310 (87%) | 355 (100%) | **353 (99%)** |
| vanilla 6.6.163 | 359 | 358 | 358 | **358** |
| Ubuntu 24.04, 6.8 | 361 | 361 | 361 | **361** |

* Subprogram support alone is worth 12 to 36 accepted programs per kernel (ablation in `subprograms.md`, S6).
* `xadd_dead` flips 54 programs on 5.4 and 70 on 5.10 (53 and 69 of them real tools) and none on 5.15 and later; `sdiv_lower` flips one
  program (`m_sdiv`) on each kernel below 6.6. No program the lowerings flow accepts without them is rejected with them (`lowerings.md`, T2).
* A rebuild cannot do what the lowerings do for two groups: 107 selftests written as inline assembly with v4 instructions (ePass loads
  106 on 5.4 to 6.1, a rebuild 0 to 2), and 12 `memleak` programs for which clang emits a fetching atomic at every `-mcpu` (found by inspecting the rebuilt objects; no staged table lists them).
* Kernel-level check: `port_run.v4.o` through the ePass hook at isa=v3 and isa=v1 on 5.4 to 6.12 with `BPF_PROG_TEST_RUN`: 1,029 signed
  division cases and 30 atomic cases, every output equal to native execution on 6.12 (`trun.md`).
* Strict regressions (the kernel accepts the stock v4 object and rejects the ePass output) on the reference set: 5.4 one, 5.10 none,
  5.15 one, 6.1 one, 6.6 one, 6.8 one, 6.12 none. Two are `strobemeta_nounroll2` at the instruction limit (5.4, 5.15; no pass is
  responsible); the other three are `strobemeta_bpf_loop` and `stack_promote`, fixed by `refine_spills` (`results/spill-regression.md`).

## Caveats

* Programs were loaded, not attached or run (except the check above). Distribution kernels only (Debian and Ubuntu), two real projects
  (bcc libbpf-tools, libbpf-bootstrap) plus selftests and micro-programs.
* `headline.md` and `lowerings.md` were measured before `refine_spills` was added; with it, `strobemeta_bpf_loop` loads on 6.1, 6.6 and 6.8
  (the real-tool rows do not change).
* Not implemented, so nothing flips for them: the `may_goto` lowering (20 reference programs, none a real tool), arena and kfunc substitutes.
  Between 1 and 7 programs per kernel are loaded by a rebuild and not by ePass (output rejected on complexity or bounds, or ePass declines
  to compile); two to eleven "subprogram lost its last reference" fallbacks and the `strobemeta_nounroll2` limit case were not root-caused.
* The "earlier core" column and the 5.4 to 6.12 numbers come from guests booted from images of 2026-12-01; the stock rows of the recorded run
  were re-run as a control on all six kernels (20,106 verdicts, none differing from the first run).
* Inputs of `build-corpus.sh` differ from the recorded run: libbpf headers are libbpf 1.8 (recorded: 1.6.3), UAPI headers come from the 7.2.8 tools
  tree, `vmlinux.h` of the selftest and micro suites is generated from a 7.2 or 6.12 kernel build (recorded: BTF of a 7.0 distribution kernel);
  `port_run.v4.o` is built with a reconstructed command line. The reference set can therefore differ slightly: compare the first table of a
  new run with `reference-programs.tsv`.
* Percentages use a per-kernel denominator; counts over the whole reference set are in `subprograms.md` and `lowerings.md`.
